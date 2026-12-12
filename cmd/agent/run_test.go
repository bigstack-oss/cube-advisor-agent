package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bigstack-oss/cube-advisor-agent/internal/console"
	"github.com/bigstack-oss/cube-advisor-agent/internal/identity"
	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnelproto"
)

// resolveServerAddr's fallback precedence is the whole point of issue #19:
// run should need no operator argument once a cluster is enrolled, but an
// operator who does pass -server must still be obeyed.

func TestResolveServerAddrPrefersAnExplicitServer(t *testing.T) {
	dir := t.TempDir()
	if err := identity.SaveServer(dir, "persisted.example:8443"); err != nil {
		t.Fatal(err)
	}
	got, err := resolveServerAddr("explicit.example:9443", dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != "explicit.example:9443" {
		t.Errorf("resolveServerAddr = %q, want the explicit -server to win over the persisted address", got)
	}
}

func TestResolveServerAddrFallsBackToThePersistedAddress(t *testing.T) {
	dir := t.TempDir()
	if err := identity.SaveServer(dir, "persisted.example:8443"); err != nil {
		t.Fatal(err)
	}
	got, err := resolveServerAddr("", dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != "persisted.example:8443" {
		t.Errorf("resolveServerAddr = %q, want the persisted address", got)
	}
}

// Neither an explicit -server nor a persisted one (an unenrolled node, or one
// enrolled before this feature existed) must fail with a message telling the
// operator exactly what to do — not a confusing dial against an empty address.
func TestResolveServerAddrFailsClearlyWithNeither(t *testing.T) {
	_, err := resolveServerAddr("", t.TempDir())
	if err == nil {
		t.Fatal("no -server and nothing persisted was accepted")
	}
	if !strings.Contains(err.Error(), "enrol") || !strings.Contains(err.Error(), "-server") {
		t.Errorf("error should tell the operator to enrol or pass -server: %v", err)
	}
}

// The Hello names no served level or consent, whatever the node's old files
// say. An Advisor reads the empty fields as "nothing reported" and keeps its
// own record, so an older one does not narrow to the lowest level.
func TestHelloReportsNoServedLevelOrConsent(t *testing.T) {
	h := helloFor("acme-prod-01", "SHA256:abc")
	if h.ServedLevel != "" || h.ServedConsent != "" {
		t.Errorf("hello served = %q/%q, want neither reported", h.ServedLevel, h.ServedConsent)
	}
	if h.ClusterID != "acme-prod-01" || h.Fingerprint != "SHA256:abc" || h.ProtocolVersion != tunnelproto.Version {
		t.Errorf("hello lost its identity fields: %+v", h)
	}
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "served") {
		t.Errorf("the wire frame still carries a served field: %s", b)
	}
}

func TestHelloCarriesTheCapabilities(t *testing.T) {
	defer func() { capabilities = nil }()
	if got := helloFor("c", "f").Capabilities; len(got) != 0 {
		t.Fatalf("Capabilities = %v before any are set", got)
	}
	capabilities = []string{tunnelproto.ConsoleRelay}
	if got := helloFor("c", "f").Capabilities; len(got) != 1 || got[0] != "console-relay" {
		t.Fatalf("Capabilities = %v, want [console-relay]", got)
	}
}

func TestHelloWithWebTargetsReadsTheFileEachTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "web-targets.json")
	if got := helloWithWebTargets(helloFor("c", "f"), path).WebTargets; got != nil {
		t.Fatalf("no file: WebTargets = %v, want none", got)
	}
	if err := os.WriteFile(path, []byte(`{"cube-cmp":"10.91.0.249:443"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := helloWithWebTargets(helloFor("c", "f"), path).WebTargets; got["cube-cmp"] != "10.91.0.249:443" || len(got) != 1 {
		t.Fatalf("WebTargets = %v", got)
	}
	if err := os.WriteFile(path, []byte(`{"cube-cmp":"10.32.1.82:443"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := helloWithWebTargets(helloFor("c", "f"), path).WebTargets; got["cube-cmp"] != "10.32.1.82:443" {
		t.Fatalf("changed file not re-read: %v", got)
	}
	if err := os.WriteFile(path, []byte(`not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := helloWithWebTargets(helloFor("c", "f"), path).WebTargets; got != nil {
		t.Fatalf("malformed file: WebTargets = %v, want none", got)
	}
}

func TestWebOriginsReplaceAWildcardWithTheExternalAddress(t *testing.T) {
	a := console.WebAllowlist{
		"cube-cmp":      "10.32.45.101:443",
		"cube-cos":      "0.0.0.0:443",
		"cube-cos-saml": "127.0.0.1:10443",
		"local":         "localhost:8080",
		"v6":            "[::]:9443",
	}
	got := webOrigins(a, "10.32.45.10")
	want := map[string]string{
		"cube-cmp":      "10.32.45.101:443",
		"cube-cos":      "10.32.45.10:443",
		"cube-cos-saml": "10.32.45.10:10443",
		"local":         "10.32.45.10:8080",
		"v6":            "10.32.45.10:9443",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("webOrigins = %v, want %v", got, want)
	}
	got = webOrigins(a, "")
	if !reflect.DeepEqual(got, map[string]string{"cube-cmp": "10.32.45.101:443"}) {
		t.Fatalf("no external: webOrigins = %v, want only the routable target", got)
	}
	if got := webOrigins(console.WebAllowlist{"cube-cos": "0.0.0.0:443"}, ""); got != nil {
		t.Fatalf("webOrigins = %v, want none", got)
	}
}

func TestHelloReadsTheExternalAddressFromSettings(t *testing.T) {
	dir := t.TempDir()
	old := settingsFile
	settingsFile = filepath.Join(dir, "settings.txt")
	t.Cleanup(func() { settingsFile = old })
	if err := os.WriteFile(settingsFile, []byte("cubesys.role = control\ncubesys.external = 10.32.1.210\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "web-targets.json")
	if err := os.WriteFile(path, []byte(`{"cube-cos":"0.0.0.0:443","cube-cmp":"10.32.1.82:443"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := helloWithWebTargets(helloFor("c", "f"), path)
	if h.WebTargets["cube-cos"] != "0.0.0.0:443" {
		t.Errorf("WebTargets = %v, want the dial address as written", h.WebTargets)
	}
	if h.WebOrigins["cube-cos"] != "10.32.1.210:443" || h.WebOrigins["cube-cmp"] != "10.32.1.82:443" {
		t.Errorf("WebOrigins = %v", h.WebOrigins)
	}
}
