package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/bigstack-oss/cube-advisor-agent/pkg/enrollproto"
)

// checkServer answers the token check with code and, on 401, reason; it
// fails the test on any call to the enrol endpoint itself.
func checkServer(t *testing.T, code int, reason string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != enrollproto.CheckPath {
			t.Errorf("enroll -check called %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if code == http.StatusUnauthorized {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(enrollproto.Refusal{Error: enrollproto.RefusedToken, Reason: reason})
			return
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// empty fails the test when dir holds anything.
func empty(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Errorf("enroll -check wrote %d files in %s", len(ents), dir)
	}
}

// behaviour: ENROL-R2c
// A withdrawn token is refused by the check with its reason and a distinct
// exit code, and nothing is written.
func TestEnrollCheckRefusesAWithdrawnTokenAndWritesNothing(t *testing.T) {
	srv := checkServer(t, http.StatusUnauthorized, enrollproto.ReasonWithdrawn)
	dir := t.TempDir()
	code, _, errOut := dispatchCaptured(t, "enroll", "-check", "-server", srv.URL, "-cluster", "prod-01",
		"-node", "n1", "-dir", dir, "-token", "t")
	if code != exitTokenRefused {
		t.Errorf("exit = %d, want %d", code, exitTokenRefused)
	}
	if !strings.Contains(errOut, "it was withdrawn") || !strings.Contains(errOut, "Ask for a fresh one") {
		t.Errorf("stderr = %q, want the reason and what to do", errOut)
	}
	empty(t, dir)
}

// behaviour: ENROL-R2c
func TestEnrollCheckAcceptsAUsableTokenAndWritesNothing(t *testing.T) {
	srv := checkServer(t, http.StatusNoContent, "")
	dir := t.TempDir()
	code, out, _ := dispatchCaptured(t, "enroll", "-check", "-server", srv.URL, "-cluster", "prod-01",
		"-node", "n1", "-dir", dir, "-token", "t")
	if code != exitOK || !strings.Contains(out, "accepts") {
		t.Errorf("exit = %d, stdout %q", code, out)
	}
	empty(t, dir)
}

// An Advisor that predates the check gets its own exit code, so the wrapper
// can enrol as before.
func TestEnrollCheckOnAnOlderAdvisor(t *testing.T) {
	srv := checkServer(t, http.StatusNotFound, "")
	code, _, _ := dispatchCaptured(t, "enroll", "-check", "-server", srv.URL, "-cluster", "prod-01",
		"-node", "n1", "-dir", t.TempDir(), "-token", "t")
	if code != exitCheckUnsupported {
		t.Errorf("exit = %d, want %d", code, exitCheckUnsupported)
	}
}
