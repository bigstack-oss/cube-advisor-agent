package tunnelproto

import (
	"encoding/json"
	"strings"
	"testing"
)

// The protocol's reason for existing: a channel-open cannot name an address.
// If any of these were accepted, a compromised or prompt-injected SaaS could
// use the tunnel to reach arbitrary hosts on the customer's network — the exact
// pivot ADR 0002 exists to prevent.
func TestAddressShapedTargetsAreRejected(t *testing.T) {
	addresses := []string{
		"10.32.10.141:22",
		"10.32.10.141",
		"[::1]:22",
		"::1",
		"localhost:8080",
		"http://10.0.0.5:8080",
		"https://internal.corp/admin",
		"ssh://node1:22",
		"root@10.0.0.5",
		"node1:22",
		"node1 22",
		"*.internal",
		"../../etc/passwd",
		"/dev/tcp/10.0.0.5/22",
		"node1;nc 10.0.0.5 22",
		"node1\n10.0.0.5",
		"192.168.1.1",
	}
	for _, a := range addresses {
		tg := Target{Kind: TargetSSH, Name: a}
		if err := tg.Validate(); err == nil {
			t.Errorf("Target{ssh, %q} was accepted; the protocol must not be able to express an address", a)
		}
	}
}

func TestSymbolicTargetsAreAccepted(t *testing.T) {
	valid := []Target{
		{TargetSSH, "sky141"},
		{TargetSSH, "sky141.lab.bigstack.co"}, // FQDN node names are legitimate
		{TargetSSH, "node_1"},
		{TargetSSH, "control-plane-0"},
		{TargetWeb, "dashboard"},
		{TargetWeb, "ceph-dashboard"},
		{TargetTool, "cluster_check"},
	}
	for _, tg := range valid {
		if err := tg.Validate(); err != nil {
			t.Errorf("Target%v rejected: %v", tg, err)
		}
	}
}

func TestTargetRejectsUnknownKindAndOversizedName(t *testing.T) {
	if err := (Target{TargetKind("shell"), "anything"}).Validate(); err == nil {
		t.Error("unknown target kind accepted")
	}
	if err := (Target{TargetSSH, ""}).Validate(); err == nil {
		t.Error("empty target name accepted")
	}
	long := make([]byte, MaxTargetNameLen+1)
	for i := range long {
		long[i] = 'a'
	}
	if err := (Target{TargetSSH, string(long)}).Validate(); err == nil {
		t.Error("oversized target name accepted; a name must not double as a data channel")
	}
}

// The two planes are separated at the protocol layer, not by agent convention.
// This is what makes "the AI has no path to a console" a structural claim.
func TestPlanesCannotCross(t *testing.T) {
	cases := []struct {
		name string
		open ChannelOpen
		ok   bool
	}{
		{"tool channel to a tool", ChannelOpen{ID: 1, Kind: ChannelTool, Target: Target{TargetTool, "cluster_check"}}, true},
		{"console channel to ssh", ChannelOpen{ID: 2, Kind: ChannelConsole, Target: Target{TargetSSH, "sky141"}}, true},
		{"console channel to web", ChannelOpen{ID: 3, Kind: ChannelConsole, Target: Target{TargetWeb, "dashboard"}}, true},
		{"tool channel to ssh", ChannelOpen{ID: 4, Kind: ChannelTool, Target: Target{TargetSSH, "sky141"}}, false},
		{"tool channel to web", ChannelOpen{ID: 5, Kind: ChannelTool, Target: Target{TargetWeb, "dashboard"}}, false},
		{"console channel to a tool", ChannelOpen{ID: 6, Kind: ChannelConsole, Target: Target{TargetTool, "cluster_check"}}, false},
		{"ctl is not openable", ChannelOpen{ID: 7, Kind: ChannelCtl, Target: Target{TargetTool, "cluster_check"}}, false},
		{"unknown channel kind", ChannelOpen{ID: 8, Kind: ChannelKind(9), Target: Target{TargetTool, "cluster_check"}}, false},
	}
	for _, c := range cases {
		err := c.open.Validate()
		if c.ok && err != nil {
			t.Errorf("%s: unexpected rejection: %v", c.name, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%s: accepted, want rejection", c.name)
		}
	}
}

func TestNegotiate(t *testing.T) {
	base := Hello{ClusterID: "acme-prod-01", Fingerprint: "SHA256:abc", AgentVersion: "0.1.0"}

	ok := base
	ok.ProtocolVersion = Version
	if ack := Negotiate(ok); !ack.Accepted || ack.ProtocolVersion != Version {
		t.Errorf("current version refused: %+v", ack)
	}

	old := base
	old.ProtocolVersion = MinSupportedVersion - 1
	ack := Negotiate(old)
	if ack.Accepted {
		t.Error("an agent below the support window was accepted")
	}
	// A refused agent is a human's problem to fix, so the reason has to name
	// the cluster and what to do about it.
	for _, want := range []string{"acme-prod-01", "upgrade"} {
		if !contains(ack.Reason, want) {
			t.Errorf("refusal reason %q should mention %q", ack.Reason, want)
		}
	}

	future := base
	future.ProtocolVersion = Version + 1
	if ack := Negotiate(future); ack.Accepted {
		t.Error("an agent newer than the SaaS was accepted")
	}

	for _, bad := range []Hello{
		{Fingerprint: "SHA256:abc", ProtocolVersion: Version},
		{ClusterID: "acme-prod-01", ProtocolVersion: Version},
	} {
		if ack := Negotiate(bad); ack.Accepted {
			t.Errorf("incomplete hello accepted: %+v", bad)
		}
	}
}

func TestChannelKindString(t *testing.T) {
	if ChannelCtl.String() != "ctl" || ChannelTool.String() != "tool" || ChannelConsole.String() != "console" {
		t.Error("channel kind names are part of operator-facing logs; keep them stable")
	}
	if ChannelKind(9).Valid() {
		t.Error("an unknown channel kind must not validate")
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (haystack == needle || indexOf(haystack, needle) >= 0)
}

func indexOf(h, n string) int {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return i
		}
	}
	return -1
}

func TestAgentDrivenMarkOnlyOnConsoleSSH(t *testing.T) {
	ssh := Target{Kind: TargetSSH, Name: "sky141"}
	cases := []struct {
		name string
		open ChannelOpen
		ok   bool
	}{
		{"console ssh may be agent-driven",
			ChannelOpen{Kind: ChannelConsole, Target: ssh, AgentDriven: true}, true},
		{"console ssh human is still fine",
			ChannelOpen{Kind: ChannelConsole, Target: ssh}, true},
		{"agent-driven tool channel is malformed",
			ChannelOpen{Kind: ChannelTool, Target: Target{Kind: TargetTool, Name: "cluster_check"}, AgentDriven: true}, false},
		{"agent-driven web console is malformed",
			ChannelOpen{Kind: ChannelConsole, Target: Target{Kind: TargetWeb, Name: "dashboard"}, AgentDriven: true}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.open.Validate()
			if c.ok && err != nil {
				t.Errorf("Validate() = %v, want nil", err)
			}
			if !c.ok && err == nil {
				t.Error("Validate() = nil, want an error rejecting the agent-driven mark")
			}
		})
	}
}

// The mark is omitted on the wire when false, so a human console open is
// byte-identical to what every SaaS sent before the field existed.
func TestAgentDrivenOmittedWhenFalse(t *testing.T) {
	b, err := json.Marshal(ChannelOpen{Kind: ChannelConsole, Target: Target{Kind: TargetSSH, Name: "sky141"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "agentDriven") {
		t.Errorf("a human console open carries agentDriven: %s", b)
	}
}

// The served fields are additive: an older agent omits them and an older SaaS
// ignores them, so the wire names are the contract.
func TestHelloServedFieldsWireNames(t *testing.T) {
	b, err := json.Marshal(Hello{ClusterID: "c", ServedLevel: "observe", ServedConsent: "always"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"servedLevel":"observe"`, `"servedConsent":"always"`} {
		if !contains(string(b), want) {
			t.Errorf("hello %s missing %s", b, want)
		}
	}
	b, _ = json.Marshal(Hello{ClusterID: "c"})
	if contains(string(b), "served") {
		t.Errorf("unset served fields must be omitted: %s", b)
	}
}

// An agent that reports no role predates the field and counts as control.
func TestIsControlRole(t *testing.T) {
	for role, want := range map[string]bool{
		"": true, "control": true, "control-converged": true, "edge-core": true, "moderator": true,
		"control-network": true, "compute": false, "storage": false, "undef": false,
	} {
		if got := IsControlRole(role); got != want {
			t.Errorf("IsControlRole(%q) = %v, want %v", role, got, want)
		}
	}
}

func TestEchoStateOnlyOnConsoleSSH(t *testing.T) {
	ssh := Target{Kind: TargetSSH, Name: "ctl1"}
	if err := (ChannelOpen{Kind: ChannelConsole, Target: ssh, EchoState: true}).Validate(); err != nil {
		t.Errorf("console ssh: %v", err)
	}
	web := Target{Kind: TargetWeb, Name: "dashboard"}
	if err := (ChannelOpen{Kind: ChannelConsole, Target: web, EchoState: true}).Validate(); err == nil {
		t.Error("console web with echo state was accepted")
	}
	b, _ := json.Marshal(ChannelOpen{Kind: ChannelConsole, Target: ssh})
	if strings.Contains(string(b), "echoState") {
		t.Errorf("unset echo state is on the wire: %s", b)
	}
}

// WebTargets and WebOrigins are additive: omitted when empty.
func TestHelloWebTargetsWireName(t *testing.T) {
	b, err := json.Marshal(Hello{ClusterID: "c", WebTargets: map[string]string{"cube-cmp": "10.91.0.249:443"}})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(string(b), `"webTargets":{"cube-cmp":"10.91.0.249:443"}`) {
		t.Errorf("hello %s missing webTargets", b)
	}
	b, _ = json.Marshal(Hello{ClusterID: "c", WebOrigins: map[string]string{"cube-cos": "10.32.1.210:443"}})
	if !contains(string(b), `"webOrigins":{"cube-cos":"10.32.1.210:443"}`) {
		t.Errorf("hello %s missing webOrigins", b)
	}
	b, _ = json.Marshal(Hello{ClusterID: "c"})
	if contains(string(b), "webTargets") || contains(string(b), "webOrigins") {
		t.Errorf("unset webTargets/webOrigins must be omitted: %s", b)
	}
}
