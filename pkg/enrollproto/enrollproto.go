// Package enrollproto is the wire contract for enrollment: the request an agent
// sends to exchange a pairing token for an identity, and the response it gets.
//
// It lives here, in the public repository, for the same reason pkg/tunnelproto
// does. Both sides must agree on these shapes, and a contract defined twice is
// a contract neither side owns — the SaaS imports this rather than restating it.
//
// The client that speaks this protocol stays agent-side and unexported; only
// the shapes are shared.
package enrollproto

// Path is the endpoint an agent posts to.
const Path = "/api/v1/enroll"

// Request is what the agent sends.
//
// Note what is absent: any private key. The agent generates its keypair on the
// cluster and sends only a certificate signing request, so the service never
// holds material that would let it impersonate the cluster.
type Request struct {
	ClusterID string `json:"clusterId"`

	// CSR is PEM, carrying the public key and the node's and cluster's names
	// (CommonName and OrganizationalUnit, respectively).
	CSR string `json:"csr"`

	// Fingerprint is the agent's own derivation from its public key. The
	// service recomputes it from the CSR and refuses a mismatch: an operator
	// compares this string on two screens, so the two sides must agree on it
	// before anyone is asked to trust it.
	Fingerprint string `json:"fingerprint"`

	AgentVersion string `json:"agentVersion"`

	// ProtocolVersion is the tunnel protocol this agent speaks, so the
	// Advisor can refuse an incompatible agent by name (#216). Zero from
	// agents that predate it.
	ProtocolVersion int `json:"protocolVersion,omitempty"`

	// ClusterName is the cluster's readable name (CubeCOS cubesys.controller),
	// the Advisor's default display name for a new cluster. ClusterID stays
	// the key. Empty from agents that predate it.
	ClusterName string `json:"clusterName,omitempty"`
}

// Response is what the service returns on success.
type Response struct {
	// Certificate is the signed per-node certificate, PEM.
	Certificate string `json:"certificate"`

	// CA is the enrollment authority, PEM. The agent pins it as the only root
	// it trusts for the tunnel, so it talks to the service that enrolled it
	// rather than anything holding a publicly-issued certificate.
	CA string `json:"ca"`

	// ActionLevel and Consent are the Advisor's dials for this cluster.
	// The agent ignores them: the Advisor's record alone decides. Kept so
	// either side still decodes the other.
	ActionLevel string `json:"actionLevel,omitempty"`
	Consent     string `json:"consent,omitempty"`

	// ConsoleCA is the Advisor's console SSH CA, one authorized-keys line —
	// what a node puts in TrustedUserCAKeys so recorded console sessions can
	// log in. Public material; the node installs it only when its token
	// granted console access. Empty when the Advisor has no console.
	ConsoleCA string `json:"consoleCa,omitempty"`

	// ConsoleAccess is whether the cluster holds console access after this
	// enrolment. False tells the node to drop console trust left from before
	// (ENROL-R7b). Absent from Advisors that predate it.
	ConsoleAccess *bool `json:"consoleAccess,omitempty"`
}

// Refusal is the body of a refused token (401), so the node can say why
// (ENROL-R2c).
type Refusal struct {
	Error  string `json:"error"` // RefusedToken
	Reason string `json:"reason"`
}

// RefusedToken is Refusal.Error for a token that cannot be used.
const RefusedToken = "token_refused"

// Why a token was refused.
const (
	ReasonExpired   = "expired"
	ReasonUsed      = "used"
	ReasonWithdrawn = "withdrawn"
	ReasonUnknown   = "unknown"
)

// CheckPath asks whether a token would enrol this node, without using it, so
// the node changes nothing on a refusal (ENROL-R2c). 204 when it would; a
// refusal answers as Path does.
const CheckPath = "/api/v1/enroll/check"

// CheckRequest names the node the token is checked for.
type CheckRequest struct {
	ClusterID       string `json:"clusterId"`
	NodeID          string `json:"nodeId"`
	ProtocolVersion int    `json:"protocolVersion,omitempty"`
}
