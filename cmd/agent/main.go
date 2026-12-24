// cube-advisor-agent is the on-cluster agent: it dials the SaaS outbound, serves
// sandboxed reads through read-only brokers, and carries recorded consoles.
//
// It is released as a signed per-arch artifact and verified by CubeCOS before
// it runs (ADR 0003); this repository never holds the signing key.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/bigstack-oss/cube-advisor-agent/internal/identity"
)

// defaultTunnelPort is the SaaS tunnel listener's chart default. It is what
// -tunnel derives from -server's host when the operator does not say
// otherwise; a SaaS whose tunnel listens elsewhere requires -tunnel explicitly.
const defaultTunnelPort = "8443"

// Set at build time by mkrelease.
var (
	version = "dev"
	commit  = "none"
)

// Exit codes an installer can branch on. A script that can only see "non-zero"
// has to parse messages, and then the messages become an interface nobody meant
// to define.
const (
	exitOK           = 0
	exitUsage        = 2
	exitAlready      = 3 // already enrolled; not an error if the caller is idempotent
	exitTokenRefused = 4 // get a fresh pairing token
	exitUnreachable  = 5 // network or service problem, worth retrying
	// 6 is exitConfigBroken (config.go).
	exitNotTold = 7 // unenroll: the Advisor could not be told
	// enroll -check: the Advisor predates the check; enrol as before.
	exitCheckUnsupported = 8
	exitFailed           = 1
)

func main() {
	os.Exit(dispatch(os.Args[1:]))
}

// dispatch routes one subcommand and returns its exit code.
//
// Separate from main so a test can reach a subcommand the way an operator
// does — through this switch — rather than by calling its function directly.
// A subcommand whose routing nothing asserts is a subcommand that can be
// removed from here and still pass its own tests.
func dispatch(args []string) int {
	if len(args) < 1 {
		usage()
		return exitUsage
	}
	switch args[0] {
	case "enroll":
		return enrollCmd(args[1:])
	case "run":
		return runCmd(args[1:])
	case "unenroll":
		return unenrollCmd(args[1:])
	case "config":
		return configCmd(args[1:])
	case "status":
		return statusCmd(args[1:])
	case "job":
		return jobCmd(args[1:])
	case "storage-probe":
		return storageProbeCmd(args[1:])
	case "version", "-version", "--version":
		fmt.Printf("cube-advisor-agent %s (%s)\n", version, commit)
		return exitOK
	default:
		usage()
		return exitUsage
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `cube-advisor-agent %s

  enroll  -server <url> [-token <t> | -token-file <path> | -token-stdin] [-tunnel <host:port>] [-check]
          -check: only ask whether the token would enrol this node; exit 0 yes,
          %d refused (the reason is printed), %d this Advisor cannot check
  run     [-server <host:port>] [-dir <path>] [-audit <path>]
  unenroll [-timeout 10s] [-reason <text>] [-server <host:port>] [-dir <path>]
          tell the Advisor the customer cut this cluster off; deletes nothing.
          exit 0 told, %d the Advisor could not be told (carry on; nothing retries)
  config  check [-dir <path>]
  status
  job     start|status|stop|list
  storage-probe run|clean
  version
`, version, exitTokenRefused, exitCheckUnsupported, exitNotTold)
}

// deriveTunnelAddr computes the tunnel address run should persist-and-use when
// the operator did not pass -tunnel: serverURL's host, on defaultTunnelPort.
// That default is the SaaS chart's tunnel listener port, not the enrollment
// service's — the two can differ, which is exactly why -tunnel exists for an
// operator whose SaaS tunnel listens elsewhere.
func deriveTunnelAddr(serverURL string) (string, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return "", fmt.Errorf("parsing -server to derive a tunnel address: %w", err)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("-server %q has no host to derive a tunnel address from; pass -tunnel", serverURL)
	}
	return net.JoinHostPort(host, defaultTunnelPort), nil
}

func enrollCmd(args []string) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	server := fs.String("server", "", "SaaS base URL, e.g. https://advisor.bigstack.co")
	cluster := fs.String("cluster", "", "cluster id (defaults to the hostname)")
	node := fs.String("node", "", "node id (defaults to the hostname)")
	dir := fs.String("dir", identity.DefaultDir, "where the identity is stored")
	token := fs.String("token", "", "pairing token (visible in ps; prefer -token-file)")
	tokenFile := fs.String("token-file", "", "read the pairing token from a file")
	tokenStdin := fs.Bool("token-stdin", false, "read the pairing token from stdin")
	force := fs.Bool("force", false, "replace an existing identity")
	check := fs.Bool("check", false,
		"only ask the Advisor whether the token would enrol this node; does not use it and writes nothing")
	tunnel := fs.String("tunnel", "",
		"SaaS tunnel address to persist for `run`, host:port (default: -server's host on port "+defaultTunnelPort+")")
	clusterName := fs.String("cluster-name", "",
		"the cluster's readable name sent to the Advisor (default: cubesys.controller from "+settingsFile+")")
	consoleCA := fs.String("console-ca", identity.TrustedConsoleCAPath,
		"the console CA sshd trusts; removed when the Advisor grants no console access")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *server == "" {
		fmt.Fprintln(os.Stderr, "enroll: -server is required")
		return exitUsage
	}
	// An explicit -cluster always wins: the caller knows the cluster, and on a
	// CubeCOS node the enrolment wrapper passes it. The rest is for a
	// hand-started enrolment, where the driver's assigned id beats the
	// hostname — the hostname names one node, and a cluster outlives any of
	// them.
	if *cluster == "" {
		*cluster = clusterIDFromDriver()
	}
	if *cluster == "" {
		h, err := os.Hostname()
		if err != nil {
			fmt.Fprintln(os.Stderr, "enroll: cannot determine the hostname; pass -cluster")
			return exitUsage
		}
		*cluster = h
	}

	resolvedNode, err := nodeID(*node)
	if err != nil {
		fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
		return exitUsage
	}

	tok, err := readToken(*token, *tokenFile, *tokenStdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
		return exitUsage
	}

	// Re-enrolling invalidates the certificate the SaaS currently accepts, so
	// it is never a side effect of running the command twice.
	if identity.Exists(*dir) && !*force {
		fmt.Fprintf(os.Stderr,
			"enroll: %s is already enrolled as node %s (identity in %s); pass -force to replace it\n",
			*cluster, resolvedNode, *dir)
		return exitAlready
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if *clusterName == "" {
		*clusterName = clusterNameFromSettings()
	}
	e := &identity.Enroller{BaseURL: strings.TrimRight(*server, "/"), AgentVersion: version, ClusterName: *clusterName}
	if *check {
		return checkToken(ctx, e, *cluster, resolvedNode, tok)
	}
	var id *identity.Identity
	if *force {
		// The server answers first; the old identity is removed only once a
		// new one exists to replace it, so a refused token or an unreachable
		// Advisor leaves the node exactly as it was.
		id, err = e.Enroll(ctx, *cluster, resolvedNode, tok)
		if err == nil {
			if err = identity.Remove(*dir); err == nil {
				err = id.Save(*dir)
			}
		}
	} else {
		id, err = e.EnrollAndSave(ctx, *dir, *cluster, resolvedNode, tok)
	}
	if err != nil {
		var refused *identity.TokenRefusedError
		if errors.As(err, &refused) {
			// Said plainly: the engineer acts on it (ENROL-R2c).
			fmt.Fprintln(os.Stderr, refused.Error())
		} else {
			fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
		}
		switch {
		case errors.Is(err, identity.ErrTokenRejected):
			return exitTokenRefused
		case strings.Contains(err.Error(), "unreachable"):
			return exitUnreachable
		}
		return exitFailed
	}

	// Persist the tunnel address so `run` needs no operator argument
	// afterwards (bigstack-oss/cube-advisor-agent#19). This is a convenience
	// on top of an already-successful enrolment, not part of it: a failure
	// here is reported but does not undo the identity just saved, since an
	// operator can still pass -server to `run` explicitly.
	tunnelAddr := *tunnel
	if tunnelAddr == "" {
		tunnelAddr, err = deriveTunnelAddr(*server)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "enroll: enrolled, but could not determine a tunnel address to persist: %v\n", err)
		fmt.Fprintln(os.Stderr, "enroll: pass -server host:port to `run` explicitly, or -force -tunnel host:port to re-enroll")
	} else if err := identity.SaveServer(*dir, tunnelAddr); err != nil {
		fmt.Fprintf(os.Stderr, "enroll: enrolled, but could not persist the tunnel address: %v\n", err)
	}

	fp, err := id.Fingerprint()
	if err != nil {
		fmt.Fprintf(os.Stderr, "enroll: enrolled but cannot read the fingerprint: %v\n", err)
		return exitFailed
	}
	// The fingerprint is printed because an operator compares it against the one
	// the SaaS shows. Enrollment is not finished until a human has done that.
	fmt.Printf("Enrolled %s as node %s\n", *cluster, resolvedNode)
	if id.ConsoleAccess != nil && !*id.ConsoleAccess {
		// Console trust left from before goes when the cluster holds none.
		dropped, err := identity.DropConsoleTrust(*dir, *consoleCA)
		switch {
		case err != nil:
			fmt.Fprintf(os.Stderr, "enroll: enrolled, but could not remove the console trust left from before: %v\n", err)
		case dropped:
			fmt.Println("Console access: not granted; removed the console trust left from before")
		default:
			// A connected cluster keeps its console choice whatever the token says (ENROL-R7c).
			fmt.Println("Console access: not granted by the Advisor for this cluster")
		}
	} else if id.ConsoleCA != "" {
		if err := identity.RecordConsoleCA(*dir, id.ConsoleCA); err != nil {
			fmt.Fprintf(os.Stderr, "enroll: enrolled, but could not record the console CA: %v\n", err)
		}
	}
	// The first admitted connect enrols this node's peers.
	if err := identity.MarkPeersPending(*dir); err != nil {
		fmt.Fprintf(os.Stderr, "enroll: enrolled, but the other nodes will not follow: %v\n", err)
	}
	fmt.Printf("Fingerprint: %s\n", fp)
	fmt.Printf("Compare this with the fingerprint shown by the Advisor before approving.\n")
	return exitOK
}

// checkToken is enroll -check: the Advisor's answer for the token, with
// nothing written (ENROL-R2c). The wrapper runs it before it installs anything.
func checkToken(ctx context.Context, e *identity.Enroller, cluster, node, tok string) int {
	err := e.Check(ctx, cluster, node, tok)
	var refused *identity.TokenRefusedError
	switch {
	case err == nil:
		fmt.Println("The Advisor accepts this enrolment token.")
		return exitOK
	case errors.As(err, &refused):
		fmt.Fprintln(os.Stderr, refused.Error())
		return exitTokenRefused
	case errors.Is(err, identity.ErrCheckUnsupported):
		fmt.Fprintln(os.Stderr, "enroll: this Advisor cannot check a token before it is used")
		return exitCheckUnsupported
	case strings.Contains(err.Error(), "unreachable"):
		fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
		return exitUnreachable
	}
	fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
	return exitFailed
}

func statusCmd(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dir := fs.String("dir", identity.DefaultDir, "where the identity is stored")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if !identity.Exists(*dir) {
		fmt.Printf("Not enrolled (no identity in %s)\n", *dir)
		return exitAlready
	}
	id, err := identity.Load(*dir)
	if err != nil {
		// A present but unloadable identity is worth distinguishing from an
		// absent one: it usually means the key's permissions were changed.
		fmt.Fprintf(os.Stderr, "status: identity present but unusable: %v\n", err)
		return exitFailed
	}
	fp, _ := id.Fingerprint()
	fmt.Printf("Enrolled as %s, node %s\n", id.ClusterID, id.NodeID)
	// The first admitted connect enrols this node's peers.
	if err := identity.MarkPeersPending(*dir); err != nil {
		fmt.Fprintf(os.Stderr, "enroll: enrolled, but the other nodes will not follow: %v\n", err)
	}
	fmt.Printf("Fingerprint: %s\n", fp)
	return exitOK
}

// readToken takes the token from exactly one source.
//
// The flag is kept for interactive use but is the worst option: a token on a
// command line is visible in ps to every user on the box for as long as the
// process runs. Installers should use a file or stdin.
func readToken(flagVal, file string, stdin bool) (string, error) {
	given := 0
	for _, on := range []bool{flagVal != "", file != "", stdin} {
		if on {
			given++
		}
	}
	switch {
	case given == 0:
		return "", errors.New("a pairing token is required (-token, -token-file or -token-stdin)")
	case given > 1:
		return "", errors.New("give the pairing token exactly once")
	}

	switch {
	case flagVal != "":
		return strings.TrimSpace(flagVal), nil
	case file != "":
		b, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("reading the token file: %w", err)
		}
		return trimmedNonEmpty(string(b))
	default:
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return "", fmt.Errorf("reading the token from stdin: %w", err)
		}
		return trimmedNonEmpty(string(b))
	}
}

func trimmedNonEmpty(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("the pairing token is empty")
	}
	return s, nil
}
