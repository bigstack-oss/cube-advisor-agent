package main

import (
	"context"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/bigstack-oss/cube-advisor-agent/internal/identity"
)

// applyOriginsTimeout bounds one apply; it ssh-fans out to every node.
const applyOriginsTimeout = 2 * time.Minute

// applyOriginsCmd applies the console-origins file; a var for tests.
var applyOriginsCmd = func(ctx context.Context) ([]byte, error) {
	return exec.CommandContext(ctx, hexSDK, "advisor_sso_report_apply").CombinedOutput()
}

// applyOriginsMu keeps two applies from overlapping.
var applyOriginsMu sync.Mutex

// recordConsoleOrigins records the reported origins and, when the file
// changed, applies it in the background. The returned channel closes when
// that apply ends; it is nil when nothing was started.
func recordConsoleOrigins(ctx context.Context, dir string, origins map[string]string) <-chan struct{} {
	changed, err := identity.RecordConsoleOrigins(dir, origins)
	if err != nil {
		log.Printf("agent: could not record the console origins: %v", err)
		return nil
	}
	if !changed {
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		applyConsoleOrigins(ctx)
	}()
	return done
}

// applyConsoleOrigins runs advisor_sso_report_apply. Failures only log.
func applyConsoleOrigins(ctx context.Context) {
	if _, err := os.Stat(hexSDK); err != nil {
		log.Printf("agent: console origins: %s not found; not applied", hexSDK)
		return
	}
	applyOriginsMu.Lock()
	defer applyOriginsMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, applyOriginsTimeout)
	defer cancel()
	out, err := applyOriginsCmd(ctx)
	if err != nil {
		log.Printf("agent: console origins: apply failed: %v: %s", err, out)
		return
	}
	log.Printf("agent: console origins: applied")
}
