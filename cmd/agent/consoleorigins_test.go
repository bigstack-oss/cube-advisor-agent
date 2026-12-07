package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stubApply(t *testing.T, sdkPresent bool, err error) (*int, *bytes.Buffer) {
	t.Helper()
	sdk := filepath.Join(t.TempDir(), "hex_sdk")
	if sdkPresent {
		if e := os.WriteFile(sdk, nil, 0o755); e != nil {
			t.Fatal(e)
		}
	}
	oldSDK, oldCmd := hexSDK, applyOriginsCmd
	calls := 0
	hexSDK = sdk
	applyOriginsCmd = func(context.Context) ([]byte, error) { calls++; return []byte("boom"), err }
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { hexSDK, applyOriginsCmd = oldSDK, oldCmd; log.SetOutput(os.Stderr) })
	return &calls, &logs
}

func wait(ch <-chan struct{}) {
	if ch != nil {
		<-ch
	}
}

func TestConsoleOriginsAreAppliedOnlyWhenTheyChange(t *testing.T) {
	calls, _ := stubApply(t, true, nil)
	dir := t.TempDir()
	o := map[string]string{"cube-cos": "https://10.32.1.61"}
	wait(recordConsoleOrigins(context.Background(), dir, o))
	if *calls != 1 {
		t.Fatalf("after change: %d applies, want 1", *calls)
	}
	if ch := recordConsoleOrigins(context.Background(), dir, o); ch != nil {
		t.Error("unchanged set started an apply")
	}
	wait(recordConsoleOrigins(context.Background(), dir, nil))
	if *calls != 2 {
		t.Errorf("after removal: %d applies, want 2", *calls)
	}
	if ch := recordConsoleOrigins(context.Background(), dir, nil); ch != nil {
		t.Error("removal when absent started an apply")
	}
}

func TestApplyIsSkippedWithoutHexSDK(t *testing.T) {
	calls, logs := stubApply(t, false, nil)
	wait(recordConsoleOrigins(context.Background(), t.TempDir(), map[string]string{"cube-cos": "https://x"}))
	if *calls != 0 {
		t.Errorf("ran %d times without hex_sdk", *calls)
	}
	if !strings.Contains(logs.String(), "not found") {
		t.Errorf("no skip log:\n%s", logs)
	}
}

func TestAFailedApplyOnlyLogs(t *testing.T) {
	_, logs := stubApply(t, true, errors.New("exit status 1"))
	wait(recordConsoleOrigins(context.Background(), t.TempDir(), map[string]string{"cube-cos": "https://x"}))
	if !strings.Contains(logs.String(), "apply failed: exit status 1: boom") {
		t.Errorf("failure not logged:\n%s", logs)
	}
}
