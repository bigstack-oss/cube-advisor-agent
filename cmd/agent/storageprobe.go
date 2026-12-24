package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bigstack-oss/cube-advisor-agent/internal/storageprobe"
)

// storageProbeCmd is `cube-advisor-agent storage-probe run|clean`. The Advisor
// runs it through the recorded console, under the cluster's action level.
// What it writes is fixed in internal/storageprobe.
func storageProbeCmd(args []string) int {
	if len(args) < 1 {
		return storageProbeUsage()
	}
	fs := flag.NewFlagSet("storage-probe "+args[0], flag.ContinueOnError)
	id := fs.String("id", "", "the run's id")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
		return exitUsage
	}
	// A lost console must not end the run before it has cleaned up.
	signal.Ignore(syscall.SIGPIPE)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	p := storageprobe.New()
	var res storageprobe.Result
	switch args[0] {
	case "run":
		if !storageprobe.IDPattern.MatchString(*id) {
			fmt.Fprintln(os.Stderr, "storage-probe run: -id must be 4 to 40 lower-case letters and digits")
			return exitUsage
		}
		res = p.Do(ctx, *id)
	case "clean":
		var err error
		if res, err = p.Clean(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "storage-probe clean: %v\n", err)
			return exitFailed
		}
	default:
		return storageProbeUsage()
	}
	_ = json.NewEncoder(os.Stdout).Encode(res)
	if res.Result == storageprobe.Failed {
		return exitFailed
	}
	return exitOK
}

func storageProbeUsage() int {
	fmt.Fprintf(os.Stderr, `cube-advisor-agent storage-probe

  run   -id <id>   write, read and remove %d test objects of %d MiB in the
                   RADOS namespace %q, and print how long they took. Refused
                   unless storage health is OK and there is room
  clean            remove what an interrupted run left
`, storageprobe.Objects, storageprobe.ObjectBytes>>20, storageprobe.Namespace)
	return exitUsage
}

// sweepStorageProbe removes, at start and every hour, what a probe cut off
// left; it does nothing when the last one finished.
func sweepStorageProbe(ctx context.Context) {
	for {
		sweepProbeOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

func sweepProbeOnce(ctx context.Context) {
	res, err := storageprobe.New().Clean(ctx)
	switch {
	case storageprobe.IsBusy(err):
	case err != nil:
		fmt.Fprintf(os.Stderr, "run: storage probe leftovers: %v\n", err)
	case res.Pool != "":
		fmt.Fprintf(os.Stderr, "run: storage probe leftovers in pool %s: %d still there\n", res.Pool, res.Left)
	}
}
