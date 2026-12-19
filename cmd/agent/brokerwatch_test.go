package main

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/bigstack-oss/cube-advisor-agent/internal/broker"
	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnelproto"
)

type countingAppfw struct {
	mu sync.Mutex
	n  int
}

func (c *countingAppfw) Status(context.Context) broker.AppfwStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
	return broker.AppfwStatus{State: broker.AppfwReady}
}

func (c *countingAppfw) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// At boot k3s comes up after the agent: appfw-ro is advertised once it can
// be served, the change is signalled so the agent reconnects with it, and
// app-framework is then probed on every look (CONSOLE-R10).
func TestWatchBrokersAdvertisesAppfwOnceK3sIsUp(t *testing.T) {
	defer setServedBrokers(nil)
	base := []string{"prom", "ceph-ro", "host-ro", "net-ro"}
	setServedBrokers(base)
	var mu sync.Mutex
	up := false
	now := func() []string {
		mu.Lock()
		defer mu.Unlock()
		if up {
			return append(slices.Clone(base), "kube-ro", tunnelproto.AppfwBroker)
		}
		return base
	}
	fw := &countingAppfw{}
	changed := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchBrokers(ctx, 5*time.Millisecond, now, fw, changed)

	time.Sleep(30 * time.Millisecond)
	select {
	case <-changed:
		t.Fatal("signalled a change while the set was unchanged")
	default:
	}
	if fw.calls() != 0 {
		t.Fatalf("probed app-framework %d times before appfw-ro was served", fw.calls())
	}
	if slices.Contains(helloFor("c", "f").Brokers, tunnelproto.AppfwBroker) {
		t.Fatal("hello named appfw-ro before k3s was up")
	}

	mu.Lock()
	up = true
	mu.Unlock()
	select {
	case <-changed:
	case <-time.After(2 * time.Second):
		t.Fatal("no change signalled once k3s was up")
	}
	if got := helloFor("c", "f").Brokers; !slices.Contains(got, tunnelproto.AppfwBroker) || !slices.Contains(got, "kube-ro") {
		t.Fatalf("hello brokers = %v, want kube-ro and appfw-ro", got)
	}
	deadline := time.Now().Add(2 * time.Second)
	for fw.calls() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if fw.calls() < 2 {
		t.Fatalf("app-framework probed %d times, want it re-probed", fw.calls())
	}
}

func TestSetServedBrokersSaysWhetherItChanged(t *testing.T) {
	defer setServedBrokers(nil)
	if !setServedBrokers([]string{"prom"}) || setServedBrokers([]string{"prom"}) || !setServedBrokers([]string{"prom", "kube-ro"}) {
		t.Fatal("setServedBrokers misreports a change")
	}
}
