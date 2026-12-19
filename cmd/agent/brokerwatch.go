package main

import (
	"context"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bigstack-oss/cube-advisor-agent/internal/broker"
	"github.com/bigstack-oss/cube-advisor-agent/pkg/tunnelproto"
)

// brokerWatchEvery is how often the served brokers and app-framework are
// looked at again.
const brokerWatchEvery = time.Minute

var (
	brokersMu sync.Mutex
	// servedBrokers is set once the brokers are serving.
	servedBrokers []string
)

// setServedBrokers records the served set and says whether it changed.
func setServedBrokers(b []string) bool {
	brokersMu.Lock()
	defer brokersMu.Unlock()
	if slices.Equal(servedBrokers, b) {
		return false
	}
	servedBrokers = b
	return true
}

func currentBrokers() []string {
	brokersMu.Lock()
	defer brokersMu.Unlock()
	return slices.Clone(servedBrokers)
}

// brokersNow is the set the node can serve now.
func brokersNow(brk *broker.Server) []string {
	b := []string{"prom", "ceph-ro", "host-ro", "net-ro"}
	if broker.PeerReadsAvailable() {
		b = append(b, tunnelproto.PeerReadsBroker, tunnelproto.PeerFactsBroker)
	}
	if brk.OpenStack != nil {
		b = append(b, "os-ro")
	}
	if broker.KubeAvailable() {
		b = append(b, "kube-ro")
	}
	if brk.Appfw != nil && broker.AppfwAvailable() {
		b = append(b, tunnelproto.AppfwBroker)
	}
	return b
}

// appfwStatuser is broker.Appfw as the watch uses it.
type appfwStatuser interface {
	Status(ctx context.Context) broker.AppfwStatus
}

// watchBrokers looks at the brokers every interval: a changed set is
// recorded and signalled on changed, and while appfw-ro is served
// app-framework is probed, which logs each change of its state.
func watchBrokers(ctx context.Context, every time.Duration, now func() []string, appfw appfwStatuser, changed chan<- struct{}) {
	look := func() {
		b := now()
		if setServedBrokers(b) {
			log.Printf("agent: serving brokers %s", strings.Join(b, ", "))
			select {
			case changed <- struct{}{}:
			default:
			}
		}
		if appfw != nil && slices.Contains(b, tunnelproto.AppfwBroker) {
			appfw.Status(ctx)
		}
	}
	look()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			look()
		}
	}
}
