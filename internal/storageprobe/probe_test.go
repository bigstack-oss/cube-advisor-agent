package storageprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const okStatus = `{"health":{"status":"HEALTH_OK","mutes":[]},"pgmap":{"num_pgs":65,"pgs_by_state":[{"state_name":"active+clean","count":64},{"state_name":"active+clean+scrubbing","count":1}]}}`
const okDF = `{"stats":{"total_used_raw_ratio":0.3},"pools":[{"name":".mgr","stats":{"percent_used":0,"max_avail":9000000000000}},{"name":"cinder-volumes","stats":{"percent_used":0.4,"max_avail":9000000000000}}]}`
const okPools = `[{"pool_id":4,"pool_name":"cinder-volumes","type":1,"size":3,"cache_mode":"none","tier_of":-1,"tiers":[],"quota_max_bytes":0,"quota_max_objects":0,"pool_snaps":[],"application_metadata":{"rbd":{}}}]`

// fakeCeph is a cluster whose test area is objects.
type fakeCeph struct {
	status, df, pools string
	objects           map[string][]string // pool -> names in the namespace
	io                func(ctx context.Context, f *fakeCeph, pool, prefix string) ([]byte, error)
	rmFails           bool
	lsFails           bool
	calls             []string
	wrote             int
}

func (f *fakeCeph) run(ctx context.Context, stdin string, argv ...string) ([]byte, error) {
	line := strings.Join(argv, " ")
	f.calls = append(f.calls, line)
	switch {
	case strings.Contains(line, " status "):
		return []byte(f.status), nil
	case strings.Contains(line, " df "):
		return []byte(f.df), nil
	case strings.Contains(line, "pool ls detail"):
		return []byte(f.pools), nil
	case argv[0] == "rados":
		if argv[1] != "-p" || argv[3] != "-N" || argv[4] != Namespace {
			return nil, fmt.Errorf("outside the test area: %s", line)
		}
		pool := argv[2]
		if argv[5] == "ls" {
			if f.lsFails {
				return nil, errors.New("timed out")
			}
			return []byte(strings.Join(f.objects[pool], "\n") + "\n"), nil
		}
		if argv[5] == "rm" && !f.rmFails && ctx.Err() == nil {
			f.objects[pool] = slices.DeleteFunc(f.objects[pool], func(n string) bool { return n == argv[6] })
		}
		return nil, nil
	case argv[0] == "python3":
		f.wrote++
		return f.io(ctx, f, argv[3], argv[5])
	}
	return nil, fmt.Errorf("unexpected command %q", line)
}

func putAll(f *fakeCeph, pool, pre string) {
	for i := range Objects {
		f.objects[pool] = append(f.objects[pool], fmt.Sprintf("%s-%d", pre, i))
	}
}

func timings(ms float64) []byte {
	v := slices.Repeat([]float64{ms}, Objects)
	b, _ := json.Marshal(map[string]any{"write_ms": v, "read_ms": v, "error": ""})
	return b
}

func newProbe(t *testing.T) (*Probe, *fakeCeph) {
	f := &fakeCeph{status: okStatus, df: okDF, pools: okPools, objects: map[string][]string{},
		io: func(_ context.Context, f *fakeCeph, pool, pre string) ([]byte, error) {
			putAll(f, pool, pre)
			return timings(4), nil
		}}
	return &Probe{Dir: t.TempDir(), Run: f.run, Now: func() time.Time { return time.Unix(1800000000, 0) }}, f
}

func (f *fakeCeph) held() int {
	n := 0
	for _, o := range f.objects {
		n += len(o)
	}
	return n
}

// behaviour: INSIGHT-R14b
func TestAProbeRemovesWhatItWrote(t *testing.T) {
	p, f := newProbe(t)
	res := p.Do(context.Background(), "run1")
	if res.Result != Done || res.Pool != "cinder-volumes" || res.Written != 8 || res.Left != 0 || res.WriteMS != 4 {
		t.Fatalf("result = %+v", res)
	}
	if f.held() != 0 {
		t.Fatalf("still there: %v", f.objects)
	}
	if _, err := os.Stat(p.notePath()); !os.IsNotExist(err) {
		t.Fatalf("the note stays after a clean run: %v", err)
	}
	// Seven earlier runs make a baseline, kept on this node only.
	for range 7 {
		res = p.Do(context.Background(), "run1")
	}
	if res.BaselineRuns != 7 || res.BaselineWrite != 4 || res.PrevRead != 4 {
		t.Fatalf("baseline = %+v", res)
	}
}

// fakeRados stands in for the rados module; like Ceph it takes only whole
// seconds for a timeout.
const fakeRados = `
import sys, types
class IO:
    def __init__(self): self.o = {}
    def set_namespace(self, ns): pass
    def write_full(self, n, d): self.o[n] = d
    def read(self, n, size): return self.o[n]
    def remove_object(self, n): del self.o[n]
class Rados:
    def __init__(self, conffile, conf):
        for k, v in conf.items():
            if not v.isdigit(): raise ValueError("invalid argument %s=%s" % (k, v))
        if len(conf) != 3: raise ValueError("timeouts are missing")
    def connect(self): pass
    def open_ioctx(self, pool): return IO()
m = types.ModuleType("rados"); m.Rados = Rados; sys.modules["rados"] = m
`

// The real script runs, with the arguments a probe gives it.
// behaviour: INSIGHT-R14b
func TestTheTimingScriptRuns(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	p, f := newProbe(t)
	fake := p.Run
	p.Run = func(ctx context.Context, stdin string, argv ...string) ([]byte, error) {
		if argv[0] == "python3" {
			return run(ctx, fakeRados+stdin, argv...)
		}
		return fake(ctx, stdin, argv...)
	}
	if res := p.Do(context.Background(), "run1"); res.Result != Done || f.held() != 0 {
		t.Fatalf("result = %+v", res)
	}
	_, err := run(context.Background(), "raise ValueError('the cause')", "python3", "-I", "-")
	if err == nil || !strings.HasSuffix(err.Error(), "ValueError: the cause") {
		t.Fatalf("err = %v, want the cause of the traceback", err)
	}
}

// A single-node cluster keeps one copy of everything.
// behaviour: INSIGHT-R14
func TestAProbeRunsOnAPoolWithOneCopy(t *testing.T) {
	p, f := newProbe(t)
	f.pools = strings.Replace(okPools, `"size":3`, `"size":1`, 1)
	if res := p.Do(context.Background(), "run1"); res.Result != Done || res.Pool != "cinder-volumes" || f.held() != 0 {
		t.Fatalf("result = %+v, %d objects held", res, f.held())
	}
}

func TestAProbeIsRefusedBeforeItWrites(t *testing.T) {
	pool := func(old, new string) func(*fakeCeph) {
		return func(f *fakeCeph) { f.pools = strings.Replace(okPools, old, new, 1) }
	}
	for name, c := range map[string]struct {
		set  func(*fakeCeph)
		want string
	}{
		"warning":       {func(f *fakeCeph) { f.status = strings.Replace(okStatus, "HEALTH_OK", "HEALTH_WARN", 1) }, ReasonUnhealthy},
		"muted":         {func(f *fakeCeph) { f.status = strings.Replace(okStatus, `"mutes":[]`, `"mutes":[{"code":"X"}]`, 1) }, ReasonUnhealthy},
		"recovering":    {func(f *fakeCeph) { f.status = strings.Replace(okStatus, "clean+scrubbing", "undersized+degraded", 1) }, ReasonUnhealthy},
		"pgs missing":   {func(f *fakeCeph) { f.status = strings.Replace(okStatus, `"num_pgs":65`, `"num_pgs":66`, 1) }, ReasonUnhealthy},
		"empty status":  {func(f *fakeCeph) { f.status = `{}` }, ReasonUnhealthy},
		"no status":     {func(f *fakeCeph) { f.status = `` }, ReasonNoCeph},
		"cluster full":  {func(f *fakeCeph) { f.df = strings.Replace(okDF, "0.3", "0.70", 1) }, ReasonFull},
		"pool full":     {func(f *fakeCeph) { f.df = strings.Replace(okDF, "0.4", "0.7", 1) }, ReasonFull},
		"no room":       {func(f *fakeCeph) { f.df = strings.ReplaceAll(okDF, "9000000000000", "9000") }, ReasonFull},
		"erasure coded": {pool(`"type":1`, `"type":3`), ReasonNoPool},
		"cache tier":    {pool(`"tiers":[]`, `"tiers":[9]`), ReasonNoPool},
		"quota":         {pool(`"quota_max_bytes":0`, `"quota_max_bytes":5`), ReasonNoPool},
		"not rbd":       {pool(`"rbd"`, `"rgw"`), ReasonNoPool},
		"cannot list":   {func(f *fakeCeph) { f.lsFails = true }, ReasonNoCeph},
		"foreign object": {func(f *fakeCeph) {
			f.objects["cinder-volumes"] = []string{"rbd_data.1"}
		}, ReasonLeftovers},
		"another node's run": {func(f *fakeCeph) {
			f.objects["cinder-volumes"] = []string{"advisor-probe-1799999990-other-0"}
		}, ReasonBusy},
		"leftovers stay": {func(f *fakeCeph) {
			f.rmFails, f.objects["cinder-volumes"] = true, []string{"advisor-probe-1700000000-old1-0"}
		}, ReasonLeftovers},
	} {
		t.Run(name, func(t *testing.T) {
			p, f := newProbe(t)
			c.set(f)
			res := p.Do(context.Background(), "run1")
			if res.Result != Refused || res.Reason != c.want || f.wrote != 0 || res.Written != 0 {
				t.Fatalf("result = %+v, wrote %d; want refused %s", res, f.wrote, c.want)
			}
			if name == "foreign object" && f.held() != 1 {
				t.Fatal("removed an object no probe wrote")
			}
		})
	}
}

func TestAnOldLeftoverIsRemovedBeforeTheNextRun(t *testing.T) {
	p, f := newProbe(t)
	f.objects["cinder-volumes"] = []string{"advisor-probe-1700000000-old1-0"}
	if res := p.Do(context.Background(), "run1"); res.Result != Done || f.held() != 0 {
		t.Fatalf("result = %+v, objects %v", res, f.objects)
	}
}

func TestAFailedOrInterruptedRunStillCleansUp(t *testing.T) {
	for name, cut := range map[string]func(cancel func()) ([]byte, error){
		"write failed": func(func()) ([]byte, error) {
			return []byte(`{"write_ms":[4],"read_ms":[],"error":"TimedOut"}`), nil
		},
		"killed":          func(func()) ([]byte, error) { return nil, errors.New("signal: killed") },
		"connection lost": func(cancel func()) ([]byte, error) { cancel(); return nil, context.Canceled },
	} {
		t.Run(name, func(t *testing.T) {
			p, f := newProbe(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f.io = func(_ context.Context, f *fakeCeph, pool, pre string) ([]byte, error) {
				putAll(f, pool, pre)
				return cut(cancel)
			}
			res := p.Do(ctx, "run1")
			if res.Result != Failed || res.Reason != ReasonIO || res.Left != 0 || f.held() != 0 {
				t.Fatalf("result = %+v, objects %v", res, f.objects)
			}
			// A write that lands late is cleared by the agent's own sweep.
			f.objects["cinder-volumes"] = []string{"advisor-probe-1800000000-run1-7"}
			if _, err := p.Clean(context.Background()); err != nil || f.held() != 0 {
				t.Fatalf("sweep: %v, objects %v", err, f.objects)
			}
			if _, err := os.Stat(p.notePath()); !os.IsNotExist(err) {
				t.Fatal("the note stays after the sweep")
			}
		})
	}
}

func TestObjectsThatCannotBeRemovedAreReportedAndStopTheNextRun(t *testing.T) {
	p, f := newProbe(t)
	f.rmFails = true
	if res := p.Do(context.Background(), "run1"); res.Result != Failed || res.Reason != ReasonLeftovers || res.Left != 8 {
		t.Fatalf("result = %+v", res)
	}
	p.Now = func() time.Time { return time.Unix(1800086400, 0) }
	if res := p.Do(context.Background(), "run2"); res.Result != Refused || res.Reason != ReasonLeftovers || f.wrote != 1 {
		t.Fatalf("second run = %+v, wrote %d times", res, f.wrote)
	}
}

func TestTheSweepDoesNothingWithoutAnUnfinishedRun(t *testing.T) {
	p, f := newProbe(t)
	if _, err := p.Clean(context.Background()); err != nil || len(f.calls) != 0 {
		t.Fatalf("err %v, calls %v", err, f.calls)
	}
}

func TestOneProbeAtATimeOnANode(t *testing.T) {
	p, f := newProbe(t)
	unlock, err := p.lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if res := p.Do(context.Background(), "run1"); res.Reason != ReasonBusy || f.wrote != 0 {
		t.Fatalf("result = %+v", res)
	}
	if _, err := p.Clean(context.Background()); !IsBusy(err) {
		t.Fatalf("sweep during a run: %v", err)
	}
}

// The script against a stand-in librados: bounded, checked, and removed even
// when a write fails.
func TestTheScriptIsBoundedAndCleansUp(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	const fake = `
import sys, types, atexit, json
m = types.ModuleType("rados"); LOG = {"put": 0, "max": 0, "ns": "", "bytes": 0}
class Io:
    def __init__(s): s.o = {}
    def set_namespace(s, n): LOG["ns"] = n
    def write_full(s, n, d):
        s.o[n] = d; LOG["put"] += 1; LOG["bytes"] += len(d)
        if LOG["put"] == FAIL_AT: raise IOError("timed out")
    def read(s, n, l): return BAD or s.o[n][:l]
    def remove_object(s, n): del s.o[n]
class Rados:
    def __init__(s, conffile, conf): s.io = Io(); m.io = s.io; assert conf["rados_osd_op_timeout"]
    def connect(s): pass
    def open_ioctx(s, p): return s.io
m.Rados = Rados; sys.modules["rados"] = m
atexit.register(lambda: open(LOGFILE, "w").write(json.dumps(dict(LOG, left=len(m.io.o)))))
`
	for name, c := range map[string]struct {
		failAt, bad string
		puts        int
		wantErr     bool
	}{
		"ok": {"0", "b''", 8, false}, "write fails": {"3", "b''", 3, true}, "bad read": {"0", "b'x'", 8, true},
	} {
		t.Run(name, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "log")
			script := fmt.Sprintf("FAIL_AT=%s\nBAD=%s\nLOGFILE=%q\n", c.failAt, c.bad, log) + fake + ioScript
			out, err := run(context.Background(), script, "python3", "-I", "-", "pool", Namespace, "advisor-probe-1-x",
				"8", "1048576", "5", "20")
			if err != nil {
				t.Fatal(err)
			}
			var got struct {
				Write []float64 `json:"write_ms"`
				Error string    `json:"error"`
			}
			if err := json.Unmarshal(out, &got); err != nil || (got.Error != "") != c.wantErr {
				t.Fatalf("out %s, err %v", out, err)
			}
			var l struct {
				Put, Bytes, Left int
				NS               string
			}
			b, _ := os.ReadFile(log)
			if err := json.Unmarshal(b, &l); err != nil || l.Left != 0 || l.Put != c.puts || l.NS != Namespace || l.Bytes > Objects*ObjectBytes {
				t.Fatalf("log %s, err %v", b, err)
			}
		})
	}
}
