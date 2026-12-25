// Package storageprobe writes, reads and removes a few small Ceph objects to
// time them (INSIGHT-R14). Every bound is fixed here: whoever starts a probe
// chooses only its id.
//
// Order of safety: refuse unless storage is healthy and has room; note the
// pool on disk before the first write; remove what was written on a budget of
// its own, whatever happened; list the test area to prove it is empty; and
// refuse to write at all while an earlier probe's objects are still there.
package storageprobe

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// What a probe may write, where and for how long.
const (
	Objects     = 8
	ObjectBytes = 1 << 20
	// Namespace is the test area: a RADOS namespace of its own, which RBD
	// images and CephFS never use.
	Namespace = "advisor-probe"
	prefix    = "advisor-probe-"

	opTimeout    = 5 * time.Second
	ioBudget     = 25 * time.Second
	cleanBudget  = 30 * time.Second
	guardTimeout = 15 * time.Second
	// MaxUsed refuses a cluster or pool at or over this share of its space.
	MaxUsed = 0.70
	// maxLeft is the most leftovers a sweep removes by itself; more were not
	// left by this probe.
	maxLeft = 64
	// busyFor is how long another node's fresh objects mean a probe is running.
	busyFor = 10 * time.Minute

	keepRuns    = 60
	baselineMin = 7
)

// DefaultDir holds the note of an unfinished run and this node's own timings.
const DefaultDir = "/var/lib/cube-advisor-agent/storage-probe"

//go:embed io.py
var ioScript string

// IDPattern is a run id: it goes into object names.
var IDPattern = regexp.MustCompile(`^[a-z0-9]{4,40}$`)

var objectName = regexp.MustCompile(`^advisor-probe-([0-9]{10})-[a-z0-9]{4,40}-[0-9]{1,2}$`)

// Results.
const (
	Done    = "done"
	Refused = "refused" // nothing was written
	Failed  = "failed"
)

// Reasons a probe is refused, as codes: they leave the node.
const (
	ReasonBusy      = "busy"
	ReasonNoCeph    = "no-ceph"
	ReasonUnhealthy = "unhealthy"
	ReasonFull      = "nearly-full"
	ReasonNoPool    = "no-pool"
	ReasonLeftovers = "leftovers"
	ReasonState     = "state"
	ReasonIO        = "io"
)

// Result is what a run prints. Baselines are this node's earlier runs' medians.
type Result struct {
	ID     string `json:"id"`
	Result string `json:"result"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
	Pool   string `json:"pool,omitempty"`
	// Written is how many objects were tried; Left how many are still there,
	// -1 when that could not be read.
	Written       int     `json:"written"`
	Left          int     `json:"left"`
	WriteMS       float64 `json:"write_ms,omitempty"`
	ReadMS        float64 `json:"read_ms,omitempty"`
	BaselineWrite float64 `json:"baseline_write_ms,omitempty"`
	BaselineRead  float64 `json:"baseline_read_ms,omitempty"`
	BaselineRuns  int     `json:"baseline_runs,omitempty"`
	// Prev is the run before this one, so one slow moment is not a finding.
	PrevWrite float64 `json:"prev_write_ms,omitempty"`
	PrevRead  float64 `json:"prev_read_ms,omitempty"`
}

// Runner runs one command and returns its standard output.
type Runner func(ctx context.Context, stdin string, argv ...string) ([]byte, error)

// Probe runs storage probes on this node.
type Probe struct {
	Dir string
	Run Runner
	Now func() time.Time
}

// New is the node's own probe.
func New() *Probe { return &Probe{Dir: DefaultDir, Run: run, Now: time.Now} }

func run(ctx context.Context, stdin string, argv ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(stdin)
	// Its own group: a signal to the probe must not reach the write in hand.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		// The last line: a Python traceback names its cause there.
		lines := strings.Split(strings.TrimSpace(string(ee.Stderr)), "\n")
		err = fmt.Errorf("%s: %w: %s", argv[0], err, lines[len(lines)-1])
	}
	return out, err
}

type refusal struct{ reason, detail string }

func (r refusal) Error() string { return r.reason + ": " + r.detail }

func refuse(reason, format string, a ...any) error { return refusal{reason, fmt.Sprintf(format, a...)} }

// IsBusy says err means another probe or sweep is running on this node.
func IsBusy(err error) bool {
	var r refusal
	return errors.As(err, &r) && r.reason == ReasonBusy
}

// json runs a ceph or rados read and decodes it.
func (p *Probe) json(ctx context.Context, into any, argv ...string) error {
	ctx, cancel := context.WithTimeout(ctx, guardTimeout)
	defer cancel()
	out, err := p.Run(ctx, "", argv...)
	if err != nil {
		return err
	}
	return json.Unmarshal(out, into)
}

func cephArgs(a ...string) []string {
	return append([]string{"ceph", "--connect-timeout", "10"}, append(a, "-f", "json")...)
}

type status struct {
	Health struct {
		Status string            `json:"status"`
		Mutes  []json.RawMessage `json:"mutes"`
	} `json:"health"`
	PGMap struct {
		NumPGs int `json:"num_pgs"`
		States []struct {
			Name  string `json:"state_name"`
			Count int    `json:"count"`
		} `json:"pgs_by_state"`
	} `json:"pgmap"`
}

// healthy refuses unless health is OK with nothing muted and every PG is
// active and clean.
func (p *Probe) healthy(ctx context.Context) error {
	var s status
	if err := p.json(ctx, &s, cephArgs("status")...); err != nil {
		return refuse(ReasonNoCeph, "storage status could not be read: %v", err)
	}
	if s.Health.Status != "HEALTH_OK" {
		return refuse(ReasonUnhealthy, "storage health is %q", s.Health.Status)
	}
	if len(s.Health.Mutes) > 0 {
		return refuse(ReasonUnhealthy, "a storage health warning is muted")
	}
	clean := 0
	for _, st := range s.PGMap.States {
		switch st.Name {
		case "active+clean", "active+clean+scrubbing", "active+clean+scrubbing+deep":
			clean += st.Count
		default:
			return refuse(ReasonUnhealthy, "%d placement groups are %s", st.Count, st.Name)
		}
	}
	if clean == 0 || clean != s.PGMap.NumPGs {
		return refuse(ReasonUnhealthy, "%d of %d placement groups are active and clean", clean, s.PGMap.NumPGs)
	}
	return nil
}

type pool struct {
	ID        int                        `json:"pool_id"`
	Name      string                     `json:"pool_name"`
	Type      int                        `json:"type"`
	CacheMode string                     `json:"cache_mode"`
	TierOf    int                        `json:"tier_of"`
	Tiers     []int                      `json:"tiers"`
	MaxBytes  int64                      `json:"quota_max_bytes"`
	MaxObj    int64                      `json:"quota_max_objects"`
	Snaps     []json.RawMessage          `json:"pool_snaps"`
	Apps      map[string]json.RawMessage `json:"application_metadata"`
}

// pickPool is the cluster's first plain replicated RBD pool with room. One copy
// is enough: the probe's objects hold nothing worth a second (single node).
func (p *Probe) pickPool(ctx context.Context) (string, error) {
	var df struct {
		Stats struct {
			Used float64 `json:"total_used_raw_ratio"`
		} `json:"stats"`
		Pools []struct {
			Name  string `json:"name"`
			Stats struct {
				Used float64 `json:"percent_used"`
				Free int64   `json:"max_avail"`
			} `json:"stats"`
		} `json:"pools"`
	}
	if err := p.json(ctx, &df, cephArgs("df")...); err != nil {
		return "", refuse(ReasonNoCeph, "storage use could not be read: %v", err)
	}
	if df.Stats.Used >= MaxUsed {
		return "", refuse(ReasonFull, "storage is %.0f%% used", df.Stats.Used*100)
	}
	var pools []pool
	if err := p.json(ctx, &pools, cephArgs("osd", "pool", "ls", "detail")...); err != nil {
		return "", refuse(ReasonNoCeph, "the pools could not be read: %v", err)
	}
	slices.SortFunc(pools, func(a, b pool) int { return a.ID - b.ID })
	full := false
	for _, c := range pools {
		_, rbd := c.Apps["rbd"]
		if c.Type != 1 || !rbd || strings.HasPrefix(c.Name, ".") || strings.HasPrefix(c.Name, "-") ||
			c.CacheMode != "none" && c.CacheMode != "" || c.TierOf > -1 || len(c.Tiers) > 0 ||
			c.MaxBytes > 0 || c.MaxObj > 0 || len(c.Snaps) > 0 {
			continue
		}
		for _, d := range df.Pools {
			if d.Name != c.Name {
				continue
			}
			if d.Stats.Used < MaxUsed && d.Stats.Free > 1<<30 {
				return c.Name, nil
			}
			full = true
		}
	}
	if full {
		return "", refuse(ReasonFull, "every pool a probe may use is %.0f%% used or more", MaxUsed*100)
	}
	return "", refuse(ReasonNoPool, "no plain replicated RBD pool to probe")
}

// left lists the test area. Anything not named by a probe stops everything.
func (p *Probe) left(ctx context.Context, pool string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, guardTimeout)
	defer cancel()
	out, err := p.Run(ctx, "", "rados", "-p", pool, "-N", Namespace, "ls")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, n := range strings.Split(string(out), "\n") {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		if !objectName.MatchString(n) {
			return nil, refuse(ReasonLeftovers, "the test area holds an object no probe wrote")
		}
		names = append(names, n)
	}
	if len(names) > maxLeft {
		return nil, refuse(ReasonLeftovers, "the test area holds %d objects, more than probes leave", len(names))
	}
	return names, nil
}

// clean removes every probe object from the test area and returns how many
// are still there, -1 when that could not be read. It never touches a name a
// probe did not write.
func (p *Probe) clean(ctx context.Context, pool string) (int, error) {
	names, err := p.left(ctx, pool)
	if err != nil {
		return -1, err
	}
	for _, n := range names {
		rctx, cancel := context.WithTimeout(ctx, opTimeout)
		_, _ = p.Run(rctx, "", "rados", "-p", pool, "-N", Namespace, "rm", n)
		cancel()
	}
	if len(names) == 0 {
		return 0, nil
	}
	if names, err = p.left(ctx, pool); err != nil {
		return -1, err
	}
	return len(names), nil
}

// ---- the note of an unfinished run ----

type note struct {
	Pool string `json:"pool"`
	ID   string `json:"id"`
}

func (p *Probe) notePath() string { return filepath.Join(p.Dir, "unfinished.json") }

func (p *Probe) readNote() (note, bool, error) {
	b, err := os.ReadFile(p.notePath())
	if errors.Is(err, os.ErrNotExist) {
		return note{}, false, nil
	}
	var n note
	if err == nil {
		err = json.Unmarshal(b, &n)
	}
	if err == nil && (n.Pool == "" || strings.HasPrefix(n.Pool, "-")) {
		err = errors.New("no pool")
	}
	return n, err == nil, err
}

// writeFile replaces path, synced, so a power loss keeps the old or the new.
func (p *Probe) writeFile(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	return err
}

// lock keeps one probe or sweep at a time on this node.
func (p *Probe) lock() (func(), error) {
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		return nil, refuse(ReasonState, "%v", err)
	}
	f, err := os.OpenFile(filepath.Join(p.Dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, refuse(ReasonState, "%v", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, refuse(ReasonBusy, "a probe is already running on this node")
	}
	return func() { _ = f.Close() }, nil
}

// Clean removes what an interrupted run left. It writes nothing and does
// nothing when this node's last run finished.
func (p *Probe) Clean(ctx context.Context) (Result, error) {
	unlock, err := p.lock()
	if err != nil {
		return Result{}, err
	}
	defer unlock()
	n, ok, err := p.readNote()
	if err != nil || !ok {
		return Result{Result: Done}, err
	}
	left, err := p.finish(ctx, n.Pool)
	res := Result{ID: n.ID, Result: Done, Pool: n.Pool, Left: left}
	if left != 0 {
		res.Result, res.Reason = Failed, ReasonLeftovers
	}
	return res, err
}

// finish empties the test area and, once it is seen empty, drops the note.
func (p *Probe) finish(ctx context.Context, pool string) (int, error) {
	left, err := p.clean(ctx, pool)
	if left == 0 && err == nil {
		err = os.Remove(p.notePath())
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	}
	return left, err
}

// ---- the run ----

// Do runs one probe. Cancelling ctx stops the reads and writes; what was
// written is still removed, on its own budget.
func (p *Probe) Do(ctx context.Context, id string) Result {
	res := Result{ID: id, Result: Refused}
	stop := func(err error) Result {
		var r refusal
		if errors.As(err, &r) {
			res.Reason, res.Detail = r.reason, r.detail
		} else {
			res.Reason, res.Detail = ReasonState, err.Error()
		}
		return res
	}
	if !IDPattern.MatchString(id) {
		return stop(refuse(ReasonState, "bad run id"))
	}
	unlock, err := p.lock()
	if err != nil {
		return stop(err)
	}
	defer unlock()
	if err := p.healthy(ctx); err != nil {
		return stop(err)
	}
	pool, err := p.pickPool(ctx)
	if err != nil {
		return stop(err)
	}
	res.Pool = pool
	// Another node's fresh objects mean its probe is running now.
	names, err := p.left(ctx, pool)
	if err != nil {
		return stop(asRefusal(err))
	}
	now := p.Now()
	for _, n := range names {
		at, _ := strconv.ParseInt(objectName.FindStringSubmatch(n)[1], 10, 64)
		if age := now.Sub(time.Unix(at, 0)); age < busyFor && age > -busyFor {
			return stop(refuse(ReasonBusy, "another probe wrote to the test area %s ago", age.Round(time.Second)))
		}
	}
	// Clear what earlier runs left, here and in the pool the note names.
	sweep := []string{pool}
	if n, ok, err := p.readNote(); err != nil {
		return stop(refuse(ReasonState, "the note of the last run: %v", err))
	} else if ok && n.Pool != pool {
		sweep = append(sweep, n.Pool)
	}
	for _, pl := range sweep {
		if left, err := p.finish(ctx, pl); err != nil || left != 0 {
			res.Left = left
			return stop(refuse(ReasonLeftovers, "an earlier probe's objects could not be removed from pool %s", pl))
		}
	}
	if ctx.Err() != nil {
		return stop(refuse(ReasonState, "stopped before it wrote"))
	}
	if err := p.writeFile(p.notePath(), note{Pool: pool, ID: id}); err != nil {
		return stop(refuse(ReasonState, "the note of this run: %v", err))
	}

	// From here on something may have been written: clean up whatever happens.
	res.Result, res.Written = Failed, Objects
	ioCtx, cancel := context.WithTimeout(ctx, ioBudget)
	out, runErr := p.Run(ioCtx, ioScript, "python3", "-I", "-", pool, Namespace, fmt.Sprintf("%s%d-%s", prefix, now.Unix(), id),
		strconv.Itoa(Objects), strconv.Itoa(ObjectBytes), fmt.Sprint(opTimeout.Seconds()), fmt.Sprint((ioBudget - opTimeout).Seconds()))
	cancel()
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanBudget)
	defer cancel()
	left, cleanErr := p.clean(cleanCtx, pool)
	res.Left = left

	var timed struct {
		Write []float64 `json:"write_ms"`
		Read  []float64 `json:"read_ms"`
		Error string    `json:"error"`
	}
	switch {
	case runErr != nil:
		res.Reason, res.Detail = ReasonIO, "the test did not finish: "+runErr.Error()
	case json.Unmarshal(out, &timed) != nil:
		res.Reason, res.Detail = ReasonIO, "the test gave no reading"
	case timed.Error != "":
		res.Reason, res.Detail = ReasonIO, timed.Error
	case len(timed.Write) != Objects || len(timed.Read) != Objects:
		res.Reason, res.Detail = ReasonIO, "the test gave a partial reading"
	}
	if left != 0 {
		res.Reason, res.Detail = ReasonLeftovers, "test objects are still in the test area"
		if cleanErr != nil {
			res.Detail += ": " + cleanErr.Error()
		}
	}
	// A failed run keeps its note: a write cut off may still land later, so the
	// agent clears the test area once more.
	if res.Reason != "" {
		return res
	}
	if err := os.Remove(p.notePath()); err != nil {
		res.Reason, res.Detail = ReasonState, err.Error()
		return res
	}
	res.Result, res.WriteMS, res.ReadMS = Done, median(timed.Write), median(timed.Read)
	p.compare(&res)
	return res
}

func asRefusal(err error) error {
	var r refusal
	if errors.As(err, &r) {
		return r
	}
	return refuse(ReasonNoCeph, "the test area could not be listed: %v", err)
}

func median(v []float64) float64 {
	s := slices.Clone(v)
	slices.Sort(s)
	if n := len(s); n%2 == 0 {
		return (s[n/2-1] + s[n/2]) / 2
	}
	return s[len(s)/2]
}

type past struct {
	At    int64   `json:"at"`
	Pool  string  `json:"pool"`
	Write float64 `json:"write_ms"`
	Read  float64 `json:"read_ms"`
}

// compare adds this node's own baseline and keeps this run on the node; the
// timings are not the Advisor's to store.
func (p *Probe) compare(res *Result) {
	path := filepath.Join(p.Dir, "runs.json")
	var runs []past
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &runs)
	}
	var w, r []float64
	for _, x := range runs {
		if x.Pool == res.Pool {
			w, r = append(w, x.Write), append(r, x.Read)
		}
	}
	if n := len(w); n > 0 {
		res.PrevWrite, res.PrevRead = w[n-1], r[n-1]
	}
	if len(w) >= baselineMin {
		res.BaselineWrite, res.BaselineRead, res.BaselineRuns = median(w), median(r), len(w)
	}
	runs = append(runs, past{At: p.Now().Unix(), Pool: res.Pool, Write: res.WriteMS, Read: res.ReadMS})
	if len(runs) > keepRuns {
		runs = runs[len(runs)-keepRuns:]
	}
	_ = p.writeFile(path, runs)
}
