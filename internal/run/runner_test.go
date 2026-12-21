package run

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/config"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/model"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/notes"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/probe"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/probe/probetest"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/pve"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/pve/pvefake"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/report"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/sanitize"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/state"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/target"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/target/targetfake"
)

const (
	gib = int64(1) << 30
	tib = int64(1) << 40
)

// fakeNotifier records what the runner asks of the notification system.
type fakeNotifier struct {
	mu       sync.Mutex
	checkErr error
	sendErr  error
	checked  int
	sent     []model.RunSummary
}

func (n *fakeNotifier) CheckTemplates(context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.checked++
	return n.checkErr
}

func (n *fakeNotifier) Send(_ context.Context, s model.RunSummary) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent = append(n.sent, s)
	return n.sendErr
}

func (n *fakeNotifier) sends() []model.RunSummary {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.sent)
}

// fakeClock is a settable clock safe for concurrent use.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// hookAPI wraps pvefake with per-storage ListBackups failures and an
// optional panic in NodeMemory.
type hookAPI struct {
	*pvefake.Fake
	listErr     map[string]error
	panicMemory bool
}

func (a *hookAPI) ListBackups(ctx context.Context, node, storage string) ([]model.Backup, error) {
	if err := a.listErr[storage]; err != nil {
		return nil, err
	}
	return a.Fake.ListBackups(ctx, node, storage)
}

func (a *hookAPI) NodeMemory(ctx context.Context, node string) (pve.NodeMemory, error) {
	if a.panicMemory {
		panic("memory boom")
	}
	return a.Fake.NodeMemory(ctx, node)
}

// hookTarget wraps targetfake to observe allocation and restores and to
// detect two jobs holding the same VMID at once.
type hookTarget struct {
	*targetfake.Fake
	mu        sync.Mutex
	allocated chan struct{} // receives after every AllocateVMID
	onRestore func(vmid int)
	held      map[int]bool
	maxHeld   int
	dupes     []int
}

func (t *hookTarget) AllocateVMID(ctx context.Context, inUse map[int]bool) (int, error) {
	v, err := t.Fake.AllocateVMID(ctx, inUse)
	if t.allocated != nil {
		t.allocated <- struct{}{}
	}
	return v, err
}

func (t *hookTarget) Restore(ctx context.Context, b model.Backup, vmid int, orig map[string]string) error {
	t.mu.Lock()
	if t.held[vmid] {
		t.dupes = append(t.dupes, vmid)
	}
	t.held[vmid] = true
	t.maxHeld = max(t.maxHeld, len(t.held))
	t.mu.Unlock()
	if t.onRestore != nil {
		t.onRestore(vmid)
	}
	return t.Fake.Restore(ctx, b, vmid, orig)
}

func (t *hookTarget) Destroy(ctx context.Context, kind model.GuestKind, vmid int, rec target.Recorded) error {
	t.mu.Lock()
	delete(t.held, vmid)
	t.mu.Unlock()
	return t.Fake.Destroy(ctx, kind, vmid, rec)
}

func (t *hookTarget) restores() []string {
	var out []string
	for _, c := range t.CallLog() {
		if strings.HasPrefix(c, "Restore ") {
			out = append(out, c)
		}
	}
	return out
}

type runFixture struct {
	t      *testing.T
	d      Deps
	api    *hookAPI
	tgt    *hookTarget
	store  *state.Store
	notif  *fakeNotifier
	clock  *fakeClock
	logBuf *bytes.Buffer
	// allowed are the volids a run may write: those it proofed (any
	// verdict but SKIPPED) and those of in-flight records a test seeded.
	allowed map[string]bool
}

// newRunFixture: VMID range [lo, hi], source storage pbs (add adds others), restore
// storage local-zfs with plenty of room, 64 GiB free node memory.
func newRunFixture(t *testing.T, lo, hi int) *runFixture {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	pf := pvefake.New()
	pf.Storage["local-zfs"] = pve.StorageStatus{Active: true, Enabled: true, Avail: 1 * tib, Total: 2 * tib}
	pf.Memory = pve.NodeMemory{Total: 128 * gib, Available: 64 * gib}

	tf := targetfake.New(lo, hi)
	tf.Boot = map[int]target.BootInfo{}
	tf.Exec = map[int]probe.Executor{}
	for v := lo; v <= hi; v++ {
		tf.Boot[v] = target.BootInfo{OS: probe.Linux}
		tf.Exec[v] = healthy()
	}

	var cfg config.Config
	cfg.Workers = 1
	cfg.Target.Node = "pve1"
	cfg.Target.API.TokenID = "pbp@pve!proof"
	cfg.Target.VMIDRange = [2]int{lo, hi}
	cfg.Sources.Storages = []string{"pbs"} // add makes any other storage a source
	cfg.Restore.Storage = "local-zfs"
	cfg.Restore.SpaceMarginPercent = 10
	cfg.Restore.BootTimeout = 5 * time.Minute
	cfg.Notify.When = "always"
	cfg.Logging.RetainRuns = 30

	clock := &fakeClock{t: now}
	var logBuf bytes.Buffer
	f := &runFixture{
		t:      t,
		api:    &hookAPI{Fake: pf},
		tgt:    &hookTarget{Fake: tf, held: map[int]bool{}},
		store:  store,
		notif:  &fakeNotifier{},
		clock:  clock,
		logBuf: &logBuf,
	}
	f.d = Deps{
		Cfg: cfg, API: f.api, Target: f.tgt, Store: store,
		Log:      slog.New(slog.NewTextHandler(&logBuf, nil)),
		Now:      clock.Now,
		Notifier: f.notif,
	}
	t.Cleanup(func() { assertWritesOnly(t, f.api.CallLog(), f.allowed) })
	return f
}

// allow lets the run write volid's attributes: a backup it proofed, or one
// whose in-flight record the test seeded for the janitor.
func (f *runFixture) allow(volid string) {
	if f.allowed == nil {
		f.allowed = map[string]bool{}
	}
	f.allowed[volid] = true
}

// assertWritesOnly checks that every SetVolumeAttrs names an allowed volid:
// the backups PBP proofed (or whose in-flight record it finished), never
// any other backup (code review I19). Calls are logged as
// "SetVolumeAttrs node storage volid guest=…".
func assertWritesOnly(t *testing.T, calls []string, allowed map[string]bool) {
	t.Helper()
	for _, c := range calls {
		f := strings.Fields(c)
		if len(f) < 4 || f[0] != "SetVolumeAttrs" {
			continue
		}
		if !allowed[f[3]] {
			t.Errorf("wrote the attributes of %s, which this run did not proof: %q", f[3], c)
		}
	}
}

// add seeds a backup of kind/vmid on storage with a 1 GiB size and an
// original config holding memory (MiB; 0 = no memory key).
func (f *runFixture) add(storage string, kind model.GuestKind, vmid, memMiB int, notesText string) model.Backup {
	b := model.Backup{
		Storage: storage, Notes: notesText, Size: gib,
		VolID: fmt.Sprintf("%s:backup/%s/%d/2026-10-18T22:00:00Z", storage, kind, vmid),
		Key:   model.GuestKey{Kind: kind, VMID: vmid},
		Time:  time.Date(2026, 10, 18, 22, 0, 0, 0, time.UTC),
	}
	f.api.Backups[storage] = append(f.api.Backups[storage], b)
	if !slices.Contains(f.d.Cfg.Sources.Storages, storage) {
		f.d.Cfg.Sources.Storages = append(f.d.Cfg.Sources.Storages, storage)
	}
	cfg := fmt.Sprintf("name: g%d\n", vmid)
	if kind == model.KindLXC {
		cfg += "unprivileged: 1\n"
	}
	if memMiB > 0 {
		cfg += fmt.Sprintf("memory: %d\n", memMiB)
	}
	f.api.BackupConfigs[b.VolID] = cfg
	return b
}

func (f *runFixture) run(ctx context.Context, opt Options) model.RunSummary {
	s := Run(ctx, f.d, opt)
	for _, r := range s.Results {
		assertPlainReason(f.t, r.Backup.Key.Label(), r.Reason)
	}
	for _, r := range s.Results {
		if r.Verdict != model.Skipped {
			f.allow(r.Backup.VolID)
		}
	}
	return s
}

// byVMID indexes results by original VMID.
func byVMID(t *testing.T, s model.RunSummary) map[int]model.GuestResult {
	t.Helper()
	m := map[int]model.GuestResult{}
	for _, r := range s.Results {
		if _, dup := m[r.Backup.Key.VMID]; dup {
			t.Errorf("duplicate result for %d", r.Backup.Key.VMID)
		}
		m[r.Backup.Key.VMID] = r
	}
	return m
}

func wantResult(t *testing.T, r model.GuestResult, v model.Verdict, reason string) {
	t.Helper()
	if r.Verdict != v || (reason != "" && r.Reason != reason) {
		t.Errorf("guest %s: got %s %q, want %s %q", r.Backup.Key, r.Verdict, r.Reason, v, reason)
	}
}

func (f *runFixture) lastRun(t *testing.T) state.RunRecord {
	t.Helper()
	runs := f.store.Snapshot().Runs
	if len(runs) == 0 {
		t.Fatal("no run recorded")
	}
	return runs[len(runs)-1]
}

func TestRunPreflightNotIsolated(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.tgt.PrepareErr = fmt.Errorf("%w: vmbr9 has ports eno1", target.ErrNotIsolated)

	s := f.run(context.Background(), Options{Trigger: "schedule"})

	if len(f.tgt.restores()) != 0 {
		t.Errorf("restored despite failed preflight: %q", f.tgt.restores())
	}
	if !strings.Contains(s.RunError, "bridge is not isolated") {
		t.Errorf("RunError = %q", s.RunError)
	}
	if len(s.Results) != 0 {
		t.Errorf("results = %+v", s.Results)
	}
	sent := f.notif.sends()
	if len(sent) != 1 || sent[0].Severity() != "error" {
		t.Fatalf("sent = %+v", sent)
	}
	if r := f.lastRun(t); r.Outcome != state.OutcomeError {
		t.Errorf("outcome = %q", r.Outcome)
	}
}

func TestRunPreflightTemplatesFailure(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.notif.checkErr = errors.New("permission denied")

	s := f.run(context.Background(), Options{Trigger: "schedule"})
	if !strings.Contains(s.RunError, "permission denied") || len(f.tgt.restores()) != 0 {
		t.Errorf("RunError = %q restores = %q", s.RunError, f.tgt.restores())
	}
	if len(f.notif.sends()) != 1 {
		t.Error("preflight failure not notified")
	}
}

func TestRunDiscoveryAndAlreadyProven(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	old := f.add("pbs-sync", model.KindQEMU, 101, 1024, "")
	old.VolID = "pbs-sync:old"
	f.api.Backups["pbs-sync"][0].VolID = old.VolID
	f.api.Backups["pbs-sync"][0].Time = old.Time.Add(-24 * time.Hour)
	newest := f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.add("pbs-sync", model.KindLXC, 102, 512, "")
	provenNotes := "g103 · PBP PROVEN 2026-10-18 02:14 · agent ok\nweb"
	f.add("pbs", model.KindQEMU, 103, 1024, provenNotes)

	s := f.run(context.Background(), Options{Trigger: "manual"})

	if s.RunError != "" {
		t.Fatalf("RunError = %q", s.RunError)
	}
	if len(s.Results) != 3 {
		t.Fatalf("results = %d", len(s.Results))
	}
	r := byVMID(t, s)
	wantResult(t, r[101], model.Proven, "")
	wantResult(t, r[102], model.Proven, "")
	wantResult(t, r[103], model.Skipped, "already proven")
	if r[101].Backup.VolID != newest.VolID {
		t.Errorf("101 proofed %s, want newest %s", r[101].Backup.VolID, newest.VolID)
	}
	if got := f.tgt.restores(); len(got) != 2 {
		t.Errorf("restores = %q", got)
	}
	if got := f.api.Backups["pbs"][1].Notes; got != provenNotes {
		t.Errorf("already-proven notes rewritten: %q", got)
	}
	if got := s.Counts(); got[model.Proven] != 2 || got[model.Skipped] != 1 {
		t.Errorf("counts = %v", got)
	}
	if !r[103].AlreadyProven || r[101].AlreadyProven {
		t.Errorf("AlreadyProven: 103=%v 101=%v", r[103].AlreadyProven, r[101].AlreadyProven)
	}
	if sev := s.Severity(); sev != "info" {
		t.Errorf("severity = %s, want info (already proven is not a problem)", sev)
	}
}

// A backup whose VMID lies in PBP's own range is a backup of a temporary
// guest: never proofed, never listed as a result, logged once per run.
func TestRunSkipsBackupsInsideRange(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.add("pbs", model.KindQEMU, 990003, 1024, "")
	f.add("pbs-sync", model.KindQEMU, 990003, 1024, "")
	f.add("pbs", model.KindLXC, 990009, 512, "")

	s := f.run(context.Background(), Options{Trigger: "manual"})

	if len(s.Results) != 1 || s.Results[0].Backup.Key.VMID != 101 {
		t.Fatalf("results = %+v", s.Results)
	}
	if got := f.tgt.restores(); len(got) != 1 {
		t.Errorf("restores = %q", got)
	}
	logs := f.logBuf.String()
	if n := strings.Count(logs, "skipping backups of guests in the PBP VMID range"); n != 1 {
		t.Errorf("logged %d times:\n%s", n, logs)
	}
	if !strings.Contains(logs, "qemu/990003") || !strings.Contains(logs, "lxc/990009") {
		t.Errorf("log does not name the guests:\n%s", logs)
	}
}

func TestRunSpaceGate(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.api.Storage["local-zfs"] = pve.StorageStatus{Active: true, Enabled: true, Avail: 100 * gib, Total: 1 * tib}
	b := f.add("pbs", model.KindQEMU, 101, 1024, "db01")
	f.api.Backups["pbs"][0].Size = 10 * gib

	s := f.run(context.Background(), Options{Trigger: "manual"})

	wantResult(t, byVMID(t, s)[101], model.Skipped, "insufficient space on local-zfs")
	if len(f.tgt.restores()) != 0 {
		t.Errorf("restored: %q", f.tgt.restores())
	}
	if got := f.api.Backups["pbs"][0].Notes; got != b.Notes {
		t.Errorf("notes written for SKIPPED: %q", got)
	}
}

func TestRunSpaceFitsExactly(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	// 100 GiB free, margin 10% of 500 GiB = 50 GiB → exactly 50 GiB fits.
	f.api.Storage["local-zfs"] = pve.StorageStatus{Active: true, Enabled: true, Avail: 100 * gib, Total: 500 * gib}
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.api.Backups["pbs"][0].Size = 50 * gib

	s := f.run(context.Background(), Options{Trigger: "manual"})
	wantResult(t, byVMID(t, s)[101], model.Proven, "")
}

// holdFirstRestore makes the first restore wait until n signals arrive on
// ch, so later jobs are admitted while the first is still in flight.
func holdFirstRestore(t *testing.T, f *runFixture, ch <-chan struct{}, n int) {
	t.Helper()
	var once sync.Once
	f.tgt.onRestore = func(int) {
		once.Do(func() {
			for range n {
				select {
				case <-ch:
				case <-time.After(5 * time.Second):
					t.Error("second job never admitted while the first was in flight")
					return
				}
			}
		})
	}
}

func TestRunNoFreeVMIDWithTwoWorkers(t *testing.T) {
	f := newRunFixture(t, 990000, 990000)
	f.d.Cfg.Workers = 2
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.add("pbs", model.KindQEMU, 102, 1024, "")
	f.tgt.allocated = make(chan struct{}, 4)
	holdFirstRestore(t, f, f.tgt.allocated, 2)

	s := f.run(context.Background(), Options{Trigger: "manual"})

	r := byVMID(t, s)
	wantResult(t, r[101], model.Proven, "")
	wantResult(t, r[102], model.Skipped, reasonNoVMID)
	for _, c := range f.tgt.restores() {
		if c != "Restore 990000 "+r[101].Backup.VolID {
			t.Errorf("restore outside range: %s", c)
		}
	}
	if r[101].TempVMID != 990000 {
		t.Errorf("temp vmid = %d", r[101].TempVMID)
	}
}

func TestRunNeverSharesVMID(t *testing.T) {
	f := newRunFixture(t, 990000, 990003)
	f.d.Cfg.Workers = 4
	for v := 101; v <= 116; v++ {
		f.add("pbs", model.KindQEMU, v, 512, "")
	}
	// The first restores wait for a second to start, so jobs really
	// overlap: a broken reservation cannot pass by running them one at a
	// time (code review 7.9).
	var restoring atomic.Int32
	f.tgt.onRestore = func(int) {
		restoring.Add(1)
		defer restoring.Add(-1)
		for deadline := time.Now().Add(2 * time.Second); restoring.Load() < 2 && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(2 * time.Millisecond)
	}

	s := f.run(context.Background(), Options{Trigger: "manual"})

	if len(f.tgt.dupes) != 0 {
		t.Errorf("VMIDs given to two jobs at once: %v", f.tgt.dupes)
	}
	if f.tgt.maxHeld > 4 || f.tgt.maxHeld < 2 {
		t.Errorf("max concurrent guests = %d, want 2 to 4 (jobs must overlap)", f.tgt.maxHeld)
	}
	for _, r := range s.Results {
		if r.Verdict != model.Proven {
			t.Errorf("%s: %s %q", r.Backup.Key, r.Verdict, r.Reason)
		}
		if r.TempVMID < 990000 || r.TempVMID > 990003 {
			t.Errorf("temp vmid %d outside range", r.TempVMID)
		}
	}
	if len(s.Results) != 16 {
		t.Errorf("results = %d", len(s.Results))
	}
}

func TestRunDeadline(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.d.Cfg.Restore.MaxRunDuration = time.Hour
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.add("pbs", model.KindQEMU, 102, 1024, "")
	f.add("pbs", model.KindQEMU, 103, 1024, "")
	var once sync.Once
	f.tgt.onRestore = func(int) { once.Do(func() { f.clock.advance(61 * time.Minute) }) }

	s := f.run(context.Background(), Options{Trigger: "schedule"})

	r := byVMID(t, s)
	wantResult(t, r[101], model.Proven, "")
	wantResult(t, r[102], model.Skipped, "run deadline")
	wantResult(t, r[103], model.Skipped, "run deadline")
	if len(f.tgt.restores()) != 1 {
		t.Errorf("restores = %q", f.tgt.restores())
	}
}

func TestRunNotifyWhenProblems(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.d.Cfg.Notify.When = "problems"
	f.add("pbs", model.KindQEMU, 101, 1024, "")

	s := f.run(context.Background(), Options{Trigger: "schedule"})
	wantResult(t, byVMID(t, s)[101], model.Proven, "")
	if n := len(f.notif.sends()); n != 0 {
		t.Errorf("sent %d notifications for an all-PROVEN run", n)
	}
	if r := f.lastRun(t); r.Outcome != state.OutcomeOK {
		t.Errorf("outcome = %q", r.Outcome)
	}

	// A problem is notified under "problems".
	f2 := newRunFixture(t, 990000, 990009)
	f2.d.Cfg.Notify.When = "problems"
	f2.add("pbs", model.KindQEMU, 101, 1024, "")
	f2.api.Storage["local-zfs"] = pve.StorageStatus{Avail: 0, Total: tib}
	f2.run(context.Background(), Options{Trigger: "schedule"})
	if sent := f2.notif.sends(); len(sent) != 1 || sent[0].Severity() != "warning" {
		t.Errorf("sent = %+v", sent)
	}
	if r := f2.lastRun(t); r.Outcome != state.OutcomeProblems {
		t.Errorf("outcome = %q", r.Outcome)
	}
}

func TestRunNotifyAlways(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	s := f.run(context.Background(), Options{Trigger: "schedule"})
	sent := f.notif.sends()
	if len(sent) != 1 || sent[0].Severity() != "info" || len(sent[0].Results) != 1 {
		t.Fatalf("sent = %+v", sent)
	}
	if !sent[0].Ended.Equal(s.Ended) || s.Ended.IsZero() {
		t.Errorf("ended = %v / %v", sent[0].Ended, s.Ended)
	}
}

func TestRunSendFailureMakesOutcomeError(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.notif.sendErr = errors.New("ssh: handshake failed")

	s := f.run(context.Background(), Options{Trigger: "schedule"})

	wantResult(t, byVMID(t, s)[101], model.Proven, "")
	if r := f.lastRun(t); r.Outcome != state.OutcomeError || r.Counts[model.Proven] != 1 {
		t.Errorf("record = %+v", r)
	}
	if !strings.Contains(f.logBuf.String(), "ssh: handshake failed") {
		t.Errorf("send failure not logged: %s", f.logBuf)
	}
}

func TestRunOnlyVMID(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.add("pbs", model.KindQEMU, 102, 1024, "")
	f.add("pbs-sync", model.KindLXC, 103, 512, "")

	s := f.run(context.Background(), Options{Trigger: "manual", OnlyVMID: 101})

	if len(s.Results) != 1 || s.Results[0].Backup.Key.VMID != 101 {
		t.Fatalf("results = %+v", s.Results)
	}
	if got := f.tgt.restores(); len(got) != 1 {
		t.Errorf("restores = %q", got)
	}
}

func TestRunRAMGate(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	// 600 MiB free: an lxc without a memory key (512 MiB + 10% = 563.2)
	// fits; a qemu without one (2048 MiB) and a qemu at 560 MiB (616) do not.
	f.api.Memory = pve.NodeMemory{Total: 8 * gib, Available: 600 << 20}
	f.add("pbs", model.KindLXC, 101, 0, "")
	f.add("pbs", model.KindQEMU, 102, 0, "")
	f.add("pbs", model.KindQEMU, 103, 560, "")

	s := f.run(context.Background(), Options{Trigger: "manual"})

	r := byVMID(t, s)
	wantResult(t, r[101], model.Proven, "")
	wantResult(t, r[102], model.Skipped, "insufficient node memory")
	wantResult(t, r[103], model.Skipped, "insufficient node memory")
	// Named like every other guest in the notification (issue #101), from
	// the backed-up config when the live guest list does not name it.
	if r[102].Name != "g102" || r[103].Name != "g103" {
		t.Errorf("names = %q, %q, want g102, g103", r[102].Name, r[103].Name)
	}
	if n := strings.Count(strings.Join(f.api.CallLog(), "\n"), "NodeMemory pve1"); n != 3 {
		t.Errorf("NodeMemory fetched %d times, want once per job", n)
	}
}

func TestRunRAMReservedByInFlightJob(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.d.Cfg.Workers = 2
	// 4 GiB free; each guest needs 2048 MiB + 10%: one fits, two do not.
	f.api.Memory = pve.NodeMemory{Total: 8 * gib, Available: 4 * gib}
	f.add("pbs", model.KindQEMU, 101, 2048, "")
	f.add("pbs", model.KindQEMU, 102, 2048, "")
	memChecks := make(chan struct{}, 4)
	f.d.API = &countingAPI{hookAPI: f.api, memCh: memChecks}
	holdFirstRestore(t, f, memChecks, 2)

	s := f.run(context.Background(), Options{Trigger: "manual"})

	r := byVMID(t, s)
	wantResult(t, r[101], model.Proven, "")
	wantResult(t, r[102], model.Skipped, "insufficient node memory")
}

func TestRunSpaceReservedByInFlightJob(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.d.Cfg.Workers = 2
	// 100 GiB free minus a 20 GiB margin (10% of 200 GiB) leaves 80 GiB;
	// each backup is 50 GiB: one fits, two do not.
	f.api.Storage["local-zfs"] = pve.StorageStatus{Avail: 100 * gib, Total: 200 * gib}
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.add("pbs", model.KindQEMU, 102, 1024, "")
	f.api.Backups["pbs"][0].Size = 50 * gib
	f.api.Backups["pbs"][1].Size = 50 * gib
	ch := make(chan struct{}, 4)
	f.d.API = &countingAPI{hookAPI: f.api, storageCh: ch}
	holdFirstRestore(t, f, ch, 2)

	s := f.run(context.Background(), Options{Trigger: "manual"})

	r := byVMID(t, s)
	wantResult(t, r[101], model.Proven, "")
	wantResult(t, r[102], model.Skipped, "insufficient space on local-zfs")
}

// A finished job releases its reservation: with one worker, two backups
// that each fit only alone are proofed one after the other.
func TestRunReservationReleased(t *testing.T) {
	t.Run("space", func(t *testing.T) {
		f := newRunFixture(t, 990000, 990009)
		// 80 GiB usable (100 free minus a 20 GiB margin); 50 GiB each.
		f.api.Storage["local-zfs"] = pve.StorageStatus{Avail: 100 * gib, Total: 200 * gib}
		f.add("pbs", model.KindQEMU, 101, 1024, "")
		f.add("pbs", model.KindQEMU, 102, 1024, "")
		f.api.Backups["pbs"][0].Size = 50 * gib
		f.api.Backups["pbs"][1].Size = 50 * gib
		s := f.run(context.Background(), Options{Trigger: "manual"})
		r := byVMID(t, s)
		wantResult(t, r[101], model.Proven, "")
		wantResult(t, r[102], model.Proven, "")
	})
	t.Run("memory", func(t *testing.T) {
		f := newRunFixture(t, 990000, 990009)
		// 4 GiB free; each needs 2048 MiB + 10%.
		f.api.Memory = pve.NodeMemory{Total: 8 * gib, Available: 4 * gib}
		f.add("pbs", model.KindQEMU, 101, 2048, "")
		f.add("pbs", model.KindQEMU, 102, 2048, "")
		s := f.run(context.Background(), Options{Trigger: "manual"})
		r := byVMID(t, s)
		wantResult(t, r[101], model.Proven, "")
		wantResult(t, r[102], model.Proven, "")
	})
}

// countingAPI signals after each NodeMemory / StorageStatus call.
type countingAPI struct {
	*hookAPI
	memCh, storageCh chan struct{}
}

func (a *countingAPI) NodeMemory(ctx context.Context, node string) (pve.NodeMemory, error) {
	m, err := a.hookAPI.NodeMemory(ctx, node)
	if a.memCh != nil {
		a.memCh <- struct{}{}
	}
	return m, err
}

func (a *countingAPI) StorageStatus(ctx context.Context, node, storage string) (pve.StorageStatus, error) {
	s, err := a.hookAPI.StorageStatus(ctx, node, storage)
	if a.storageCh != nil {
		a.storageCh <- struct{}{}
	}
	return s, err
}

func TestRunOriginalConfigFailure(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	b := f.add("pbs", model.KindQEMU, 101, 1024, "")
	delete(f.api.BackupConfigs, b.VolID)

	s := f.run(context.Background(), Options{Trigger: "manual"})

	r := byVMID(t, s)[101]
	if r.Verdict != model.Error || !strings.HasPrefix(r.Reason, "cannot read the backup's config from PBS") {
		t.Errorf("got %s %q", r.Verdict, r.Reason)
	}
	if len(f.tgt.restores()) != 0 {
		t.Errorf("restored: %q", f.tgt.restores())
	}
	// The failure is this backup's own: its notes say so.
	if got := f.api.Backups["pbs"][0].Notes; !strings.HasPrefix(got, "VM101 · PBP ERROR 2026-10-19 02:14 · cannot read the backup's config from PBS") {
		t.Errorf("notes = %q", got)
	}
}

// With exclusion by tag configured, a gone guest whose backed-up config
// cannot be read might be excluded by that config's own tags: PBP cannot
// tell, so it reports ERROR but leaves the notes alone, as docs/operating.md
// promises for excluded guests (code review 1.8). A live guest is decided
// by its live tags, so its notes still record the failure.
func TestRunOriginalConfigFailureWithTagExclusion(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.d.Cfg.Selection.Exclude.Tags = []string{"no-proof"}
	gone := f.add("pbs", model.KindQEMU, 101, 1024, "")
	live := f.add("pbs", model.KindQEMU, 102, 1024, "")
	delete(f.api.BackupConfigs, gone.VolID)
	delete(f.api.BackupConfigs, live.VolID)
	f.api.GuestList = []pve.GuestRef{{Key: live.Key, Node: "pve1", Status: "running"}}

	s := f.run(context.Background(), Options{Trigger: "manual"})

	for _, id := range []int{101, 102} {
		if r := byVMID(t, s)[id]; r.Verdict != model.Error || !strings.HasPrefix(r.Reason, "cannot read the backup's config from PBS") {
			t.Errorf("%d: got %s %q", id, r.Verdict, r.Reason)
		}
	}
	notes := map[string]string{}
	for _, b := range f.api.Backups["pbs"] {
		notes[b.VolID] = b.Notes
	}
	if notes[gone.VolID] != "" {
		t.Errorf("gone guest's notes written: %q", notes[gone.VolID])
	}
	if !strings.HasPrefix(notes[live.VolID], "VM102 · PBP ERROR ") {
		t.Errorf("live guest's notes = %q, want the ERROR line", notes[live.VolID])
	}
}

// A template (template: 1 in the backed-up config) cannot boot: it is skipped
// before the capacity gates, and its backup is neither restored nor written.
func TestRunSkipsTemplates(t *testing.T) {
	for _, kind := range []model.GuestKind{model.KindQEMU, model.KindLXC} {
		t.Run(string(kind), func(t *testing.T) {
			f := newRunFixture(t, 990000, 990009)
			tmpl := f.add("pbs", kind, 101, 1024, "golden")
			f.api.BackupConfigs[tmpl.VolID] += "template: 1\n"
			f.add("pbs", kind, 102, 1024, "")

			s := f.run(context.Background(), Options{Trigger: "manual"})

			got := byVMID(t, s)
			if r := got[101]; r.Verdict != model.Skipped || r.Reason != "template (not bootable)" || !r.Template {
				t.Errorf("template: got %s %q template=%t", r.Verdict, r.Reason, r.Template)
			}
			if sev := s.Severity(); sev != "info" {
				t.Errorf("severity = %s, want info", sev)
			}
			if r := got[102]; r.Verdict != model.Proven {
				t.Errorf("guest 102: got %s %q", r.Verdict, r.Reason)
			}
			if rs := f.tgt.restores(); len(rs) != 1 {
				t.Errorf("restores = %q, want only guest 102", rs)
			}
			for _, c := range f.api.CallLog() {
				if strings.HasPrefix(c, "SetVolumeAttrs") && strings.Contains(c, "guest="+tmpl.Key.String()) {
					t.Errorf("template backup written: %s", c)
				}
			}
			if b := f.api.Backups["pbs"][0]; b.Notes != "golden" || b.Protected {
				t.Errorf("template backup notes %q protected %t", b.Notes, b.Protected)
			}
		})
	}
}

// Guests excluded by config (issue #32) are SKIPPED before anything is
// reserved or restored, by a guests rule, by a tag on the live guest or by
// a tag in the backed-up config. Nothing is written to their backups, and
// the skip does not raise the run's severity.
func TestRunExcludesGuests(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.d.Cfg.Selection.Exclude = config.Exclude{Guests: []string{"101", "150-160"}, Tags: []string{"no-proof"}}
	byRule := f.add("pbs", model.KindQEMU, 101, 1024, "own note")
	inRange := f.add("pbs", model.KindLXC, 155, 1024, "")
	liveTag := f.add("pbs", model.KindQEMU, 102, 1024, "")
	f.api.GuestList = append(f.api.GuestList, pve.GuestRef{Key: liveTag.Key, Node: "pve1", Tags: []string{"web", "No-Proof"}})
	backedTag := f.add("pbs", model.KindLXC, 103, 1024, "")
	f.api.BackupConfigs[backedTag.VolID] += "tags: no-proof\n"
	f.add("pbs", model.KindQEMU, 104, 1024, "")

	s := f.run(context.Background(), Options{Trigger: "manual"})

	got := byVMID(t, s)
	for vmid, want := range map[int]string{
		101: "excluded by config (guests: 101)",
		155: "excluded by config (guests: 150-160)",
		102: "excluded by config (tag no-proof)",
		103: "excluded by config (tag no-proof)",
	} {
		if r := got[vmid]; r.Verdict != model.Skipped || r.Reason != want || !r.Excluded {
			t.Errorf("guest %d: got %s %q excluded=%t, want SKIPPED %q", vmid, r.Verdict, r.Reason, r.Excluded, want)
		}
	}
	if r := got[104]; r.Verdict != model.Proven {
		t.Errorf("guest 104: got %s %q", r.Verdict, r.Reason)
	}
	if rs := f.tgt.restores(); len(rs) != 1 || !strings.Contains(rs[0], "/104/") {
		t.Errorf("restores = %q, want only guest 104", rs)
	}
	if sev := s.Severity(); sev != "info" {
		t.Errorf("severity = %s, want info", sev)
	}
	for _, b := range []model.Backup{byRule, inRange, liveTag, backedTag} {
		for _, c := range f.api.CallLog() {
			if strings.HasPrefix(c, "SetVolumeAttrs") && strings.Contains(c, "guest="+b.Key.String()) {
				t.Errorf("excluded backup written: %s", c)
			}
		}
	}
	if n := f.api.Backups["pbs"][0].Notes; n != "own note" {
		t.Errorf("notes of excluded guest 101 = %q", n)
	}
}

// An excluded guest carries its rule, its name and its status: the newest
// PBP verdict on any of its backups, older ones included (issue #101).
func TestRunExcludedGuestStatus(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.d.Cfg.Selection.Exclude = config.Exclude{Guests: []string{"101", "102"}, Tags: []string{"no-proof"}}
	proofed := time.Date(2026, 10, 12, 2, 14, 0, 0, time.UTC)
	older := f.add("pbs", model.KindQEMU, 101, 1024, notes.Line("g101", model.Proven, proofed, "4 checks ok"))
	older.VolID, older.Time = "pbs:backup/qemu/101/2026-10-11T22:00:00Z", time.Date(2026, 10, 11, 22, 0, 0, 0, time.UTC)
	f.api.Backups["pbs"][len(f.api.Backups["pbs"])-1] = older
	f.add("pbs", model.KindQEMU, 101, 1024, "own note") // newest: no PBP line
	f.add("pbs", model.KindQEMU, 102, 1024, "")
	f.api.GuestList = append(f.api.GuestList, pve.GuestRef{Key: model.GuestKey{Kind: model.KindQEMU, VMID: 102}, Node: "pve1", Name: "web02"})
	backedTag := f.add("pbs", model.KindLXC, 103, 1024, "")
	f.api.BackupConfigs[backedTag.VolID] += "hostname: ct103\ntags: no-proof\n" // a container's name is its hostname
	dir, _ := f.withRunLog(t)

	s := f.run(context.Background(), Options{Trigger: "manual"})

	got := byVMID(t, s)
	want := map[int]struct {
		rule, name string
		prior      model.Verdict
	}{
		101: {"guests: 101", "", model.Proven},
		102: {"guests: 102", "web02", ""},
		103: {"tag no-proof", "ct103", ""},
	}
	for vmid, w := range want {
		r := got[vmid]
		if !r.Excluded || r.Rule != w.rule || r.Name != w.name || r.Prior.Verdict != w.prior {
			t.Errorf("guest %d: excluded=%t rule %q name %q prior %q, want %q %q %q", vmid, r.Excluded, r.Rule, r.Name, r.Prior.Verdict, w.rule, w.name, w.prior)
		}
	}
	if at := got[101].Prior.At; !at.Equal(proofed) {
		t.Errorf("guest 101 prior at %v, want %v", at, proofed)
	}
	runLog := readLog(t, dir, "run.log")
	for _, line := range []string{
		"VM101 EXCLUDED · guests: 101 · last PROVEN 2026-10-12 02:14",
		"VM102 EXCLUDED · guests: 102 · never proofed",
		"CT103 EXCLUDED · tag no-proof · never proofed",
		"3 guests · 🚫 3 excluded",
	} {
		if !strings.Contains(runLog, line) {
			t.Errorf("run.log lacks %q:\n%s", line, runLog)
		}
	}
}

// A guest whose copy needs something only root@pam can restore or remove
// is ERROR before anything is reserved or restored, and its notes say why
// (issue #140): raw lxc.* lines PVE drops unless root@pam restores (issue
// #34), a container's real devices and hookscript, a VM's raw host devices.
func TestRunRootOnlyIsError(t *testing.T) {
	kd := func(k, d string) sanitize.KeyDetail { return sanitize.KeyDetail{Key: k, Detail: d} }
	tests := []struct {
		name  string
		kind  model.GuestKind
		lines string
		raw   []string
		keys  []sanitize.KeyDetail
	}{
		{"raw lxc", model.KindLXC, "lxc.apparmor.profile: unconfined\n", []string{"lxc.apparmor.profile"}, nil},
		{"real device", model.KindLXC, "dev0: /dev/ttyUSB0\n", nil, []sanitize.KeyDetail{kd("dev0", "/dev/ttyUSB0")}},
		{"hookscript", model.KindLXC, "hookscript: local:snippets/x.sh\n", nil, []sanitize.KeyDetail{kd("hookscript", "")}},
		{"device and raw lxc", model.KindLXC, "dev0: /dev/ttyUSB0\nlxc.idmap: u 0 100000 65536\nlxc.cgroup2.devices.allow: a\n",
			[]string{"lxc.idmap"}, []sanitize.KeyDetail{kd("dev0", "/dev/ttyUSB0")}},
		{"vm raw pci", model.KindQEMU, "hostpci0: 0000:01:00.0\n", nil, []sanitize.KeyDetail{kd("hostpci0", "0000:01:00.0")}},
		{"vm raw pci and usb", model.KindQEMU, "hostpci0: 0000:01:00.0\nusb0: host=10c4:ea60\n", nil, []sanitize.KeyDetail{kd("hostpci0", "0000:01:00.0")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newRunFixture(t, 990000, 990009)
			b := f.add("pbs", tc.kind, 101, 1024, "")
			f.api.BackupConfigs[b.VolID] += tc.lines
			f.add("pbs", tc.kind, 102, 1024, "")

			s := f.run(context.Background(), Options{Trigger: "manual"})

			want := rootOnlyReason(tc.raw, tc.keys)
			if r := byVMID(t, s)[101]; r.Verdict != model.Error || r.Reason != want {
				t.Errorf("got %s %q, want ERROR %q", r.Verdict, r.Reason, want)
			}
			if rs := f.tgt.restores(); len(rs) != 1 || strings.Contains(rs[0], "/101/") {
				t.Errorf("restores = %q, want only guest 102", rs)
			}
			if got := f.api.Backups["pbs"][0].Notes; !strings.HasSuffix(got, " · "+want) {
				t.Errorf("notes = %q", got)
			}
		})
	}
}

// A container whose raw lines only pass devices through, with a virtual
// devN the copy keeps, is restored and proofed (issue #141).
func TestRunDeviceContainerIsProofed(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	b := f.add("pbs", model.KindLXC, 101, 1024, "")
	f.api.BackupConfigs[b.VolID] += "dev0: /dev/net/tun\nlxc.cgroup2.devices.allow: c 188:* rwm\n" +
		"lxc.mount.entry: /dev/ttyUSB0 dev/ttyUSB0 none bind,optional,create=file\n"

	s := f.run(context.Background(), Options{Trigger: "manual"})

	if rs := f.tgt.restores(); len(rs) != 1 || !strings.Contains(rs[0], "/101/") {
		t.Errorf("restores = %q, want guest 101", rs)
	}
	if r := byVMID(t, s)[101]; r.Verdict != model.Proven {
		t.Errorf("got %s %q, want PROVEN", r.Verdict, r.Reason)
	}
}

// A privileged container restores only for a token with Sys.Modify on /
// (issue #73, CT123): without it the result says so plainly, before any
// restore, and names no temporary VMID. With it, or when the privileges
// cannot be read, PBP restores as usual.
func TestRunPrivilegedContainer(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(f *runFixture)
		refused bool
	}{
		{"no Sys.Modify", func(f *runFixture) {}, true},
		// Device-only raw lines do not lift the privileged check.
		{"device lines, no Sys.Modify", func(f *runFixture) {
			v := f.api.Backups["pbs"][0].VolID
			f.api.BackupConfigs[v] += "lxc.cgroup2.devices.allow: c 10:200 rwm\nlxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file\n"
		}, true},
		{"Sys.Modify granted", func(f *runFixture) { f.api.Privs = map[string][]string{"/": {"Sys.Modify"}} }, false},
		{"privileges unreadable", func(f *runFixture) {
			// Only the read on /: preflight reads the core paths first.
			f.api.FailOn = func(method string, args []string) error {
				if method == "Privileges" && len(args) == 1 && args[0] == "/" {
					return errors.New("api down")
				}
				return nil
			}
		}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newRunFixture(t, 990000, 990009)
			priv := f.add("pbs", model.KindLXC, 123, 1024, "")
			f.api.BackupConfigs[priv.VolID] = strings.Replace(f.api.BackupConfigs[priv.VolID], "unprivileged: 1\n", "", 1)
			f.add("pbs", model.KindLXC, 124, 1024, "")
			tc.setup(f)

			s := f.run(context.Background(), Options{Trigger: "manual"})

			r := byVMID(t, s)[123]
			restored := false
			for _, rs := range f.tgt.restores() {
				restored = restored || strings.Contains(rs, "/123/")
			}
			if tc.refused {
				if r.Verdict != model.Error || r.Reason != reasonPrivileged {
					t.Errorf("got %s %q, want ERROR %q", r.Verdict, r.Reason, reasonPrivileged)
				}
				if restored {
					t.Error("privileged container restored")
				}
				if got := f.api.Backups["pbs"][0].Notes; !strings.HasSuffix(got, " · "+reasonPrivileged) {
					t.Errorf("notes = %q", got)
				}
			} else if !restored || r.Reason == reasonPrivileged {
				t.Errorf("got %s %q, restored=%v", r.Verdict, r.Reason, restored)
			}
			if r := byVMID(t, s)[124]; r.Reason == reasonPrivileged {
				t.Errorf("unprivileged container refused: %q", r.Reason)
			}
		})
	}
}

// Node-wide capacity errors (storage status, node memory, VMID allocation)
// say nothing about the backup: they stay out of its notes.
func TestRunNodeCapacityErrorsStayOutOfNotes(t *testing.T) {
	for _, method := range []string{"StorageStatus", "NodeMemory"} {
		t.Run(method, func(t *testing.T) {
			f := newRunFixture(t, 990000, 990009)
			f.add("pbs", model.KindQEMU, 101, 1024, "db01")
			f.api.Fail[method] = errors.New("api down")
			s := f.run(context.Background(), Options{Trigger: "manual"})
			if r := byVMID(t, s)[101]; r.Verdict != model.Error {
				t.Errorf("got %s %q", r.Verdict, r.Reason)
			}
			if got := f.api.Backups["pbs"][0].Notes; got != "db01" {
				t.Errorf("notes = %q", got)
			}
		})
	}
	t.Run("AllocateVMID", func(t *testing.T) {
		f := newRunFixture(t, 990000, 990009)
		f.add("pbs", model.KindQEMU, 101, 1024, "db01")
		f.d.Target = allocFail{f.tgt}
		s := f.run(context.Background(), Options{Trigger: "manual"})
		if r := byVMID(t, s)[101]; r.Verdict != model.Error {
			t.Errorf("got %s %q", r.Verdict, r.Reason)
		}
		if got := f.api.Backups["pbs"][0].Notes; got != "db01" {
			t.Errorf("notes = %q", got)
		}
	})
}

type allocFail struct{ target.Target }

func (allocFail) AllocateVMID(context.Context, map[int]bool) (int, error) {
	return 0, errors.New("api down")
}

func TestRunStorageDiscoveryErrors(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.add("pbs-sync", model.KindQEMU, 102, 1024, "")
	f.api.listErr = map[string]error{"pbs-sync": errors.New("datastore offline")}

	s := f.run(context.Background(), Options{Trigger: "schedule"})

	if s.RunError != "storage pbs-sync: datastore offline" {
		t.Errorf("RunError = %q", s.RunError)
	}
	if len(s.Results) != 1 || s.Results[0].Verdict != model.Proven {
		t.Errorf("results = %+v", s.Results)
	}
	if r := f.lastRun(t); r.Outcome != state.OutcomeError {
		t.Errorf("outcome = %q", r.Outcome)
	}

	f2 := newRunFixture(t, 990000, 990009)
	f2.add("pbs", model.KindQEMU, 101, 1024, "")
	f2.d.Cfg.Sources.Storages = []string{"pbs", "pbs-sync"}
	f2.api.listErr = map[string]error{"pbs": errors.New("a"), "pbs-sync": errors.New("b")}
	s2 := f2.run(context.Background(), Options{Trigger: "schedule"})
	if s2.RunError != "storage pbs: a; storage pbs-sync: b" || len(s2.Results) != 0 {
		t.Errorf("RunError = %q results = %+v", s2.RunError, s2.Results)
	}
	if len(f2.tgt.restores()) != 0 || len(f2.notif.sends()) != 1 {
		t.Errorf("restores = %q sends = %d", f2.tgt.restores(), len(f2.notif.sends()))
	}
}

func TestRunCancelled(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.add("pbs", model.KindQEMU, 102, 1024, "")
	f.add("pbs", model.KindQEMU, 103, 1024, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.tgt.onRestore = func(int) { cancel() }

	s := f.run(ctx, Options{Trigger: "schedule"})

	r := byVMID(t, s)
	wantResult(t, r[101], model.Error, "cancelled")
	wantResult(t, r[102], model.Skipped, "run cancelled")
	wantResult(t, r[103], model.Skipped, "run cancelled")
	if len(f.tgt.Live) != 0 {
		t.Errorf("guest left behind: %v", f.tgt.Live)
	}
	if len(f.notif.sends()) != 1 {
		t.Error("cancelled run not notified")
	}
	if _, ok := f.store.Snapshot().InFlight[990000]; ok {
		t.Error("InFlight entry left")
	}
}

func TestRunRecord(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	var during state.RunRecord
	f.tgt.onRestore = func(int) {
		runs := f.store.Snapshot().Runs
		during = runs[len(runs)-1]
		f.clock.advance(3 * time.Minute)
	}

	s := f.run(context.Background(), Options{Trigger: "schedule"})

	if during.Outcome != state.OutcomeRunning || during.ID != "20261019T021400.000Z-schedule" {
		t.Errorf("record during run = %+v", during)
	}
	rec := f.lastRun(t)
	if rec.ID != during.ID || rec.Outcome != state.OutcomeOK || rec.Trigger != "schedule" ||
		!rec.Started.Equal(now) || !rec.Ended.Equal(now.Add(3*time.Minute)) || rec.Counts[model.Proven] != 1 {
		t.Errorf("record = %+v", rec)
	}
	if len(f.store.Snapshot().Runs) != 1 {
		t.Errorf("runs = %+v", f.store.Snapshot().Runs)
	}
	if s.ID != rec.ID || s.Trigger != "schedule" || !s.Started.Equal(now) || !s.Ended.Equal(rec.Ended) {
		t.Errorf("summary = %+v", s)
	}
}

func TestRunRetainRuns(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.d.Cfg.Logging.RetainRuns = 2
	for range 3 {
		f.run(context.Background(), Options{Trigger: "schedule"})
		f.clock.advance(time.Hour)
	}
	if runs := f.store.Snapshot().Runs; len(runs) != 2 || runs[1].ID != "20261019T041400.000Z-schedule" {
		t.Errorf("runs = %+v", runs)
	}
}

func TestRunGatingPanicBecomesRunError(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.api.panicMemory = true

	s := f.run(context.Background(), Options{Trigger: "schedule"})

	if !strings.Contains(s.RunError, "memory boom") {
		t.Errorf("RunError = %q", s.RunError)
	}
	r := byVMID(t, s)[101]
	if r.Verdict != model.Error {
		t.Errorf("got %s %q", r.Verdict, r.Reason)
	}
	if len(f.notif.sends()) != 1 {
		t.Error("not notified")
	}
}

// cancelAPI cancels the run while reading a backup's config and fails.
type cancelAPI struct {
	*hookAPI
	cancel context.CancelFunc
}

func (a *cancelAPI) OriginalConfig(ctx context.Context, node, volid string) (string, error) {
	a.cancel()
	return "", context.Canceled
}

func TestRunAdmissionErrorWhileCancelledIsSkipped(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.d.API = &cancelAPI{hookAPI: f.api, cancel: cancel}

	s := f.run(ctx, Options{Trigger: "schedule"})

	wantResult(t, byVMID(t, s)[101], model.Skipped, "run cancelled")
	if got := f.api.Backups["pbs"][0].Notes; got != "" {
		t.Errorf("notes written for a cancelled admission: %q", got)
	}
}

func TestRunUsesGivenRunID(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	s := f.run(context.Background(), Options{Trigger: "manual", RunID: "fixed-id"})
	if s.ID != "fixed-id" || f.lastRun(t).ID != "fixed-id" {
		t.Errorf("summary ID = %q, record = %+v", s.ID, f.lastRun(t))
	}
}

// panicOnSkip panics when the dispatcher logs a skipped guest.
type panicOnSkip struct{ slog.Handler }

func (h panicOnSkip) Handle(ctx context.Context, r slog.Record) error {
	if strings.HasPrefix(r.Message, "skipped: ") {
		panic("dispatcher boom")
	}
	return h.Handler.Handle(ctx, r)
}

func (h panicOnSkip) WithAttrs(as []slog.Attr) slog.Handler {
	return panicOnSkip{h.Handler.WithAttrs(as)}
}

func (h panicOnSkip) WithGroup(n string) slog.Handler { return panicOnSkip{h.Handler.WithGroup(n)} }

func TestRunDispatcherPanicWaitsForJobs(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	b := f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.allow(b.VolID) // proofed, but the panic leaves it out of the summary
	f.add("pbs", model.KindQEMU, 102, 1024, "g102 · PBP PROVEN 2026-10-18 02:14 · agent ok")
	f.d.Log = slog.New(panicOnSkip{slog.NewTextHandler(f.logBuf, nil)})
	entered, release := make(chan struct{}), make(chan struct{})
	f.tgt.onRestore = func(int) {
		close(entered)
		<-release
	}

	done := make(chan model.RunSummary)
	go func() { done <- f.run(context.Background(), Options{Trigger: "schedule"}) }()
	<-entered
	select {
	case <-done:
		close(release)
		t.Fatal("Run returned while a job was still running")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	s := <-done
	if !strings.Contains(s.RunError, "dispatcher boom") {
		t.Errorf("RunError = %q", s.RunError)
	}
	if len(f.tgt.Live) != 0 {
		t.Errorf("guest left behind: %v", f.tgt.Live)
	}
}

// Two runs started in the same second get distinct IDs (and log files).
func TestNewRunIDHasMilliseconds(t *testing.T) {
	t0 := time.Date(2026, 10, 19, 2, 14, 0, 0, time.FixedZone("CEST", 2*3600))
	a, b := NewRunID(t0, "manual"), NewRunID(t0.Add(7*time.Millisecond), "manual")
	if a != "20261019T001400.000Z-manual" || b != "20261019T001400.007Z-manual" {
		t.Errorf("ids = %q, %q", a, b)
	}
	if strings.ContainsAny(a, "/\\: ") {
		t.Errorf("id %q is not filename-safe", a)
	}
}

// withRunLog sends the fixture's run and guest logs to a report.RunLog in a
// temporary folder, read back from disk. It returns the folder and stdout.
func (f *runFixture) withRunLog(t *testing.T) (string, *bytes.Buffer) {
	t.Helper()
	rl, err := report.NewRunLog(t.TempDir(), now, "manual", f.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rl.Close() })
	var stdout bytes.Buffer
	f.d.Log = rl.Logger(&stdout) // before Guest, so guest warnings reach it
	f.d.GuestLog = rl.Guest
	f.d.Version = "test"
	return rl.Dir(), &stdout
}

func readLog(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// wantInOrder checks that each of wants appears in text after the previous one.
func wantInOrder(t *testing.T, name, text string, wants ...string) {
	t.Helper()
	rest := text
	for _, w := range wants {
		i := strings.Index(rest, w)
		if i < 0 {
			t.Errorf("%s: %q missing or out of order in:\n%s", name, w, text)
			return
		}
		rest = rest[i+len(w):]
	}
}

func TestRunLogsSteps(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	dir, stdout := f.withRunLog(t)

	s := f.run(context.Background(), Options{Trigger: "manual"})

	wantResult(t, byVMID(t, s)[101], model.Proven, "")
	wantInOrder(t, "run.log", readLog(t, dir, "run.log"),
		"run started (manual) · PBP test · node pve1",
		"preflight ok (",
		"discovery: 1 backups on pbs; 0 already proven, 1 to proof",
		"VM101 started (VM101.log)",
		"VM101 PROVEN · ",
		"run finished in ")
	wantInOrder(t, "VM101.log", readLog(t, dir, "VM101.log"),
		"backup pbs:backup/qemu/101/",
		"capacity ok: ",
		"backup marked protected (was not)",
		"restore to 990000 …",
		"restore done in ",
		"made safe: ",
		"started; waiting for the guest (up to 5m0s)",
		"running after ",
		"verdict PROVEN · ",
		"teardown done in ",
		"notes: g101 · PBP PROVEN ")
	if strings.Contains(stdout.String(), "started (VM101.log)") {
		t.Errorf("stdout has the detail line:\n%s", stdout)
	}
}

// A failed PVE task: the reason keeps only the task's exit status; the task
// log goes to the guest's file only.
func TestRestoreTaskFailureLogged(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.tgt.RestoreErr = map[int]error{990000: fmt.Errorf("restore …: %w", &pve.TaskError{
		UPID: "UPID:x", ExitStatus: "unable to restore", Log: []string{"line one", "TASK ERROR: unable to restore"}})}
	dir, _ := f.withRunLog(t)

	s := f.run(context.Background(), Options{Trigger: "manual"})

	r := byVMID(t, s)[101]
	if r.Reason != "restore failed: unable to restore" {
		t.Errorf("reason = %q", r.Reason)
	}
	if n := f.api.Backups["pbs"][0].Notes; !strings.HasSuffix(strings.SplitN(n, "\n", 2)[0], "· restore failed: unable to restore") {
		t.Errorf("notes = %q", n)
	}
	runLog := readLog(t, dir, "run.log")
	// "unable to restore" names no backup damage, so it is ERROR, not FAILED
	// (code review I6).
	if !strings.Contains(runLog, "VM101 ERROR · restore failed: unable to restore") || strings.Contains(runLog, "UPID") {
		t.Errorf("run.log:\n%s", runLog)
	}
	wantInOrder(t, "VM101.log", readLog(t, dir, "VM101.log"),
		"PVE task log (last 2 lines):\n", "    line one\n", "    TASK ERROR: unable to restore\n")
}

func TestSkipLoggedToGuestFile(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	tmpl := f.add("pbs", model.KindQEMU, 101, 1024, "golden")
	f.api.BackupConfigs[tmpl.VolID] += "template: 1\n"
	dir, _ := f.withRunLog(t)

	f.run(context.Background(), Options{Trigger: "manual"})

	if g := readLog(t, dir, "VM101.log"); !strings.Contains(g, "skipped: template (not bootable)") {
		t.Errorf("VM101.log:\n%s", g)
	}
	if r := readLog(t, dir, "run.log"); !strings.Contains(r, "VM101 TEMPLATE · not bootable") {
		t.Errorf("run.log:\n%s", r)
	}
}

func TestDestroyFailureForwarded(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.tgt.DestroyErr = map[int]error{990000: errors.New("destroy timed out")}
	dir, _ := f.withRunLog(t)

	f.run(context.Background(), Options{Trigger: "manual"})

	if r := readLog(t, dir, "run.log"); !strings.Contains(r, "VM101 destroy temporary guest failed; left for the janitor") {
		t.Errorf("run.log:\n%s", r)
	}
}

func TestRunSummaryLogDir(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	if s := f.run(context.Background(), Options{Trigger: "manual", LogDir: "/x"}); s.LogDir != "/x" {
		t.Errorf("LogDir = %q", s.LogDir)
	}
}

// A capacity skip keeps its short reason; the figures go in the guest's file.
func TestCapacitySkipLogsFigures(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.api.Memory = pve.NodeMemory{Total: 8 * gib, Available: 600 << 20}
	f.add("pbs", model.KindQEMU, 102, 0, "")
	dir, _ := f.withRunLog(t)

	s := f.run(context.Background(), Options{Trigger: "manual"})

	wantResult(t, byVMID(t, s)[102], model.Skipped, "insufficient node memory")
	wantInOrder(t, "VM102.log", readLog(t, dir, "VM102.log"),
		"capacity: need 2.2 GiB RAM, 600 MiB free (after 0 B reserved)",
		"skipped: insufficient node memory")
}

// A destroy failure after the verdict line is logged again as "verdict now".
func TestVerdictNowLoggedAfterTeardown(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.tgt.DestroyErr = map[int]error{990000: errors.New("destroy timed out")}
	dir, _ := f.withRunLog(t)

	f.run(context.Background(), Options{Trigger: "manual"})

	wantInOrder(t, "VM101.log", readLog(t, dir, "VM101.log"),
		"verdict PROVEN · ", "verdict now ERROR · booted, but PBP could not remove its test copy (retried at the next run)")
}

// multilineErrExec fails every command with an error spanning two lines,
// as PVE's agent errors can (issue #42, VM115 on pve2).
type multilineErrExec struct{}

func (multilineErrExec) Exec(context.Context, []string) (probe.ExecResult, error) {
	return probe.ExecResult{}, errors.New("agent exec: 500: got timeout:\nVM 990000 qga command failed")
}

// A probe reason with a line break is logged as one verdict line, and a
// teardown that changes nothing logs no "verdict now" (issue #42).
func TestVerdictLineSingleWithMultilineReason(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.tgt.Exec[990000] = multilineErrExec{}
	dir, _ := f.withRunLog(t)

	f.run(context.Background(), Options{Trigger: "manual"})

	g := readLog(t, dir, "VM101.log")
	if strings.Contains(g, "verdict now") {
		t.Errorf("spurious verdict now:\n%s", g)
	}
	if n := strings.Count(g, " verdict ERROR · "); n != 1 {
		t.Errorf("%d verdict lines, want 1:\n%s", n, g)
	}
	if !strings.Contains(g, "got timeout: VM 990000 qga command failed") {
		t.Errorf("verdict reason not on one line:\n%s", g)
	}
}

// A Windows guest's stop reasons are logged under "service details:", not
// "boot log:" (issue #44).
func TestWindowsServiceDetailsHeading(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.tgt.Boot[990000] = target.BootInfo{OS: probe.Windows, OSName: "Microsoft Windows"}
	f.tgt.Exec[990000] = probetest.Scripted{
		"powershell.exe -NoProfile -NonInteractive -Command " + probe.WindowsServicesScript: {Stdout: "Spooler\t1077\t0\t\t\r\n"},
	}
	dir, _ := f.withRunLog(t)

	f.run(context.Background(), Options{Trigger: "manual"})

	g := readLog(t, dir, "VM101.log")
	wantInOrder(t, "VM101.log", g, "failed units: Spooler", "service details:", "Spooler stopped: not started since boot (exit code 1077)")
	if strings.Contains(g, "boot log:") {
		t.Errorf("Windows details logged as a boot log:\n%s", g)
	}
}

// A task error without an exit status still names its cause, on one line.
func TestRestoreTaskNoExitStatus(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.tgt.RestoreErr = map[int]error{990000: &pve.TaskError{UPID: "UPID:x", ExitStatus: "  "}}
	f.withRunLog(t)

	r := byVMID(t, f.run(context.Background(), Options{Trigger: "manual"}))[101]

	if r.Reason == "restore failed: " || !strings.Contains(r.Reason, "UPID:x") || strings.Contains(r.Reason, "\n") {
		t.Errorf("reason = %q", r.Reason)
	}
}

// An admission ERROR reaches the service log once, as the result line.
func TestAdmissionErrorNotForwardedTwice(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	delete(f.api.BackupConfigs, f.api.Backups["pbs"][0].VolID)
	dir, _ := f.withRunLog(t)

	s := f.run(context.Background(), Options{Trigger: "manual"})

	wantResult(t, byVMID(t, s)[101], model.Error, byVMID(t, s)[101].Reason)
	if n := strings.Count(readLog(t, dir, "run.log"), "VM101 guest not proofed"); n != 0 {
		t.Errorf("forwarded %d times", n)
	}
}

// Teardown errors forwarded to run.log carry the temporary VMID.
func TestTeardownErrorHasVMID(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.tgt.DestroyErr = map[int]error{990000: errors.New("destroy timed out")}
	dir, _ := f.withRunLog(t)

	f.run(context.Background(), Options{Trigger: "manual"})

	if r := readLog(t, dir, "run.log"); !strings.Contains(r, "left for the janitor") || !strings.Contains(r, "vmid=990000") {
		t.Errorf("run.log:\n%s", r)
	}
}

// A VMID whose job left an InFlight record (its teardown failed, e.g. the
// unprotect) stays reserved for the rest of the run: handing it to another
// job would overwrite the record, and that backup would stay protected for
// good (code review I2). Its space and RAM are still released.
func TestReleaseKeepsVMIDWithInFlightRecord(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	orig := false
	if err := f.d.Store.Update(func(st *state.State) error {
		st.InFlight[990000] = state.Job{TempVMID: 990000, VolID: "pbs:backup/vm/101/x", Storage: "pbs", ProtectedOrig: &orig, Stage: state.StageDestroyed}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p := &pool{d: f.d, inUse: map[int]bool{990000: true, 990001: true}, spaceRes: 3, ramRes: 5}
	p.release(lease{vmid: 990000, space: 1, ram: 2})
	p.release(lease{vmid: 990001, space: 2, ram: 3})
	if !p.inUse[990000] {
		t.Error("VMID 990000 freed while its InFlight record remains")
	}
	if p.inUse[990001] {
		t.Error("VMID 990001 not freed")
	}
	if p.spaceRes != 0 || p.ramRes != 0 {
		t.Errorf("reservations = %d space, %d RAM; want 0", p.spaceRes, p.ramRes)
	}
}

// unprotectFails refuses to clear protected on one volume, as a PBS that
// keeps refusing would.
type unprotectFails struct {
	pve.API
	volid string
}

func (a unprotectFails) SetVolumeAttrs(ctx context.Context, node, storage, volid string, notes *string, protected *bool) error {
	if volid == a.volid && protected != nil && !*protected {
		return errors.New("unprotect refused")
	}
	return a.API.SetVolumeAttrs(ctx, node, storage, volid, notes, protected)
}

// A record the janitor cannot finish (its guest is gone, the unprotect
// keeps failing) stops the run at preflight and is kept: no later run can
// reuse its VMID and overwrite it (code review I2, across runs).
func TestUnfinishedRecordStopsRun(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	stuck := f.add("pbs", model.KindQEMU, 102, 1024, "g102 · PBP PROVEN 2026-10-18 02:14 · ok")
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.d.API = unprotectFails{API: f.d.API, volid: stuck.VolID}
	orig := false
	if err := f.d.Store.Update(func(st *state.State) error {
		st.InFlight[990000] = state.Job{TempVMID: 990000, Kind: model.KindQEMU, VolID: stuck.VolID, Storage: "pbs", ProtectedOrig: &orig, Stage: state.StageDestroyed}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	s := f.run(context.Background(), Options{Trigger: "manual"})

	if !strings.Contains(s.RunError, "janitor") || !strings.Contains(s.RunError, "unprotect refused") {
		t.Errorf("RunError = %q, want the janitor's failure", s.RunError)
	}
	if rs := f.tgt.restores(); len(rs) != 0 {
		t.Errorf("restores = %q; want none", rs)
	}
	if _, ok := f.d.Store.Snapshot().InFlight[990000]; !ok {
		t.Error("the unfinished record for 990000 was lost")
	}
}

// Once the daemon is stopping, no further proofs start: the remaining
// guests are SKIPPED "PBP stopping", nothing is restored, and their backups'
// notes are left alone (code review I3).
func TestRunStopsAdmittingWhenStopping(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "own note")
	f.add("pbs", model.KindQEMU, 102, 1024, "")
	stop := make(chan struct{})
	close(stop)

	s := f.run(context.Background(), Options{Trigger: "schedule", Stop: stop})

	for vmid, r := range byVMID(t, s) {
		if r.Verdict != model.Skipped || r.Reason != "PBP stopping" {
			t.Errorf("guest %d: got %s %q, want SKIPPED \"PBP stopping\"", vmid, r.Verdict, r.Reason)
		}
	}
	if rs := f.tgt.restores(); len(rs) != 0 {
		t.Errorf("restores = %q, want none", rs)
	}
	if n := f.api.Backups["pbs"][0].Notes; n != "own note" {
		t.Errorf("notes = %q", n)
	}
}

// stopOnExec closes stop on the first command run in its guest, i.e. while
// that guest's proof is in flight, then behaves like ex.
type stopOnExec struct {
	ex   probe.Executor
	once *sync.Once
	stop chan struct{}
}

func (s stopOnExec) Exec(ctx context.Context, argv []string) (probe.ExecResult, error) {
	s.once.Do(func() { close(s.stop) })
	return s.ex.Exec(ctx, argv)
}

// A stop requested while a proof is in flight lets that proof finish
// (PROVEN, notes written) and starts no further one (code review I3).
func TestRunStopMidProofFinishesInFlight(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "")
	f.add("pbs", model.KindQEMU, 102, 1024, "")
	stop := make(chan struct{})
	f.tgt.Exec[990000] = stopOnExec{ex: healthy(), once: &sync.Once{}, stop: stop}

	s := f.run(context.Background(), Options{Trigger: "schedule", Stop: stop})

	got := byVMID(t, s)
	if r := got[101]; r.Verdict != model.Proven {
		t.Errorf("in-flight guest 101: got %s %q, want PROVEN", r.Verdict, r.Reason)
	}
	if r := got[102]; r.Verdict != model.Skipped || r.Reason != "PBP stopping" {
		t.Errorf("guest 102: got %s %q, want SKIPPED \"PBP stopping\"", r.Verdict, r.Reason)
	}
	if rs := f.tgt.restores(); len(rs) != 1 {
		t.Errorf("restores = %q, want only guest 101", rs)
	}
}

// Notes in the format of 0.5 to 0.7 (the PBP line first, the guest's name
// below it) get the name back in front, on every backup of a guest and not
// only the one proofed or skipped as already proven, so a search by name
// finds them (issue #76). An excluded guest's notes are left alone.
func TestRunMigratesOldNotes(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "PBP PROVEN 2026-10-18 02:14 · agent ok\ng101")
	older := model.Backup{
		Storage: "pbs", Notes: "PBP FAILED 2026-10-11 02:14 · failed: x.service\nweekly",
		VolID: "pbs:backup/qemu/101/2026-10-11T22:00:00Z", Size: gib,
		Key:  model.GuestKey{Kind: model.KindQEMU, VMID: 101},
		Time: time.Date(2026, 10, 11, 22, 0, 0, 0, time.UTC),
	}
	f.api.Backups["pbs"] = append(f.api.Backups["pbs"], older)
	f.api.BackupConfigs[older.VolID] = "name: g101\n"
	excluded := f.add("pbs", model.KindQEMU, 104, 1024, "PBP PROVEN 2026-10-18 02:14 · ok\ng104")
	f.api.BackupConfigs[excluded.VolID] += "tags: no-proof\n"
	f.d.Cfg.Selection.Exclude.Tags = []string{"no-proof"}
	for _, b := range f.api.Backups["pbs"][:2] {
		f.allow(b.VolID)
	}

	s := f.run(context.Background(), Options{Trigger: "manual"})

	if r := byVMID(t, s)[101]; r.Verdict != model.Skipped || !r.AlreadyProven {
		t.Fatalf("101 = %s %q", r.Verdict, r.Reason)
	}
	got := map[string]string{}
	for _, b := range f.api.Backups["pbs"] {
		got[b.VolID] = b.Notes
	}
	for volid, want := range map[string]string{
		f.api.Backups["pbs"][0].VolID: "g101 · PBP PROVEN 2026-10-18 02:14 · agent ok",
		older.VolID:                   "g101 · PBP FAILED 2026-10-11 02:14 · failed: x.service\nweekly",
		excluded.VolID:                "PBP PROVEN 2026-10-18 02:14 · ok\ng104",
	} {
		if got[volid] != want {
			t.Errorf("%s notes = %q, want %q", volid, got[volid], want)
		}
	}
	if !strings.Contains(f.logBuf.String(), "added the guest name in front of the PBP line on 2 older backups") {
		t.Errorf("migration not logged:\n%s", f.logBuf.String())
	}
}

// The notes sweep stops with the run: a run that is stopping leaves the old
// format for the next run and says how many are left.
func TestRunMigrateNotesStops(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	b := f.add("pbs", model.KindQEMU, 101, 1024, "PBP PROVEN 2026-10-18 02:14 · agent ok\ng101")
	stop := make(chan struct{})
	close(stop)

	f.run(context.Background(), Options{Trigger: "manual", Stop: stop})

	if got := f.api.Backups["pbs"][0].Notes; got != b.Notes {
		t.Errorf("notes rewritten while stopping: %q", got)
	}
	if !strings.Contains(f.logBuf.String(), "0 failed, 1 left for the next run") {
		t.Errorf("left-over count not logged:\n%s", f.logBuf.String())
	}
}

// An old-format backup whose config cannot be read is named by its label,
// unless tags may exclude guests: then its notes are left alone, without a
// warning each run.
func TestRunMigrateNotesUnreadableConfig(t *testing.T) {
	for _, tags := range []bool{false, true} {
		t.Run(fmt.Sprintf("exclude tags %v", tags), func(t *testing.T) {
			f := newRunFixture(t, 990000, 990009)
			b := f.add("pbs", model.KindQEMU, 101, 1024, "PBP PROVEN 2026-10-18 02:14 · agent ok\ng101")
			f.api.Fail["OriginalConfig"] = errors.New("extractconfig failed")
			want := "VM101 · PBP PROVEN 2026-10-18 02:14 · agent ok\ng101"
			if tags {
				f.d.Cfg.Selection.Exclude.Tags = []string{"no-proof"}
				want = b.Notes
			} else {
				f.allow(b.VolID)
			}

			f.run(context.Background(), Options{Trigger: "manual"})

			if got := f.api.Backups["pbs"][0].Notes; got != want {
				t.Errorf("notes = %q, want %q", got, want)
			}
			if strings.Contains(f.logBuf.String(), "level=WARN") {
				t.Errorf("warned:\n%s", f.logBuf.String())
			}
		})
	}
}

// An already-proven guest is named in the notification (issue #77): by its
// live name, or, when it is gone, by the name in front of its PBP line.
// Without the live guest list the run still goes on.
func TestRunAlreadyProvenNames(t *testing.T) {
	f := newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "db01 · PBP PROVEN 2026-10-18 02:14 · ok")
	f.add("pbs", model.KindQEMU, 102, 1024, "old-web · PBP PROVEN 2026-10-18 02:14 · ok")
	f.api.GuestList = []pve.GuestRef{{Key: model.GuestKey{Kind: model.KindQEMU, VMID: 101}, Node: "pve1", Name: "db01-live"}}

	r := byVMID(t, f.run(context.Background(), Options{Trigger: "manual"}))

	if r[101].Name != "db01-live" || r[102].Name != "old-web" {
		t.Errorf("names = %q, %q", r[101].Name, r[102].Name)
	}

	f = newRunFixture(t, 990000, 990009)
	f.add("pbs", model.KindQEMU, 101, 1024, "db01 · PBP PROVEN 2026-10-18 02:14 · ok")
	f.api.Fail["Guests"] = errors.New("api down")
	s := f.run(context.Background(), Options{Trigger: "manual"})
	if s.RunError != "" || byVMID(t, s)[101].Name != "db01" {
		t.Errorf("run error %q, name %q", s.RunError, byVMID(t, s)[101].Name)
	}
}
