package pvefake

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/model"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/privs"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/pve"
)

var _ pve.API = (*Fake)(nil)

const volid = "PBS:backup/vm/100/2026-07-26T06:00:03Z"

func seeded() *Fake {
	f := New()
	f.BackupConfigs[volid] = "#a note\nname: vm100\ncores: 4\nnet0: virtio=BC:24:11:00:00:03,bridge=vmbr0\n\n[PENDING]\ncores: 8\n[snap1]\nname: other\n"
	return f
}

func TestRestoreThenGuestConfig(t *testing.T) {
	ctx := context.Background()
	f := seeded()
	upid, err := f.Restore(ctx, "pve1", model.KindQEMU, 9100, volid, "scratch", nil)
	if err != nil || upid == "" {
		t.Fatalf("upid=%q err=%v", upid, err)
	}
	cfg, err := f.GuestConfig(ctx, "pve1", model.KindQEMU, 9100)
	if err != nil {
		t.Fatal(err)
	}
	// onboot=0 is the restore override the real client sends.
	want := map[string]string{"name": "vm100", "cores": "4", "net0": "virtio=BC:24:11:00:00:03,bridge=vmbr0", "onboot": "0"}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("cfg = %v", cfg)
	}
	g, _ := f.Guests(ctx)
	if len(g) != 1 || g[0].Node != "pve1" || g[0].Key.VMID != 9100 || g[0].Name != "vm100" {
		t.Errorf("guests = %+v", g)
	}
	if err := f.WaitTask(ctx, "pve1", upid); err != nil {
		t.Error(err)
	}
}

func TestLifecycle(t *testing.T) {
	ctx := context.Background()
	f := seeded()
	if _, err := f.Restore(ctx, "pve1", model.KindQEMU, 9100, volid, "scratch", nil); err != nil {
		t.Fatal(err)
	}
	status := func() string { s, _ := f.GuestStatus(ctx, "pve1", model.KindQEMU, 9100); return s }
	if _, err := f.Start(ctx, "pve1", model.KindQEMU, 9100); err != nil {
		t.Fatal(err)
	}
	if status() != "running" {
		t.Errorf("after Start: %q", status())
	}
	if _, err := f.Shutdown(ctx, "pve1", model.KindQEMU, 9100); err != nil {
		t.Fatal(err)
	}
	if status() != "stopped" {
		t.Errorf("after Shutdown: %q", status())
	}
	if _, err := f.Start(ctx, "pve1", model.KindQEMU, 9100); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stop(ctx, "pve1", model.KindQEMU, 9100); err != nil {
		t.Fatal(err)
	}
	if status() != "stopped" {
		t.Errorf("after Stop: %q", status())
	}
	if err := f.SetGuestConfig(ctx, "pve1", model.KindQEMU, 9100, map[string]string{"onboot": "0"}, []string{"cores"}); err != nil {
		t.Fatal(err)
	}
	cfg, _ := f.GuestConfig(ctx, "pve1", model.KindQEMU, 9100)
	if cfg["onboot"] != "0" || cfg["cores"] != "" {
		t.Errorf("cfg = %v", cfg)
	}
	if _, err := f.Destroy(ctx, "pve1", model.KindQEMU, 9100, true); err != nil {
		t.Fatal(err)
	}
	if g, _ := f.Guests(ctx); len(g) != 0 {
		t.Errorf("guests after Destroy = %+v", g)
	}
	if _, err := f.GuestStatus(ctx, "pve1", model.KindQEMU, 9100); err == nil {
		t.Error("status of destroyed guest should fail")
	}
}

func TestFailInjectionAndCalls(t *testing.T) {
	ctx := context.Background()
	f := seeded()
	boom := errors.New("boom")
	f.Fail["Start"] = boom
	if _, err := f.Restore(ctx, "pve1", model.KindQEMU, 9100, volid, "scratch", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Start(ctx, "pve1", model.KindQEMU, 9100); err != boom {
		t.Errorf("Start err = %v", err)
	}
	want := []string{"Restore pve1 qemu 9100 " + volid + " scratch", "Start pve1 qemu 9100"}
	if got := f.CallLog(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls = %q", got)
	}
}

func TestSeededReads(t *testing.T) {
	ctx := context.Background()
	f := New()
	f.Backups["PBS"] = []model.Backup{{Storage: "PBS", VolID: volid}}
	f.Storage["scratch"] = pve.StorageStatus{Active: true, Avail: 5}
	f.Memory = pve.NodeMemory{Total: 10, Available: 9}
	f.Ifaces["vmbr0"] = pve.NetIface{Iface: "vmbr0"}
	f.VersionString = "9.9.9"
	if b, _ := f.ListBackups(ctx, "pve1", "PBS"); len(b) != 1 {
		t.Error(b)
	}
	if s, _ := f.StorageStatus(ctx, "pve1", "scratch"); s.Avail != 5 {
		t.Error(s)
	}
	if m, _ := f.NodeMemory(ctx, "pve1"); m.Available != 9 {
		t.Error(m)
	}
	if n, _ := f.NetIface(ctx, "pve1", "vmbr0"); n.Iface != "vmbr0" {
		t.Error(n)
	}
	if v, _ := f.Version(ctx); v != "9.9.9" {
		t.Error(v)
	}
	if _, err := f.StorageStatus(ctx, "pve1", "nope"); err == nil {
		t.Error("unknown storage should fail")
	}
}

func TestConcurrentUse(t *testing.T) {
	ctx := context.Background()
	f := seeded()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(vmid int) {
			defer wg.Done()
			if _, err := f.Restore(ctx, "pve1", model.KindQEMU, vmid, volid, "scratch", nil); err != nil {
				t.Error(err)
			}
			if _, err := f.Start(ctx, "pve1", model.KindQEMU, vmid); err != nil {
				t.Error(err)
			}
			if _, err := f.Stop(ctx, "pve1", model.KindQEMU, vmid); err != nil {
				t.Error(err)
			}
			if _, err := f.Destroy(ctx, "pve1", model.KindQEMU, vmid, true); err != nil {
				t.Error(err)
			}
		}(9000 + i)
	}
	wg.Wait()
	if g, _ := f.Guests(ctx); len(g) != 0 {
		t.Errorf("leftover guests: %+v", g)
	}
}

// Like PBS, the listing shows only the first line of the notes; VolumeNotes
// returns them in full.
func TestNotesFirstLineInListing(t *testing.T) {
	f := New()
	f.Backups["pbs"] = []model.Backup{{Storage: "pbs", VolID: "pbs:backup/ct/1/x", Notes: "first\nsecond"}}
	bs, _ := f.ListBackups(context.Background(), "pve1", "pbs")
	if bs[0].Notes != "first" {
		t.Errorf("listed notes %q", bs[0].Notes)
	}
	if n, err := f.VolumeNotes(context.Background(), "pve1", "pbs", "pbs:backup/ct/1/x"); err != nil || n != "first\nsecond" {
		t.Errorf("VolumeNotes %q %v", n, err)
	}
	if f.Backups["pbs"][0].Notes != "first\nsecond" {
		t.Error("listing modified the seeded notes")
	}
}

// Like PVE, a protected guest cannot be destroyed.
func TestDestroyRefusesProtected(t *testing.T) {
	f := New()
	f.GuestList = []pve.GuestRef{{Key: model.GuestKey{Kind: model.KindQEMU, VMID: 990000}, Status: "stopped"}}
	f.Configs[990000] = map[string]string{"protection": "1"}
	if _, err := f.Destroy(context.Background(), "pve1", model.KindQEMU, 990000, true); err == nil {
		t.Fatal("destroyed a protected guest")
	}
	if len(f.GuestList) != 1 {
		t.Fatal("guest removed")
	}
}

// Like the real API, restoring a volid that was never seeded fails and creates nothing.
func TestRestoreUnseededVolid(t *testing.T) {
	f := New()
	if _, err := f.Restore(context.Background(), "pve1", model.KindQEMU, 9100, volid, "scratch", nil); err == nil {
		t.Fatal("Restore of an unseeded volid succeeded")
	}
	if len(f.GuestList) != 0 || len(f.Configs) != 0 {
		t.Errorf("failed Restore left state: %+v %v", f.GuestList, f.Configs)
	}
}

func TestSetGuestConfigRecordsArguments(t *testing.T) {
	ctx := context.Background()
	f := seeded()
	if _, err := f.Restore(ctx, "pve1", model.KindQEMU, 9100, volid, "scratch", nil); err != nil {
		t.Fatal(err)
	}
	f.ResetCalls()
	if err := f.SetGuestConfig(ctx, "pve1", model.KindQEMU, 9100, map[string]string{"b": "2", "a": "1"}, []string{"cores"}); err != nil {
		t.Fatal(err)
	}
	want := []string{"SetGuestConfig pve1 qemu 9100 set=map[a:1 b:2] del=[cores]"}
	if got := f.CallLog(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

// A guest seeded in GuestList without a Configs entry has an empty config, not "not found".
func TestSeededGuestWithoutConfig(t *testing.T) {
	ctx := context.Background()
	f := New()
	f.GuestList = []pve.GuestRef{{Key: model.GuestKey{Kind: model.KindQEMU, VMID: 100}, Status: "stopped"}}
	cfg, err := f.GuestConfig(ctx, "pve1", model.KindQEMU, 100)
	if err != nil || len(cfg) != 0 {
		t.Fatalf("cfg=%v err=%v", cfg, err)
	}
	if err := f.SetGuestConfig(ctx, "pve1", model.KindQEMU, 100, map[string]string{"tags": "x"}, nil); err != nil {
		t.Fatal(err)
	}
	if cfg, _ := f.GuestConfig(ctx, "pve1", model.KindQEMU, 100); cfg["tags"] != "x" {
		t.Errorf("cfg = %v", cfg)
	}
	if _, err := f.GuestConfig(ctx, "pve1", model.KindQEMU, 101); err == nil {
		t.Error("unlisted guest should not be found")
	}
	if err := f.SetGuestConfig(ctx, "pve1", model.KindQEMU, 101, nil, nil); err == nil {
		t.Error("SetGuestConfig on an unlisted guest should fail")
	}
}

func TestOriginalConfig(t *testing.T) {
	ctx := context.Background()
	f := seeded()
	if got, err := f.OriginalConfig(ctx, "pve1", volid); err != nil || got != f.BackupConfigs[volid] {
		t.Errorf("got %q %v", got, err)
	}
	if _, err := f.OriginalConfig(ctx, "pve1", "nope"); err == nil {
		t.Error("unseeded volid should fail")
	}
}

func TestAgentMethods(t *testing.T) {
	ctx := context.Background()
	f := New()
	if err := f.AgentPing(ctx, "pve1", 100); err != nil {
		t.Error(err)
	}
	if o, err := f.AgentOSInfo(ctx, "pve1", 100); err != nil || o.ID != "debian" {
		t.Errorf("os = %+v %v", o, err)
	}
	pid, err := f.AgentExec(ctx, "pve1", 100, []string{"echo", "hi"})
	if err != nil {
		t.Fatal(err)
	}
	if st, err := f.AgentExecStatus(ctx, "pve1", 100, pid); err != nil || !st.Exited {
		t.Errorf("status = %+v %v", st, err)
	}
	want := []string{"AgentPing pve1 100", "AgentOSInfo pve1 100", "AgentExec pve1 100 echo hi", "AgentExecStatus pve1 100 1"}
	if got := f.CallLog(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls = %q", got)
	}
}

// Fail applies to every method, not just Start.
func TestFailOnOtherMethods(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")
	f := seeded()
	f.GuestList = []pve.GuestRef{{Key: model.GuestKey{Kind: model.KindQEMU, VMID: 100}, Status: "stopped"}}
	calls := map[string]func() error{
		"Version":        func() error { _, err := f.Version(ctx); return err },
		"ListBackups":    func() error { _, err := f.ListBackups(ctx, "pve1", "PBS"); return err },
		"VolumeNotes":    func() error { _, err := f.VolumeNotes(ctx, "pve1", "PBS", volid); return err },
		"SetVolumeAttrs": func() error { return f.SetVolumeAttrs(ctx, "pve1", "PBS", volid, nil, nil) },
		"StorageStatus":  func() error { _, err := f.StorageStatus(ctx, "pve1", "scratch"); return err },
		"NodeMemory":     func() error { _, err := f.NodeMemory(ctx, "pve1"); return err },
		"NetIface":       func() error { _, err := f.NetIface(ctx, "pve1", "vmbr0"); return err },
		"WaitTask":       func() error { return f.WaitTask(ctx, "pve1", "u") },
		"Guests":         func() error { _, err := f.Guests(ctx); return err },
		"Restore": func() error {
			_, err := f.Restore(ctx, "pve1", model.KindQEMU, 9100, volid, "scratch", nil)
			return err
		},
		"GuestConfig":     func() error { _, err := f.GuestConfig(ctx, "pve1", model.KindQEMU, 100); return err },
		"SetGuestConfig":  func() error { return f.SetGuestConfig(ctx, "pve1", model.KindQEMU, 100, nil, nil) },
		"OriginalConfig":  func() error { _, err := f.OriginalConfig(ctx, "pve1", volid); return err },
		"Start":           func() error { _, err := f.Start(ctx, "pve1", model.KindQEMU, 100); return err },
		"Shutdown":        func() error { _, err := f.Shutdown(ctx, "pve1", model.KindQEMU, 100); return err },
		"Stop":            func() error { _, err := f.Stop(ctx, "pve1", model.KindQEMU, 100); return err },
		"Destroy":         func() error { _, err := f.Destroy(ctx, "pve1", model.KindQEMU, 100, true); return err },
		"GuestStatus":     func() error { _, err := f.GuestStatus(ctx, "pve1", model.KindQEMU, 100); return err },
		"AgentPing":       func() error { return f.AgentPing(ctx, "pve1", 100) },
		"AgentOSInfo":     func() error { _, err := f.AgentOSInfo(ctx, "pve1", 100); return err },
		"AgentExec":       func() error { _, err := f.AgentExec(ctx, "pve1", 100, nil); return err },
		"AgentExecStatus": func() error { _, err := f.AgentExecStatus(ctx, "pve1", 100, 1); return err },
	}
	for name, call := range calls {
		f.Fail[name] = boom
		if err := call(); err != boom {
			t.Errorf("%s: err = %v, want injected failure", name, err)
		}
		delete(f.Fail, name)
	}
	if len(f.GuestList) != 1 {
		t.Errorf("failed calls changed state: %+v", f.GuestList)
	}
}

// SetVolumeAttrs logs the guest the backup belongs to, "unknown" for an
// unseeded volid, which fails like on PVE.
func TestSetVolumeAttrsLogsGuest(t *testing.T) {
	ctx := context.Background()
	f := New()
	f.Backups["PBS"] = []model.Backup{{Storage: "PBS", VolID: volid, Key: model.GuestKey{Kind: model.KindQEMU, VMID: 100}}}
	if err := f.SetVolumeAttrs(ctx, "pve1", "PBS", volid, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.SetVolumeAttrs(ctx, "pve1", "PBS", "PBS:nope", nil, nil); err == nil {
		t.Fatal("unknown volid accepted")
	}
	want := []string{"SetVolumeAttrs pve1 PBS " + volid + " guest=qemu/100", "SetVolumeAttrs pve1 PBS PBS:nope guest=unknown"}
	if got := f.CallLog(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls = %q", got)
	}
}

// Like PVE: a running guest cannot be destroyed, calls naming another node
// fail, the listing shows the config's tags and name, and FailOn can fail
// one particular call (code review I20).
func TestBehavesLikePVE(t *testing.T) {
	ctx := context.Background()
	f := seeded()
	if _, err := f.Restore(ctx, "pve1", model.KindQEMU, 9000, volid, "scratch", nil); err != nil {
		t.Fatal(err)
	}
	if err := f.SetGuestConfig(ctx, "pve1", model.KindQEMU, 9000, map[string]string{"tags": "pbp;web", "name": "pbp-9000"}, nil); err != nil {
		t.Fatal(err)
	}
	g, _ := f.Guests(ctx)
	if i := slices.IndexFunc(g, func(r pve.GuestRef) bool { return r.Key.VMID == 9000 }); i < 0 ||
		!slices.Equal(g[i].Tags, []string{"pbp", "web"}) || g[i].Name != "pbp-9000" {
		t.Errorf("listing: %+v", g)
	}
	if _, err := f.Start(ctx, "pve1", model.KindQEMU, 9000); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Destroy(ctx, "pve1", model.KindQEMU, 9000, true); err == nil {
		t.Error("destroyed a running guest")
	}
	if _, err := f.Stop(ctx, "pve2", model.KindQEMU, 9000); err == nil {
		t.Error("call on another node accepted")
	}
	f.Node = "pve2"
	if _, err := f.Stop(ctx, "pve2", model.KindQEMU, 9000); err != nil {
		t.Errorf("configured node refused: %v", err)
	}
	boom := errors.New("boom")
	n := 0
	f.FailOn = func(method string, args []string) error {
		if method == "SetGuestConfig" && args[2] == "9000" {
			if n++; n == 2 {
				return boom
			}
		}
		return nil
	}
	if err := f.SetGuestConfig(ctx, "pve2", model.KindQEMU, 9000, map[string]string{"a": "1"}, nil); err != nil {
		t.Errorf("first call: %v", err)
	}
	if err := f.SetGuestConfig(ctx, "pve2", model.KindQEMU, 9000, map[string]string{"a": "2"}, nil); err != boom {
		t.Errorf("second call: %v, want boom", err)
	}
}

func TestPrivilegesDefaultToRole(t *testing.T) {
	ctx := context.Background()
	f := New()
	got, err := f.Privileges(ctx, "/vms")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range privs.RolePrivs {
		if !got[p] {
			t.Errorf("unlisted /vms lacks %s: %v", p, got)
		}
	}
	f.Privs = map[string][]string{"/vms": {}}
	if got, _ := f.Privileges(ctx, "/vms"); len(got) != 0 {
		t.Errorf("listed-empty /vms = %v, want none", got)
	}
	if got, _ := f.Privileges(ctx, "/nodes/pve1"); len(got) != len(privs.RolePrivs) {
		t.Errorf("unlisted /nodes/pve1 = %v, want the role", got)
	}
}

// Like PVE for a token: a container backup with a bind mount restores only
// with explicit mount points, which replace the backup's (issue #129).
func TestRestoreLXCBindMount(t *testing.T) {
	ctx := context.Background()
	const ctVol = "PBS:backup/ct/129/2026-11-14T02:00:00Z"
	f := New()
	f.BackupConfigs[ctVol] = "hostname: jellyfin\nrootfs: local-zfs:subvol-129-disk-0,size=8G\n" +
		"mp0: /nfs/music,mp=/nfs/music\nmp1: local-zfs:subvol-129-disk-1,mp=/data,size=1G\nunprivileged: 1\n"
	_, err := f.Restore(ctx, "pve1", model.KindLXC, 9200, ctVol, "scratch", nil)
	if err == nil || !strings.Contains(err.Error(), "restoring 'mp0' to bind mount is only possible for root") {
		t.Fatalf("restore without mount points: err %v", err)
	}
	if _, ok := f.Configs[9200]; ok {
		t.Fatal("a refused restore created a guest")
	}
	mounts := map[string]string{"rootfs": "scratch:8", "mp1": "scratch:1,mp=/data"}
	// Like PVE: explicit mount points need VM.Config.Disk on the guest.
	_, err = f.Restore(ctx, "pve1", model.KindLXC, 9200, ctVol, "scratch", mounts)
	var ae *pve.APIError
	if !errors.As(err, &ae) || ae.Status != 403 || !strings.Contains(err.Error(), "Permission check failed (/vms/9200, VM.Config.Disk)") {
		t.Fatalf("restore without VM.Config.Disk: err %v", err)
	}
	f.Privs = map[string][]string{"/vms/9200": {"VM.Config.Disk"}}
	if _, err := f.Restore(ctx, "pve1", model.KindLXC, 9200, ctVol, "scratch", mounts); err != nil {
		t.Fatal(err)
	}
	cfg := f.Configs[9200]
	if cfg["rootfs"] != "scratch:subvol-9200-disk-0,size=8G" || cfg["mp1"] != "scratch:subvol-9200-disk-1,mp=/data,size=1G" {
		t.Errorf("mount points rootfs %q mp1 %q", cfg["rootfs"], cfg["mp1"])
	}
	if _, ok := cfg["mp0"]; ok {
		t.Errorf("the bind mount came back: %q", cfg["mp0"])
	}
	if cfg["hostname"] != "jellyfin" || cfg["unprivileged"] != "1" {
		t.Errorf("the rest of the config was not merged: %v", cfg)
	}
	if calls := f.CallLog(); !slices.Contains(calls, "Restore pve1 lxc 9200 "+ctVol+" scratch map[mp1:scratch:1,mp=/data rootfs:scratch:8]") {
		t.Errorf("calls %q", calls)
	}
}

// The fake refuses what PVE refuses in an explicit-mount restore, so a
// malformed request from PBP fails the tests instead of passing them.
func TestRestoreLXCMountsValidated(t *testing.T) {
	ctx := context.Background()
	const ctVol = "PBS:backup/ct/129/2026-11-14T02:00:00Z"
	for _, tc := range []struct {
		name   string
		mounts map[string]string
		want   string
	}{
		{"no rootfs", map[string]string{"mp1": "scratch:1,mp=/data"}, "'rootfs' not set"},
		{"host path", map[string]string{"rootfs": "scratch:8", "mp0": "/nfs/music,mp=/nfs/music"}, "only root can pass arbitrary filesystem paths"},
		{"not a new allocation", map[string]string{"rootfs": "scratch:8G"}, "not a new allocation"},
		{"no mount path", map[string]string{"rootfs": "scratch:8", "mp1": "scratch:1"}, "mp1 has no mp="},
		{"other key", map[string]string{"rootfs": "scratch:8", "net0": "name=eth0"}, "net0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := New()
			f.BackupConfigs[ctVol] = "rootfs: local-zfs:subvol-129-disk-0,size=8G\nmp0: /nfs/music,mp=/nfs/music\n"
			f.Privs = map[string][]string{"/vms/9200": {"VM.Config.Disk"}}
			_, err := f.Restore(ctx, "pve1", model.KindLXC, 9200, ctVol, "scratch", tc.mounts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err %v, want it to contain %q", err, tc.want)
			}
		})
	}
	// Datastore.AllocateSpace on the storage, too.
	f := New()
	f.BackupConfigs[ctVol] = "rootfs: local-zfs:subvol-129-disk-0,size=8G\nmp0: /nfs/music,mp=/nfs/music\n"
	f.Privs = map[string][]string{"/vms/9200": {"VM.Config.Disk"}, "/storage/scratch": {}}
	if _, err := f.Restore(ctx, "pve1", model.KindLXC, 9200, ctVol, "scratch", map[string]string{"rootfs": "scratch:8"}); err == nil ||
		!strings.Contains(err.Error(), "Permission check failed (/storage/scratch, Datastore.AllocateSpace)") {
		t.Errorf("without Datastore.AllocateSpace: err %v", err)
	}
	// Disks are numbered in mount point order (mp2 before mp10), and sizes
	// read as PVE writes them.
	f = New()
	f.BackupConfigs[ctVol] = "rootfs: local-zfs:subvol-129-disk-0,size=8G\nmp0: volume=/nfs/music,mp=/nfs/music\n"
	f.Privs = map[string][]string{"/vms/9200": {"VM.Config.Disk"}}
	if _, err := f.Restore(ctx, "pve1", model.KindLXC, 9200, ctVol, "scratch", nil); err == nil {
		t.Error("a volume= bind mount restored without explicit mount points")
	}
	mounts := map[string]string{"rootfs": "scratch:8", "mp2": "scratch:0.5,mp=/a", "mp10": "scratch:0,mp=/b"}
	if _, err := f.Restore(ctx, "pve1", model.KindLXC, 9200, ctVol, "scratch", mounts); err != nil {
		t.Fatal(err)
	}
	cfg := f.Configs[9200]
	if cfg["mp2"] != "scratch:subvol-9200-disk-1,mp=/a,size=512M" || cfg["mp10"] != "scratch:subvol-9200-disk-2,mp=/b,size=0T" {
		t.Errorf("mp2 %q mp10 %q", cfg["mp2"], cfg["mp10"])
	}
}

// Like PVE for any caller but root@pam: a container restore drops every raw
// lxc.* line and keeps devN (pve-container's sanitize_and_merge_config), and
// changing devN or the hookscript afterwards is refused (issue #141).
func TestLXCRootOnlyKeys(t *testing.T) {
	ctx := context.Background()
	const ctVol = "PBS:backup/ct/150/2026-11-17T02:00:00Z"
	f := New()
	f.BackupConfigs[ctVol] = "hostname: vpn\nrootfs: local-zfs:subvol-150-disk-0,size=8G\nunprivileged: 1\n" +
		"dev0: /dev/net/tun\nhookscript: local:snippets/x.sh\n" +
		"lxc.cgroup2.devices.allow: c 188:* rwm\nlxc.mount.entry: /dev/ttyUSB0 dev/ttyUSB0 none bind\n"
	if _, err := f.Restore(ctx, "pve1", model.KindLXC, 9300, ctVol, "scratch", nil); err != nil {
		t.Fatal(err)
	}
	cfg := f.Configs[9300]
	for k := range cfg {
		if strings.HasPrefix(k, "lxc") {
			t.Errorf("raw line %s restored", k)
		}
	}
	if cfg["dev0"] != "/dev/net/tun" || cfg["hookscript"] != "local:snippets/x.sh" {
		t.Errorf("dev0 %q hookscript %q, want both restored", cfg["dev0"], cfg["hookscript"])
	}
	for _, tc := range []struct {
		set  map[string]string
		del  []string
		want string
	}{
		{nil, []string{"dev0"}, "Permission check failed (configuring device passthrough is only allowed for root@pam)"},
		{map[string]string{"dev1": "/dev/fuse"}, nil, "Permission check failed (configuring device passthrough is only allowed for root@pam)"},
		{nil, []string{"hookscript"}, "Permission check failed (changing the hookscript is only allowed for root@pam)"},
	} {
		err := f.SetGuestConfig(ctx, "pve1", model.KindLXC, 9300, tc.set, append([]string{"onboot"}, tc.del...))
		var ae *pve.APIError
		if !errors.As(err, &ae) || ae.Status != 403 || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("set %v del %v: err %v, want 403 %q", tc.set, tc.del, err, tc.want)
		}
	}
	if cfg := f.Configs[9300]; cfg["dev0"] == "" || cfg["onboot"] != "0" {
		t.Errorf("a refused change was applied: %v", cfg)
	}
	if err := f.SetGuestConfig(ctx, "pve1", model.KindLXC, 9300, map[string]string{"tags": "pbp"}, nil); err != nil {
		t.Errorf("an ordinary change was refused: %v", err)
	}
}

// A held lock refuses Destroy and fails Stop's task as PVE 9.2 does, until
// its calls are used up; a container stop ignores a "mounted" lock (#144).
func TestLocks(t *testing.T) {
	ctx := context.Background()
	lxc := func(f *Fake, vmid int, status string) {
		f.GuestList = append(f.GuestList, pve.GuestRef{Key: model.GuestKey{Kind: model.KindLXC, VMID: vmid}, Status: status})
		f.Configs[vmid] = map[string]string{}
	}
	t.Run("destroy refused until the lock's calls are used up", func(t *testing.T) {
		f := New()
		lxc(f, 990000, "stopped")
		f.Locks[990000] = &Lock{Name: "mounted", Calls: 2}
		for i := 0; i < 2; i++ {
			_, err := f.Destroy(ctx, "pve1", model.KindLXC, 990000, true)
			var ae *pve.APIError
			if lock, ok := pve.Locked(err); !ok || lock != "mounted" || !errors.As(err, &ae) || ae.Message != "CT is locked (mounted)" {
				t.Fatalf("try %d: err = %v", i, err)
			}
		}
		id, err := f.Destroy(ctx, "pve1", model.KindLXC, 990000, true)
		if err != nil || f.WaitTask(ctx, "pve1", id) != nil || len(f.GuestList) != 0 {
			t.Fatalf("third try: err = %v, guests %v", err, f.GuestList)
		}
	})
	t.Run("lock inside the destroy task", func(t *testing.T) {
		f := New()
		lxc(f, 990000, "stopped")
		f.Locks[990000] = &Lock{Name: "mounted", Calls: 1, InTask: true}
		id, err := f.Destroy(ctx, "pve1", model.KindLXC, 990000, true)
		if err != nil {
			t.Fatalf("request refused: %v", err)
		}
		if lock, ok := pve.Locked(f.WaitTask(ctx, "pve1", id)); !ok || lock != "mounted" {
			t.Fatalf("task: lock %q, %v", lock, ok)
		}
		if len(f.GuestList) != 1 {
			t.Fatal("guest removed by a failed task")
		}
	})
	t.Run("stop task fails on a VM lock", func(t *testing.T) {
		f := New()
		f.GuestList = []pve.GuestRef{{Key: model.GuestKey{Kind: model.KindQEMU, VMID: 990001}, Status: "running"}}
		f.Configs[990001] = map[string]string{}
		f.Locks[990001] = &Lock{Name: "backup", Calls: 1}
		id, err := f.Stop(ctx, "pve1", model.KindQEMU, 990001)
		if err != nil {
			t.Fatalf("request refused: %v", err)
		}
		werr := f.WaitTask(ctx, "pve1", id)
		if exit, _, ok := pve.TaskFailure(werr); !ok || exit != "VM is locked (backup)" {
			t.Fatalf("task err = %v", werr)
		}
		if f.GuestList[0].Status != "running" {
			t.Error("stopped despite the lock")
		}
	})
	t.Run("lock checked before the scan for unreferenced disks", func(t *testing.T) {
		// PVE runs check_lock before the task whose scan can die.
		f := New()
		lxc(f, 990000, "stopped")
		f.UnreferencedScanErr = errors.New("no such logical volume pve/data")
		f.Locks[990000] = &Lock{Name: "mounted", Calls: 1}
		_, err := f.Destroy(ctx, "pve1", model.KindLXC, 990000, true)
		var ae *pve.APIError
		if !errors.As(err, &ae) || ae.Message != "CT is locked (mounted)" {
			t.Fatalf("err = %v, want the lock refusal", err)
		}
	})
	t.Run("locked stop of a missing guest", func(t *testing.T) {
		f := New()
		f.Locks[990005] = &Lock{Name: "backup", Calls: 1}
		if _, err := f.Stop(ctx, "pve1", model.KindQEMU, 990005); err == nil || !strings.Contains(err.Error(), "not found") {
			t.Fatalf("err = %v", err)
		}
		if f.Locks[990005].Calls != 1 {
			t.Error("lock used up by a missing guest")
		}
	})
	t.Run("locked stop on another node", func(t *testing.T) {
		f := New()
		f.GuestList = []pve.GuestRef{{Key: model.GuestKey{Kind: model.KindQEMU, VMID: 990006}, Status: "running"}}
		f.Locks[990006] = &Lock{Name: "backup", Calls: 1}
		if _, err := f.Stop(ctx, "pve9", model.KindQEMU, 990006); err == nil {
			t.Fatal("stop on an unknown node accepted")
		}
	})
	t.Run("container stop ignores a mounted lock", func(t *testing.T) {
		f := New()
		lxc(f, 990002, "running")
		f.Locks[990002] = &Lock{Name: "mounted", Calls: 1}
		id, err := f.Stop(ctx, "pve1", model.KindLXC, 990002)
		if err != nil || f.WaitTask(ctx, "pve1", id) != nil || f.GuestList[0].Status != "stopped" {
			t.Fatalf("err = %v, status %s", err, f.GuestList[0].Status)
		}
		if f.Locks[990002].Calls != 1 {
			t.Errorf("calls = %d, want 1 (unused)", f.Locks[990002].Calls)
		}
	})
}

// Like PVE for a token (qemu-server's create_vm, restore_merge_config and
// check_restore_permissions): the call's parameters are laid over the
// backed-up config, and the restore task then refuses real USB devices, and
// mapped ones without Mapping.Use, but not a real serial port (issue #148).
func TestRestoreVMDevices(t *testing.T) {
	ctx := context.Background()
	const vol = "PBS:backup/vm/112/2026-12-19T02:00:00Z"
	const realUSB = "only root can set 'usb0' config for real devices"
	for _, tc := range []struct {
		name, lines string
		params      map[string]string
		wantErr     string
		want        map[string]string // config keys after the restore
	}{
		{"real usb", "usb0: host=10c4:ea60\n", nil, realUSB, nil},
		{"real usb, bare", "usb0: 1-1\n", nil, realUSB, nil},
		{"mapped usb", "usb0: mapping=stick\n", nil, "Permission check failed (/mapping/usb/stick, Mapping.Use)", nil},
		{"real serial", "serial0: /dev/ttyS0\n", nil, "", map[string]string{"serial0": "/dev/ttyS0"}},
		{"virtual", "usb0: spice\nserial0: socket\n", nil, "", map[string]string{"usb0": "spice", "serial0": "socket"}},
		{"stand-ins", "usb0: host=10c4:ea60\nusb1: mapping=stick\nserial0: /dev/ttyS0\n", map[string]string{"usb0": "spice", "usb1": "spice", "serial0": "socket"}, "",
			map[string]string{"usb0": "spice", "usb1": "spice", "serial0": "socket"}},
		{"one left out", "usb0: host=10c4:ea60\nusb1: 1-1\n", map[string]string{"usb1": "spice"}, realUSB, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := New()
			f.BackupConfigs[vol] = "name: ha\nscsi0: s:vm-112-disk-0,size=8G\n" + tc.lines
			upid, err := f.Restore(ctx, "pve1", model.KindQEMU, 9200, vol, "scratch", tc.params)
			if err != nil {
				t.Fatal(err)
			}
			err = f.WaitTask(ctx, "pve1", upid)
			if tc.wantErr != "" {
				var te *pve.TaskError
				if !errors.As(err, &te) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("task: %v, want %q", err, tc.wantErr)
				}
				if _, ok := f.Configs[9200]; ok {
					t.Error("a refused restore left a guest")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range tc.want {
				if got := f.Configs[9200][k]; got != v {
					t.Errorf("%s = %q, want %q", k, got, v)
				}
			}
		})
	}
	t.Run("real parameter", func(t *testing.T) {
		f := New()
		f.BackupConfigs[vol] = "name: ha\n"
		for k, v := range map[string]string{"usb0": "host=1-1", "serial0": "/dev/ttyS0"} {
			_, err := f.Restore(ctx, "pve1", model.KindQEMU, 9200, vol, "scratch", map[string]string{k: v})
			if want := "only root can set '" + k + "' config for real devices"; err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s=%s: %v, want %q", k, v, err, want)
			}
		}
	})
}

// Like PVE for a token: a VM's real USB devices and serial ports are
// root@pam's to remove, and their stand-ins are not.
func TestSetGuestConfigVMDevices(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ key, value, want string }{
		{"usb0", "host=10c4:ea60", "only root can set 'usb0' config for real devices"},
		{"usb0", "mapping=stick", "Permission check failed (/mapping/usb/stick, Mapping.Use)"},
		{"serial0", "/dev/ttyS0", "only root can delete 'serial0' config for real devices"},
		{"usb0", "spice", ""},
		{"serial0", "socket", ""},
	} {
		f := New()
		f.Configs[9200] = map[string]string{"name": "ha", tc.key: tc.value}
		f.GuestList = []pve.GuestRef{{Key: model.GuestKey{Kind: model.KindQEMU, VMID: 9200}, Node: "pve1", Status: "stopped"}}
		err := f.SetGuestConfig(ctx, "pve1", model.KindQEMU, 9200, nil, []string{tc.key})
		_, kept := f.Configs[9200][tc.key]
		if tc.want == "" {
			if err != nil || kept {
				t.Errorf("delete %s: %s: err %v, kept %v", tc.key, tc.value, err, kept)
			}
			continue
		}
		var ae *pve.APIError
		if !errors.As(err, &ae) || !strings.Contains(err.Error(), tc.want) || !kept {
			t.Errorf("delete %s: %s: err %v (kept %v), want %q", tc.key, tc.value, err, kept, tc.want)
		}
	}
}
