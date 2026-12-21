// Package pvefake is a deterministic in-memory pve.API for tests.
package pvefake

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/model"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/privs"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/pve"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/testutil"
)

var _ pve.API = (*Fake)(nil)

const fakeNode = "pve1"

// Fake implements pve.API in memory. Seed the exported fields before use; all
// methods are safe for concurrent use. Direct field access by tests is not
// synchronised, so seed before starting workers and read after they finish.
type Fake struct {
	mu sync.Mutex

	// GuestList holds the guests (not named Guests: that is the API method).
	GuestList     []pve.GuestRef
	Configs       map[int]map[string]string
	Backups       map[string][]model.Backup // keyed by storage
	BackupConfigs map[string]string         // keyed by volid: raw original config
	Storage       map[string]pve.StorageStatus
	Memory        pve.NodeMemory
	Ifaces        map[string]pve.NetIface
	VersionString string
	// Fail maps a method name (e.g. "Restore") to an error returned by it.
	Fail map[string]error
	// FailOn, if set, is asked on every call after Fail: a non-nil error
	// fails that one call. args are the call's arguments as logged, so a
	// test can fail, say, only the second SetGuestConfig of one VMID. It
	// runs with the fake locked: it must not call the fake.
	FailOn func(method string, args []string) error
	// Locks holds a lock on a guest by VMID, as another tool on the node
	// might (issue #144); see Lock.
	Locks map[int]*Lock
	// Privs are the token's privileges by ACL path. A path not listed has
	// PBPProofer's privileges (privs.RolePrivs), as pbp node setup grants
	// them; list a path with an empty slice for none. Privileges answers
	// from it.
	Privs map[string][]string
	// UnreferencedScanErr makes every destroy task with unreferenced set
	// fail with this exit status, as PVE's does when a storage enabled on
	// the node is broken (issue #108): Destroy returns a UPID, WaitTask
	// the *pve.TaskError.
	UnreferencedScanErr error
	failedTasks         map[string]*pve.TaskError
	taskSeq             int
	// Node is the only node name the fake answers for, like a real
	// cluster; "" means pve1. Calls naming another node fail.
	Node string
	// calls records each call as "Method arg arg...".
	calls testutil.CallLog
}

func New() *Fake {
	return &Fake{
		Configs:       map[int]map[string]string{},
		Backups:       map[string][]model.Backup{},
		BackupConfigs: map[string]string{},
		Storage:       map[string]pve.StorageStatus{},
		Ifaces:        map[string]pve.NetIface{},
		VersionString: "9.2.18",
		Fail:          map[string]error{},
		Locks:         map[int]*Lock{},
	}
}

// Lock is a lock held on a guest, refused as PVE 9.2 does while Calls is
// above zero; each refused call uses one up. Destroy is refused with HTTP
// 500 "CT is locked (<Name>)" ("VM" for a VM), or, with InTask, starts a
// task that fails with that message (PVE checks again inside the task).
// Stop starts a task that fails with it, except that a container's stop
// ignores a "mounted" lock, as PVE's does.
type Lock struct {
	Name   string
	Calls  int
	InTask bool
}

// held uses up one call of vmid's lock and returns its message, or "" when
// no lock is held. Callers hold f.mu.
func (f *Fake) held(kind model.GuestKind, vmid int) string {
	l := f.Locks[vmid]
	if l == nil || l.Calls <= 0 {
		return ""
	}
	l.Calls--
	who := "VM"
	if kind == model.KindLXC {
		who = "CT"
	}
	return fmt.Sprintf("%s is locked (%s)", who, l.Name)
}

// failTask returns the UPID of a task that WaitTask reports as failed with
// exit. Callers hold f.mu.
func (f *Fake) failTask(op string, vmid int, exit string) string {
	f.taskSeq++
	id := fmt.Sprintf("UPID:%s:fake%04d:%s:%d:", fakeNode, f.taskSeq, op, vmid)
	if f.failedTasks == nil {
		f.failedTasks = map[string]*pve.TaskError{}
	}
	f.failedTasks[id] = &pve.TaskError{UPID: id, ExitStatus: exit, Log: []string{"TASK ERROR: " + exit}}
	return id
}

// begin records the call and returns the injected failure, if any. Callers hold f.mu.
func (f *Fake) begin(method string, args ...any) error {
	parts := append([]string{method}, make([]string, 0, len(args))...)
	for _, a := range args {
		parts = append(parts, fmt.Sprint(a))
	}
	f.calls.Add(strings.Join(parts, " "))
	if err := f.Fail[method]; err != nil {
		return err
	}
	if f.FailOn != nil {
		return f.FailOn(method, parts[1:])
	}
	return nil
}

// at fails a call naming a node other than the fake's, as the real API
// does. Callers hold f.mu.
func (f *Fake) at(node string) error {
	want := f.Node
	if want == "" {
		want = fakeNode
	}
	if node != want {
		return fmt.Errorf("hostname lookup '%s' failed - no such node", node)
	}
	return nil
}

// splitTags splits a PVE tags value (separated by ';', ',' or spaces).
func splitTags(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == ',' || r == ' ' })
}

// syncListing makes GuestList show a guest's config name and tags, like
// /cluster/resources. Callers hold f.mu.
func (f *Fake) syncListing(vmid int) {
	i := f.find(vmid)
	if i < 0 {
		return
	}
	cfg := f.Configs[vmid]
	f.GuestList[i].Tags = splitTags(cfg["tags"])
	name := cfg["name"]
	if name == "" {
		name = cfg["hostname"]
	}
	f.GuestList[i].Name = name
}

// CallLog returns the calls recorded so far, each as "Method arg arg...".
func (f *Fake) CallLog() []string { return f.calls.Snapshot() }

// ResetCalls forgets the calls recorded so far.
func (f *Fake) ResetCalls() { f.calls.Reset() }

func (f *Fake) Version(ctx context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("Version"); err != nil {
		return "", err
	}
	return f.VersionString, nil
}

func (f *Fake) ListBackups(ctx context.Context, node, storage string) ([]model.Backup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("ListBackups", node, storage); err != nil {
		return nil, err
	}
	if err := f.at(node); err != nil {
		return nil, err
	}
	out := append([]model.Backup(nil), f.Backups[storage]...)
	for i := range out {
		// Like PBS: the listing shows only the first line ("comment").
		out[i].Notes, _, _ = strings.Cut(out[i].Notes, "\n")
	}
	return out, nil
}

// VolumeNotes returns the full notes of a seeded backup.
func (f *Fake) VolumeNotes(ctx context.Context, node, storage, volid string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("VolumeNotes", node, storage, volid); err != nil {
		return "", err
	}
	if err := f.at(node); err != nil {
		return "", err
	}
	for _, b := range f.Backups[storage] {
		if b.VolID == volid {
			return b.Notes, nil
		}
	}
	return "", fmt.Errorf("volume %s does not exist", volid)
}

func (f *Fake) VolumeProtected(ctx context.Context, node, storage, volid string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("VolumeProtected", node, storage, volid); err != nil {
		return false, err
	}
	if err := f.at(node); err != nil {
		return false, err
	}
	for _, b := range f.Backups[storage] {
		if b.VolID == volid {
			return b.Protected, nil
		}
	}
	return false, fmt.Errorf("volume %s does not exist", volid)
}

func (f *Fake) SetVolumeAttrs(ctx context.Context, node, storage, volid string, notes *string, protected *bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := f.Backups[storage]
	// The log names the backup's guest so tests can assert which guests' backups were written.
	guest := "unknown"
	for _, b := range list {
		if b.VolID == volid {
			guest = b.Key.String()
		}
	}
	if err := f.begin("SetVolumeAttrs", node, storage, volid, "guest="+guest); err != nil {
		return err
	}
	if err := f.at(node); err != nil {
		return err
	}
	if guest == "unknown" {
		return fmt.Errorf("volume %s does not exist", volid)
	}
	for i := range list {
		if list[i].VolID != volid {
			continue
		}
		if notes != nil {
			list[i].Notes = *notes
		}
		if protected != nil {
			list[i].Protected = *protected
		}
	}
	return nil
}

func (f *Fake) StorageStatus(ctx context.Context, node, storage string) (pve.StorageStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("StorageStatus", node, storage); err != nil {
		return pve.StorageStatus{}, err
	}
	if err := f.at(node); err != nil {
		return pve.StorageStatus{}, err
	}
	s, ok := f.Storage[storage]
	if !ok {
		return pve.StorageStatus{}, fmt.Errorf("storage %s not found", storage)
	}
	return s, nil
}

func (f *Fake) NodeMemory(ctx context.Context, node string) (pve.NodeMemory, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("NodeMemory", node); err != nil {
		return pve.NodeMemory{}, err
	}
	if err := f.at(node); err != nil {
		return pve.NodeMemory{}, err
	}
	return f.Memory, nil
}

func (f *Fake) NetIface(ctx context.Context, node, iface string) (pve.NetIface, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("NetIface", node, iface); err != nil {
		return pve.NetIface{}, err
	}
	if err := f.at(node); err != nil {
		return pve.NetIface{}, err
	}
	n, ok := f.Ifaces[iface]
	if !ok {
		return pve.NetIface{}, fmt.Errorf("interface %s not found", iface)
	}
	return n, nil
}

// WaitTask returns immediately: fake tasks complete instantly.
func (f *Fake) WaitTask(ctx context.Context, node, upid string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("WaitTask", node, upid); err != nil {
		return err
	}
	if te := f.failedTasks[upid]; te != nil {
		return te
	}
	return f.at(node)
}

func (f *Fake) find(vmid int) int {
	for i, g := range f.GuestList {
		if g.Key.VMID == vmid {
			return i
		}
	}
	return -1
}

func (f *Fake) Guests(ctx context.Context) ([]pve.GuestRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("Guests"); err != nil {
		return nil, err
	}
	return append([]pve.GuestRef(nil), f.GuestList...), nil
}

// Restore creates a guest whose config is parsed from BackupConfigs[volid]; like
// the real API it fails for a volid that was not seeded. Like PVE for a
// token, a container backup with a bind mount restores only with explicit
// mount points, which replace the backup's rootfs and mpN as new volumes on
// their storage (issue #129). A VM's params are laid over the backed-up
// config, whose devices the restore task then checks (issue #148).
func (f *Fake) Restore(ctx context.Context, node string, kind model.GuestKind, vmid int, volid, storage string, params map[string]string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	args := []any{node, kind, vmid, volid, storage}
	if len(params) > 0 {
		args = append(args, params)
	}
	if err := f.begin("Restore", args...); err != nil {
		return "", err
	}
	if err := f.at(node); err != nil {
		return "", err
	}
	if f.find(vmid) >= 0 {
		return "", fmt.Errorf("vmid %d already exists", vmid)
	}
	raw, ok := f.BackupConfigs[volid]
	if !ok {
		return "", fmt.Errorf("volume %s does not exist", volid)
	}
	cfg := parseConfig(raw)
	if kind == model.KindLXC {
		// Like PVE for any caller but root@pam (sanitize_and_merge_config):
		// every raw lxc.* line is dropped; devN is merged unchecked.
		for k := range cfg {
			if strings.HasPrefix(k, "lxc.") {
				delete(cfg, k)
			}
		}
		if params == nil {
			for _, k := range mountKeys(cfg) {
				if fakeHostPath(cfg[k]) {
					return "", fmt.Errorf("unable to restore CT %d - restoring '%s' to bind mount is only possible for root", vmid, k)
				}
			}
		} else {
			if err := f.checkMounts(node, vmid, params); err != nil {
				return "", err
			}
			explicitMounts(cfg, params, vmid)
		}
	} else {
		// PVE checks the call's own parameters at once, and the config
		// with them laid over it inside the task. The second check covers
		// USB devices but not serial ports.
		for _, k := range slices.Sorted(maps.Keys(params)) {
			if err := f.vmDevice(vmid, k, params[k], "set"); err != nil {
				return "", err
			}
			cfg[k] = params[k]
		}
		for _, k := range slices.Sorted(maps.Keys(cfg)) {
			if !reUSBKey.MatchString(k) {
				continue
			}
			if err := f.vmDevice(vmid, k, cfg[k], "set"); err != nil {
				return f.failTask("qmrestore", vmid, err.Message), nil
			}
		}
	}
	// Like PVE, the restore creates new volumes named after the new VMID.
	// When the backup has #qmdump#map lines, only the drives they list are
	// restored: a backup=0 drive is commented out, and any other drive
	// line is kept as it is (PVE's restore_update_config_line).
	mapped := qmdumpMap(raw)
	for k, v := range cfg {
		if !reVolKey.MatchString(k) {
			continue
		}
		switch {
		case mapped == nil || mapped[k]:
			cfg[k] = reOwnVol.ReplaceAllString(v, fmt.Sprintf("${1}-%d-", vmid))
		case strings.Contains(","+v+",", ",backup=0,"):
			delete(cfg, k)
		}
	}
	// Like PVE with the client's onboot=0 restore override.
	cfg["onboot"] = "0"
	f.Configs[vmid] = cfg
	f.GuestList = append(f.GuestList, pve.GuestRef{
		Key: model.GuestKey{Kind: kind, VMID: vmid}, Node: node, Status: "stopped",
	})
	f.syncListing(vmid)
	return upid("restore", vmid), nil
}

// reVolKey matches the config keys of disks and volumes; reOwnVol a volume
// name's owner part ("vm-101-", "subvol-101-").
var (
	reVolKey = regexp.MustCompile(`^(scsi|virtio|sata|ide|efidisk|tpmstate|mp)\d+$|^rootfs$`)
	reOwnVol = regexp.MustCompile(`\b(vm|subvol)-\d+-`)
)

// qmdumpMap returns the drive keys a VM backup's "#qmdump#map:<key>:…"
// lines list, or nil when it has none (a container, or a hand-made test
// config).
func qmdumpMap(raw string) map[string]bool {
	var m map[string]bool
	for _, line := range strings.Split(raw, "\n") {
		if rest, ok := strings.CutPrefix(line, "#qmdump#map:"); ok {
			if m == nil {
				m = map[string]bool{}
			}
			k, _, _ := strings.Cut(rest, ":")
			m[k] = true
		}
	}
	return m
}

// parseConfig reads "key: value" lines, skipping '#' comments and stopping at the first '[' section.
func parseConfig(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

func upid(op string, vmid int) string { return fmt.Sprintf("UPID:%s:fake:%s:%d:", fakeNode, op, vmid) }

// config returns the live config of a listed guest, creating an empty one when
// the guest was seeded in GuestList without Configs. Callers hold f.mu.
func (f *Fake) config(vmid int) (map[string]string, error) {
	if f.find(vmid) < 0 {
		return nil, fmt.Errorf("guest %d not found", vmid)
	}
	cfg, ok := f.Configs[vmid]
	if !ok {
		cfg = map[string]string{}
		f.Configs[vmid] = cfg
	}
	return cfg, nil
}

func (f *Fake) GuestConfig(ctx context.Context, node string, kind model.GuestKind, vmid int) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("GuestConfig", node, kind, vmid); err != nil {
		return nil, err
	}
	if err := f.at(node); err != nil {
		return nil, err
	}
	cfg, err := f.config(vmid)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(cfg))
	for k, v := range cfg {
		out[k] = v
	}
	return out, nil
}

func (f *Fake) SetGuestConfig(ctx context.Context, node string, kind model.GuestKind, vmid int, set map[string]string, del []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("SetGuestConfig", node, kind, vmid, "set="+fmt.Sprint(set), "del="+fmt.Sprint(del)); err != nil {
		return err
	}
	if err := f.at(node); err != nil {
		return err
	}
	cfg, err := f.config(vmid)
	if err != nil {
		return err
	}
	if kind == model.KindLXC {
		if err := rootOnlyLXC(node, vmid, set, del); err != nil {
			return err
		}
	} else {
		for _, k := range del {
			v, ok := cfg[k]
			if !ok {
				continue // PVE only warns
			}
			if err := f.vmDevice(vmid, k, v, "delete"); err != nil {
				return err
			}
		}
		for _, k := range slices.Sorted(maps.Keys(set)) {
			if err := f.vmDevice(vmid, k, set[k], "set"); err != nil {
				return err
			}
		}
	}
	for _, k := range del {
		delete(cfg, k)
	}
	for k, v := range set {
		cfg[k] = v
	}
	f.syncListing(vmid)
	return nil
}

// vmDevice refuses what qemu-server's check_usb_perm and serial port checks
// keep from a token: a real USB device or serial port is root@pam's, a
// mapped USB device needs Mapping.Use, and the virtual ones need
// VM.Config.HWType. verb is "set" or "delete", as PVE words it (deleting a
// real USB device is refused as "set"). The other device keys (hostpciN,
// parallelN) are not checked: PBP refuses such guests before the restore.
func (f *Fake) vmDevice(vmid int, k, v, verb string) *pve.APIError {
	refuse := func(status int, msg string) *pve.APIError {
		return &pve.APIError{Status: status, Path: fmt.Sprintf("/nodes/%s/qemu/%d/config", cmp.Or(f.Node, fakeNode), vmid), Message: msg}
	}
	switch {
	case reSerialKey.MatchString(k):
		if v != "socket" {
			return refuse(500, "only root can "+verb+" '"+k+"' config for real devices")
		}
	case reUSBKey.MatchString(k):
		host, mapping := "", ""
		for i, field := range strings.Split(v, ",") {
			name, val, ok := strings.Cut(field, "=")
			switch {
			case !ok && i == 0:
				host = name
			case name == "host":
				host = val
			case name == "mapping":
				mapping = val
			}
		}
		if host != "" && !strings.EqualFold(host, "spice") {
			return refuse(500, "only root can set '"+k+"' config for real devices")
		}
		if p := "/mapping/usb/" + mapping; host == "" && !slices.Contains(f.Privs[p], "Mapping.Use") {
			return refuse(403, "Permission check failed ("+p+", Mapping.Use)")
		}
	default:
		return nil
	}
	if p := fmt.Sprintf("/vms/%d", vmid); !f.hasPriv(p, "VM.Config.HWType") {
		return refuse(403, "Permission check failed ("+p+", VM.Config.HWType)")
	}
	return nil
}

var (
	reUSBKey    = regexp.MustCompile(`^usb\d+$`)
	reSerialKey = regexp.MustCompile(`^serial\d+$`)
)

// rootOnlyLXC refuses what pve-container's check_ct_modify_config_perm
// keeps for root@pam: changing or deleting a container's devN or hookscript.
func rootOnlyLXC(node string, vmid int, set map[string]string, del []string) error {
	keys := slices.Clone(del)
	for k := range set {
		keys = append(keys, k)
	}
	for _, k := range keys {
		msg := ""
		switch {
		case reDevKey.MatchString(k):
			msg = "configuring device passthrough is only allowed for root@pam"
		case k == "hookscript":
			msg = "changing the hookscript is only allowed for root@pam"
		default:
			continue
		}
		return &pve.APIError{Status: 403, Path: fmt.Sprintf("/nodes/%s/lxc/%d/config", node, vmid), Message: "Permission check failed (" + msg + ")"}
	}
	return nil
}

var reDevKey = regexp.MustCompile(`^dev\d+$`)

func (f *Fake) OriginalConfig(ctx context.Context, node, volid string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("OriginalConfig", node, volid); err != nil {
		return "", err
	}
	if err := f.at(node); err != nil {
		return "", err
	}
	s, ok := f.BackupConfigs[volid]
	if !ok {
		return "", fmt.Errorf("no config for %s", volid)
	}
	return s, nil
}

func (f *Fake) setStatus(op string, method string, node string, kind model.GuestKind, vmid int, status string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin(method, node, kind, vmid); err != nil {
		return "", err
	}
	if err := f.at(node); err != nil {
		return "", err
	}
	i := f.find(vmid)
	if i < 0 {
		return "", fmt.Errorf("guest %d not found", vmid)
	}
	f.GuestList[i].Status = status
	return upid(op, vmid), nil
}

func (f *Fake) Start(ctx context.Context, node string, kind model.GuestKind, vmid int) (string, error) {
	return f.setStatus("start", "Start", node, kind, vmid, "running")
}

func (f *Fake) Shutdown(ctx context.Context, node string, kind model.GuestKind, vmid int) (string, error) {
	return f.setStatus("shutdown", "Shutdown", node, kind, vmid, "stopped")
}

func (f *Fake) Stop(ctx context.Context, node string, kind model.GuestKind, vmid int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("Stop", node, kind, vmid); err != nil {
		return "", err
	}
	if err := f.at(node); err != nil {
		return "", err
	}
	i := f.find(vmid)
	if i < 0 {
		return "", fmt.Errorf("guest %d not found", vmid)
	}
	if l := f.Locks[vmid]; l != nil && l.Calls > 0 && (kind != model.KindLXC || l.Name != "mounted") {
		return f.failTask("vzstop", vmid, f.held(kind, vmid)), nil
	}
	f.GuestList[i].Status = "stopped"
	return upid("stop", vmid), nil
}

func (f *Fake) Destroy(ctx context.Context, node string, kind model.GuestKind, vmid int, unreferenced bool) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("Destroy", node, kind, vmid, unreferenced); err != nil {
		return "", err
	}
	if err := f.at(node); err != nil {
		return "", err
	}
	i := f.find(vmid)
	if i < 0 {
		return "", fmt.Errorf("guest %d not found", vmid)
	}
	// Like PVE: check_lock runs before the task starts.
	if l := f.Locks[vmid]; l != nil && l.Calls > 0 {
		inTask, msg := l.InTask, f.held(kind, vmid)
		if inTask {
			return f.failTask("destroy", vmid, msg), nil
		}
		return "", &pve.APIError{Status: 500, Path: fmt.Sprintf("/nodes/%s/%s/%d", node, kind, vmid), Message: msg}
	}
	if unreferenced && f.UnreferencedScanErr != nil {
		// Like PVE: the task starts, its scan of every storage dies, and
		// the guest stays; WaitTask reports the failed task.
		return f.failTask("qmdestroy", vmid, f.UnreferencedScanErr.Error()), nil
	}
	if f.GuestList[i].Status == "running" {
		return "", fmt.Errorf("VM %d is running - destroy failed", vmid)
	}
	if f.Configs[vmid]["protection"] == "1" {
		return "", fmt.Errorf("can't remove VM %d - protection mode enabled", vmid)
	}
	f.GuestList = append(f.GuestList[:i], f.GuestList[i+1:]...)
	delete(f.Configs, vmid)
	return upid("destroy", vmid), nil
}

func (f *Fake) GuestStatus(ctx context.Context, node string, kind model.GuestKind, vmid int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("GuestStatus", node, kind, vmid); err != nil {
		return "", err
	}
	if err := f.at(node); err != nil {
		return "", err
	}
	i := f.find(vmid)
	if i < 0 {
		return "", fmt.Errorf("guest %d not found", vmid)
	}
	return f.GuestList[i].Status, nil
}

// The agent methods answer as a healthy Debian guest; use Fail to simulate otherwise.

func (f *Fake) AgentPing(ctx context.Context, node string, vmid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("AgentPing", node, vmid); err != nil {
		return err
	}
	return f.at(node)
}

func (f *Fake) AgentOSInfo(ctx context.Context, node string, vmid int) (pve.OSInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("AgentOSInfo", node, vmid); err != nil {
		return pve.OSInfo{}, err
	}
	if err := f.at(node); err != nil {
		return pve.OSInfo{}, err
	}
	return pve.OSInfo{ID: "debian", Name: "Debian GNU/Linux"}, nil
}

func (f *Fake) AgentExec(ctx context.Context, node string, vmid int, argv []string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("AgentExec", node, vmid, strings.Join(argv, " ")); err != nil {
		return 0, err
	}
	if err := f.at(node); err != nil {
		return 0, err
	}
	return 1, nil
}

func (f *Fake) AgentExecStatus(ctx context.Context, node string, vmid, pid int) (pve.AgentExecStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("AgentExecStatus", node, vmid, pid); err != nil {
		return pve.AgentExecStatus{}, err
	}
	if err := f.at(node); err != nil {
		return pve.AgentExecStatus{}, err
	}
	return pve.AgentExecStatus{Exited: true}, nil
}

func (f *Fake) Privileges(ctx context.Context, path string) (map[string]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.begin("Privileges", path); err != nil {
		return nil, err
	}
	granted, listed := f.Privs[path]
	if !listed {
		granted = privs.RolePrivs
	}
	out := map[string]bool{}
	for _, p := range granted {
		out[p] = true
	}
	return out, nil
}

// checkMounts refuses, as PVE does, an explicit-mount restore that is
// malformed or that the token may not make: rootfs missing, a key other
// than rootfs/mpN, a host path (root@pam's), a value that is not a new
// allocation (STORAGE:GiB), an mpN without mp=, or a missing
// VM.Config.Disk on the guest or Datastore.AllocateSpace on a storage. The
// fake is locked.
func (f *Fake) checkMounts(node string, vmid int, mounts map[string]string) error {
	if _, ok := mounts["rootfs"]; !ok {
		return fmt.Errorf("mount points configured, but 'rootfs' not set")
	}
	path := fmt.Sprintf("/vms/%d", vmid)
	if !f.hasPriv(path, "VM.Config.Disk") {
		return &pve.APIError{Status: 403, Path: "/nodes/" + node + "/lxc", Message: "Permission check failed (" + path + ", VM.Config.Disk)"}
	}
	for _, k := range sortedKeys(mounts) {
		v := mounts[k]
		if k != "rootfs" && !reMountKey.MatchString(k) {
			return fmt.Errorf("fake: unexpected restore parameter %s", k)
		}
		if fakeHostPath(v) {
			return fmt.Errorf("only root can pass arbitrary filesystem paths: %s", k)
		}
		alloc, opts, _ := strings.Cut(v, ",")
		m := reNewDisk.FindStringSubmatch(alloc)
		if m == nil {
			return fmt.Errorf("fake: %s=%q is not a new allocation", k, v)
		}
		if k != "rootfs" {
			if _, ok := optValueOf(opts, "mp"); !ok {
				return fmt.Errorf("fake: %s has no mp=", k)
			}
		}
		if sp := "/storage/" + m[1]; !f.hasPriv(sp, "Datastore.AllocateSpace") {
			return &pve.APIError{Status: 403, Path: "/nodes/" + node + "/lxc", Message: "Permission check failed (" + sp + ", Datastore.AllocateSpace)"}
		}
	}
	return nil
}

// hasPriv reports whether the token holds priv on path (see Privs). The
// fake is locked.
func (f *Fake) hasPriv(path, priv string) bool {
	granted, listed := f.Privs[path]
	if !listed {
		granted = privs.RolePrivs
	}
	return slices.Contains(granted, priv)
}

// explicitMounts replaces cfg's rootfs and mpN with mounts, each a new
// volume ("STORAGE:GiB,opts" becomes "STORAGE:subvol-VMID-disk-N,opts,
// size=…" as PVE writes it), numbered rootfs first, then in mount point
// order; the backup's own are never used.
func explicitMounts(cfg, mounts map[string]string, vmid int) {
	for k := range cfg {
		if k == "rootfs" || reMountKey.MatchString(k) {
			delete(cfg, k)
		}
	}
	keys := append([]string{"rootfs"}, mountKeys(mounts)...)
	for i, k := range keys {
		alloc, opts, _ := strings.Cut(mounts[k], ",")
		storage, gib, _ := strings.Cut(alloc, ":")
		v := fmt.Sprintf("%s:subvol-%d-disk-%d", storage, vmid, i)
		if opts != "" {
			v += "," + opts
		}
		cfg[k] = v + ",size=" + pveSize(gib)
	}
}

// pveSize writes a GiB decimal as PVE writes a volume's size: whole GiB as
// "8G", otherwise MiB ("512M"); 0 (unlimited) as "0T".
func pveSize(gib string) string {
	g, _ := strconv.ParseFloat(gib, 64)
	mib := int(g * 1024)
	switch {
	case mib == 0:
		return "0T"
	case mib%1024 == 0:
		return strconv.Itoa(mib/1024) + "G"
	}
	return strconv.Itoa(mib) + "M"
}

// mountKeys returns cfg's mpN keys in numeric order.
func mountKeys(cfg map[string]string) []string {
	var keys []string
	for k := range cfg {
		if reMountKey.MatchString(k) {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b string) int {
		x, _ := strconv.Atoi(a[2:])
		y, _ := strconv.Atoi(b[2:])
		return x - y
	})
	return keys
}

// fakeHostPath reports whether a mount point value is a host path, in the
// positional or the volume= form.
func fakeHostPath(v string) bool {
	return strings.HasPrefix(v, "/") || strings.Contains(","+v, ",volume=/")
}

// optValueOf returns the value of key in comma-separated opts.
func optValueOf(opts, key string) (string, bool) {
	for _, f := range strings.Split(opts, ",") {
		if k, v, ok := strings.Cut(f, "="); ok && k == key {
			return v, true
		}
	}
	return "", false
}

var (
	reMountKey = regexp.MustCompile(`^mp\d+$`)
	reNewDisk  = regexp.MustCompile(`^([^:\s]+):(\d+(\.\d+)?)$`)
)

// sortedKeys returns m's keys, sorted.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
