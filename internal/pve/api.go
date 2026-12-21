package pve

import (
	"context"

	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/model"
)

// API is the subset of the Proxmox VE REST API that PBP uses.
type API interface {
	Version(ctx context.Context) (string, error)
	ListBackups(ctx context.Context, node, storage string) ([]model.Backup, error)
	VolumeNotes(ctx context.Context, node, storage, volid string) (string, error)
	VolumeProtected(ctx context.Context, node, storage, volid string) (bool, error)
	SetVolumeAttrs(ctx context.Context, node, storage, volid string, notes *string, protected *bool) error
	StorageStatus(ctx context.Context, node, storage string) (StorageStatus, error)
	NodeMemory(ctx context.Context, node string) (NodeMemory, error)
	NetIface(ctx context.Context, node, iface string) (NetIface, error)
	WaitTask(ctx context.Context, node, upid string) error
	// Privileges returns the caller's (the token's) effective privileges
	// on an ACL path, such as "/vms/990000".
	Privileges(ctx context.Context, path string) (map[string]bool, error)

	Guests(ctx context.Context) ([]GuestRef, error)
	// Restore restores volid into vmid on storage. params gives config
	// values that take the place of the backup's; nil restores the backup's
	// own. For a container they are rootfs and mpN: PVE then uses exactly
	// those (issue #129). For a VM they are usbN=spice and serialN=socket,
	// laid over the backed-up config (issue #148). Anything else is refused.
	Restore(ctx context.Context, node string, kind model.GuestKind, vmid int, volid, storage string, params map[string]string) (upid string, err error)
	GuestConfig(ctx context.Context, node string, kind model.GuestKind, vmid int) (map[string]string, error)
	SetGuestConfig(ctx context.Context, node string, kind model.GuestKind, vmid int, set map[string]string, del []string) error
	OriginalConfig(ctx context.Context, node, volid string) (string, error)
	Start(ctx context.Context, node string, kind model.GuestKind, vmid int) (upid string, err error)
	Shutdown(ctx context.Context, node string, kind model.GuestKind, vmid int) (upid string, err error)
	Stop(ctx context.Context, node string, kind model.GuestKind, vmid int) (upid string, err error)
	Destroy(ctx context.Context, node string, kind model.GuestKind, vmid int, unreferenced bool) (upid string, err error)
	GuestStatus(ctx context.Context, node string, kind model.GuestKind, vmid int) (string, error)
	AgentPing(ctx context.Context, node string, vmid int) error
	AgentOSInfo(ctx context.Context, node string, vmid int) (OSInfo, error)
	AgentExec(ctx context.Context, node string, vmid int, argv []string) (pid int, err error)
	AgentExecStatus(ctx context.Context, node string, vmid, pid int) (AgentExecStatus, error)
}

var _ API = (*Client)(nil)
