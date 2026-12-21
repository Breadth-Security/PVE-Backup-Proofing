# Security model

PBP restores copies of your production guests and boots them on a production Proxmox node. This page explains what keeps that safe: what PBP may touch, how the copies are isolated, and how little the PBP host can do on the node. The setup commands enforce all of it; you do not have to configure it by hand.

## What PBP touches: the VMID range and the `pbp` tag

PBP restores into a range of VMIDs you choose (for example `990000`-`990049`), tags each temporary guest `pbp`, and names a VM `pbp-<original VMID>-<backup time, UTC, YYYYMMDDHHMM>` (a container keeps its own hostname, since changing it would change the guest).

> **PBP owns every guest in the range that carries the tag `pbp`, and it will destroy it.** Never tag your own guests `pbp`, and never put your own guests in the range. PBP never creates, changes, starts, stops or destroys anything outside the range.

- **A guest tagged `pbp` outside the range** is never touched either. Each run reports it in an "Environment errors" section of the notification (and logs a warning), for example `VM 105 (web) is tagged pbp but outside the PBP range 990000–990049; not touched`, and the run's severity is at least `warning`. Remove the tag or move the guest to resolve it.
- **A guest in the range without the `pbp` tag** stops PBP: it refuses to run until you remove it. The one exception is the leftover of a PBP restore that failed before it could be tagged: PBP's state file records the VMID as an in-flight restore, the guest is stopped, and its name (hostname for a container) matches the backup's original config, or it is still locked by the restore. PBP removes such a leftover itself, at once or through the janitor on the next run. For any other untagged guest, `pbp check` names the VMID; confirm it is not yours and remove it on the node with `qm destroy <vmid> --purge` (VM) or `pct destroy <vmid> --purge` (container).
- **More than one PBP instance** against the same cluster needs **one range each, with no overlap.** The janitor destroys any `pbp`-tagged guest in its range that it does not know about (leftovers from a crash), so a shared range lets one instance destroy another's guests mid-proof.

PBP changes only two attributes of a backup: its `notes` (one verdict line) and, during a proof, `protected` (so pruning cannot remove it mid-proof; the original value is restored afterwards).

## The isolated bridge

Restored guests are plugged into a bridge that has no physical ports, no bond members, no IP address and IPv6 disabled. They can talk to each other but not to your network or the node, so a restored copy of a server cannot take over its production twin's address or reach anything real. A restored guest is created with `onboot` off, so it can never start on its own (for example when the node reboots) while it still has its production NICs; every NIC is then moved to this bridge before it is ever started. A container's `ip=dhcp` and `ip6=auto`/`ip6=dhcp` become `manual`: nothing on the bridge answers them, and the container's network service would otherwise wait for an answer and never finish booting. Static addresses are kept; anything that cannot be made safe (host passthrough PBP cannot remove, for example) ends as `ERROR` with the guest never started.

**Why IPv6 must be disabled on the bridge.** Even with no address configured, the kernel gives every interface with IPv6 enabled a link-local address (`fe80::...`). The PVE API does not show it, but a proof guest on the bridge could use it to reach the node's own SSH and web UI. Worse, a restored router or firewall guest that sends IPv6 router advertisements could give the node a SLAAC address and a route through the bridge. With `disable_ipv6` set, the node has no presence on the bridge at all.

At every preflight PBP reads the bridge's live state on the node and refuses to run unless `/proc/sys/net/ipv6/conf/<bridge>/disable_ipv6` is `1`, the bridge has no address of any kind, and its only members are interfaces of guests in the reserved VMID range (`tapN...`, `vethN...`, `fwprN...`, `fwlnN...`): no physical NIC, bond, VLAN, OVS internal port, or production guest. How to create the bridge: [Setup step 2](setup.md#2-create-the-isolated-bridge).

## How the PBP host reaches the node

PBP uses the Proxmox API with a token for almost everything. A few things have no API equivalent: `pct exec` (checking inside containers), the bridge's live state (IPv6, addresses, members), and arbitrary notifications (`PVE::Notify`; the notifications REST API can only send a fixed test message). For these, PBP logs in over SSH as the unprivileged `pbp` user. **PBP never uses root SSH.**

That login is locked to one command. The key in `/var/lib/pbp/.ssh/authorized_keys` is marked `restrict,command="sudo /usr/bin/pbp node"`, so whatever the client asks for, sshd runs only the `pbp node` helper (no shell, no forwarding, no pty), and one sudo rule lets `pbp` run exactly that command as root. The helper does these things, and only for guests it is allowed to touch:

- it runs `pct exec` only in a container whose VMID is inside its `vmid_range` and which carries the `pbp` tag, and passes the command as an argument list, never through a shell; it passes on at most 8 MiB of the command's output per stream and kills a command that prints more, so a hostile proof container cannot flood PBP (which caps what it reads, too),
- it reports the one configured bridge's state, read-only,
- it sends notifications of type `pbp` through `PVE::Notify`, and
- it prints its own configuration and version, and the hashes of the installed notification templates (so `pbp check` can tell whether they are current).

**What a stolen PBP key gets:** those things, within the range. It does not get a shell, any other command, a guest outside the range or untagged, forwarding, or root. The range, tag and bridge are read from `/etc/pbp/node.yaml` on the node, which the key cannot change. The key file, its `.ssh` directory and the `pbp` account's home `/var/lib/pbp` all belong to root, so a process running as `pbp` cannot rewrite its own forced command or swap the key file. `pbp node setup` also checks that sshd reads `pbp`'s keys from nowhere else (no `authorized_keys2`, no other `AuthorizedKeysFile`, no `AuthorizedKeysCommand`, no SSH user CA) and that the sudo rule is exactly the one above.

**What it does reach is production data.** `pct exec` runs as root inside the container, and every `pbp`-tagged container in the range is a running copy of a production container while PBP proofs it. A stolen key can therefore read anything in that copy (database files, TLS and SSH private keys, application secrets) during the proof window and carry it out over the same SSH session, and from inside it reach the other proof guests on the isolated bridge. Protect the PBP SSH key like a root credential for your production containers, not like a low-value service login.

The node still trusts PBP's API token (below), so protect the PBP host and its secrets as you would any admin credential.

## The API token

`pbp node setup` creates the role `PBPProofer`, the user `pbp@pve` and the privilege-separated token `pbp@pve!proof`, and grants the role on the paths below. This list was confirmed against PVE 9.2 by the integration suite (see `test/integration/README.md`):

| Privilege | Path | Needed for |
|-----------|------|------------|
| `VM.Allocate` | `/vms` | restore into a new VMID, destroy with purge |
| `VM.Backup` | `/vms` | read the config inside a backup (`vzdump/extractconfig`), restore from a backup, and write `notes`/`protected` on backup volumes |
| `VM.Audit` | `/vms` | list guests (PBP must see every guest in the VMID range), read configs and status |
| `VM.Config.Network`, `VM.Config.Options`, `VM.Config.HWType` | `/vms` | sanitize: NICs, tags, name, `onboot`, `protection`, hookscript, removing `rng`/USB/PCI devices; `agent` on the copy when `checks.guests` sets `enable_guest_agent` |
| `VM.PowerMgmt` | `/vms` | start and stop the temporary guest |
| `VM.GuestAgent.Audit`, `VM.GuestAgent.Unrestricted` | `/vms` | agent ping and OS info; running the checks through the agent |
| `Datastore.AllocateSpace`, `Datastore.Audit` | the restore storage and each PBS storage | allocate restored disks; list backups and read and write their notes and `protected` flag |
| `Sys.Audit` | `/nodes/<node>` | node version, memory and the bridge check |
| `SDN.Use` | `/sdn/zones/localnetwork` | see below |

`Datastore.Allocate` is **not** needed and should not be granted: on a PBS storage it allows deleting any backup.

**The token can still delete backups of guests.** Proxmox lets whoever may back a guest up delete its backups: `Datastore.AllocateSpace` on the storage plus `VM.Backup` on the guest is enough to remove a backup volume. PBP needs both to read and restore backups, so they cannot be withheld. PBP itself never deletes a backup, and a backup it is proofing is marked `protected`, but the token could; protect it like an admin credential. Keep an off-site copy or a PBS sync for backups that must survive a stolen admin credential, as you would anyway.

`pbp check`, `pbp setup` and every run check the token's effective privileges on each of these paths and name a missing one with the `pveum` line that grants it. A run stops at preflight when `/vms`, the node, the SDN zone or the restore storage is short, and skips only a PBS storage the token cannot read.

`SDN.Use` is needed on the bridges the **original** guests use, not only on the isolated bridge: PVE checks the backed-up NIC configuration (for example `bridge=vmbr0,tag=2`) when it restores, before PBP can move the NICs to the isolated bridge. Granting it on `/sdn/zones/localnetwork` covers every local bridge and VLAN. The restored guest is never started until every NIC is on the isolated bridge.

`/vms` cannot be narrowed to the VMID range in PVE's permission model, so the token could act on every guest. The reserved range is enforced by PBP itself; the token is the second line, not the first.

`pbp node setup` warns, without changing anything, when `pbp@pve` or one of its tokens has more than this: another role or another path in an ACL, membership in a group (whose permissions apply too), or a second API token. Grant extra only on purpose.

### Guests PBP cannot proof

With the token's default role, PBP cannot proof these. Each ends `ERROR` and is never started; the backup is not blamed.

- **Privileged containers** (`PBP cannot restore privileged containers`): PVE restores one only for a caller with `Sys.Modify` on `/`, which the role does not include. PBP checks its token's rights and ends `ERROR` before restoring anything. You can:
  - **Convert it to unprivileged**, which is safer anyway: restore a backup of it with `pct restore <vmid> <backup> --unprivileged 1` (PVE remaps file ownership), check the services, then replace the original. Some workloads (NFS or CIFS mounts inside the container, some device access) need the privileged mode; test first.
  - **Exclude it**, so it stops ending `ERROR` each run: add `CT<vmid>` to `selection.exclude.guests`, or tag it and list the tag in `selection.exclude.tags` (see [Operating](operating.md)).
  - **Grant `Sys.Modify` on `/`** to both `pbp@pve` and `pbp@pve!proof`. Weigh the risk first (see below the list).
- **Containers with raw `lxc.*` lines** (for example `lxc.apparmor.profile: unconfined`): PVE restores them only for `root@pam` and silently drops them for PBP's token, so the copy would not be the guest it stands for. PBP reads the backed-up config and ends `ERROR` before restoring anything (`PBP cannot proof raw lxc settings (…): only root@pam can (…)`). Exclude the container, or move what the lines do into supported settings.

  **Lines that only pass devices through are the exception**: PBP proofs such a container without the devices, since PVE dropping the lines only takes them away from the copy. A line counts when it is
  - a `lxc.cgroup2.devices.allow` (or `lxc.cgroup.devices.allow`) rule, or
  - an `lxc.mount.entry` that bind-mounts (`none bind` or `rbind`) a character device: `/dev/tty*` (USB and serial adapters), `/dev/serial/…`, `/dev/dri/…`, `/dev/bus/usb/…`, `/dev/usb/…`, `/dev/net/tun`, `/dev/fuse`, `/dev/apex_*` (Coral), `/dev/accel/…`, `/dev/video*`, `/dev/snd/…`, `/dev/hidraw*`, `/dev/input/…`, `/dev/nvidia*`, `/dev/nvidia-caps/…`, `/dev/kfd`, `/dev/ppp`, `/dev/i2c-*` or `/dev/gpiochip*`.

  A container's lines must all count, or it ends `ERROR` as above. Not counted, on purpose: `devices.deny` (dropping it would give the copy more), a bind of a disk or partition (`/dev/sdb1`, `/dev/disk/…`, `/dev/zvol/…`: that is data, and the copy would be proofed without it), `lxc.autodev` and `lxc.hook.*`. The run log names the dropped lines, and the guest's log lists the devices under "not covered by the proof"; services that fail without them are handled as [Checks](checks.md#what-not-covered-by-backup-means) describes.
- **VMs with a drive that is not the copy's own**: a raw host disk (`scsi1: /dev/…`), or a drive the backup does not hold, such as a leftover `efidisk0` on a SeaBIOS VM (vzdump skips it, and PVE's restore keeps the line, naming the production volume). Removing such a drive from the copy needs `VM.Config.Disk`, which the role does not include. The guest ends `ERROR` before anything is changed, naming the drives. Either remove them from the original guest's config, or grant `VM.Config.Disk` on `/vms` to both `pbp@pve` and `pbp@pve!proof` (the token is privilege-separated, so it gets only what the user has too), for example with a role holding just that privilege: `pveum role add PBPDisk --privs VM.Config.Disk`, then `pveum acl modify /vms --users pbp@pve --roles PBPDisk` and `pveum acl modify /vms --tokens 'pbp@pve!proof' --roles PBPDisk` (`pbp node setup` then warns about the extra role, as it does for any grant beyond `PBPProofer`; that is expected). PBP checks its token's rights and, when it has it, removes the drives and proofs the rest (the guest's log lists them under "not covered by the proof"; the notification lists only units traced to them). That right also lets a stolen token change any guest's disks under `/vms`, so weigh it as you would `Sys.Modify` below.
- **Containers with bind mounts** (an `mpN` that is a host path, or a host device): PVE lets only `root@pam` restore a bind mount. vzdump never backs one up, so PBP restores the copy without them: it passes the container's rootfs and every volume mount point to the restore explicitly, each as a new volume of its size on `restore.storage` with its options. PVE asks for `VM.Config.Disk` for that, which the role does not include. Without it the guest ends `ERROR` before anything is restored (`restore without bind mounts mp0: PBP's token lacks VM.Config.Disk`); grant it as for the drives above (the same `PBPDisk` role serves both), and weigh it the same way. With it, the copy has every volume mount point with the backup's data, and each bind mount's path is an empty directory: the guest's log lists the bind mounts under "not covered by the proof", and units that depend on them are skipped.
- **Containers with `devN` passthrough or a hookscript, and VMs with raw PCI devices, parallel ports or a hookscript**: only `root@pam` can restore or remove these, whatever the token's grants. PBP reads the backed-up config and ends `ERROR` before restoring anything, naming them: `PBP cannot proof dev0 (/dev/ttyUSB0): only root@pam can (…)`. That covers a container's `devN` and `hookscript`, and a VM's `hookscript`, `ivshmem`, `parallelN`, and a `hostpciN` on a host device or with a `romfile`. Exclude the guest, or remove the key from it.

  **Purely virtual container devices stay in the copy**, so they do not block: a `devN` of exactly `/dev/net/tun`, `/dev/fuse`, `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random` or `/dev/urandom`. They reach nothing outside the container, and the copy's network is the isolated bridge. Real hardware (GPUs, USB and serial devices, disks) is never shared with the copy.

  **A VM's USB devices and serial ports do not block either**: PBP proofs the VM without them. It restores the copy with a harmless stand-in for each, a SPICE port for a `usbN` (on a host device or a mapping) and a socket for a `serialN` on a host port, so the copy never has the real device, not even before it is made safe. PBP then removes the USB stand-ins; a serial socket stays, since a VM with a serial console needs it. No extra privilege is needed. The guest's log lists the devices under "not covered by the proof", and services that fail without them are handled as [Checks](checks.md#what-not-covered-by-backup-means) describes.

  VMs with other *mapped* devices (PCI, `virtiofs`, or `rng` on `/dev/hwrng`) need `Mapping.Use` on the mapping as well.

  A **privileged** container with devices also needs `Sys.Modify` on `/`, as above.

Granting `Sys.Modify` on `/` lifts the first restriction but also lets the token change node-wide settings; weigh that before doing it. Proofing privileged containers also weakens what a stolen PBP SSH key can do: the helper runs `pct exec` in PBP's tagged containers, and in a privileged container that command runs as real root (uid 0 on the node), held back only by the container's namespaces and AppArmor profile instead of an unprivileged uid mapping. If that matters more to you than proofing those backups, leave them out: a privileged container that PBP cannot restore simply ends `ERROR` each run.

## Where to run PBP

**For production, run PBP on a separate host, outside the Proxmox node or cluster it proofs.** Any small VM or machine elsewhere will do: PBP itself needs little, since the restores and boots happen on the node. Running PBP on the node itself works and is supported ([PBP on the Proxmox node itself](setup.md#pbp-on-the-proxmox-node-itself)), and suits a single-node lab or a trial; for production it gives up these:

- **A warning when the node cannot send one.** The run summary is sent through the node. When the node, its SSH or its API is down, only a PBP outside it notices: its health check turns unhealthy and the scheduled run fails visibly. A PBP on the node goes down with it, and the night is silent.
- **PBP off the hypervisor.** On the node, PBP's daemon, its API token and its SSH key sit on the machine that runs your production guests. A separate host keeps that software and those secrets away from the hypervisor: a compromised PBP host still holds the API token (so protect it), but it is not a shell on the hypervisor, and a compromised node does not also hand over PBP's own host.
- **Independence from node maintenance and failure.** Upgrades and reboots of the node do not interrupt it, and losing a node does not take PBP's config and state with it: a tool whose job is proving your disaster recovery should not depend on the machine it is checking.
- **Independence from the cluster.** In a cluster, another node of the same cluster is not separate enough: it shares the cluster's health, network and maintenance. Run PBP outside it.

**The proof copies can leave production too.** Where PBP runs is one choice; where it restores and boots the copies is another. By default that is a production node. With a [dedicated proofing node](dedicated-node.md) (a separate Proxmox host, ideally the [standby hardware your disaster recovery plan would use](dedicated-node.md#proofing-on-your-disaster-recovery-standby)), the copies never run on production hardware, and production nodes need no PBP helper, API token or bridge at all. That node's PBS storage must use the backups' owner credentials; see [Connecting the proofing node to PBS](dedicated-node.md#connecting-the-proofing-node-to-pbs).

## What setup never touches

`pbp setup` and `pbp node setup` never create the bridge or reload networking, never touch root's `authorized_keys`, `/etc/ssh/sshd_config` or any guest, and never replace a file they did not write without `--replace` (which backs the old file up first). `pbp node setup` (and `uninstall` and `install-templates`) runs only as root in an interactive terminal: it refuses to run from an SSH forced command or through the `pbp` account's sudo rule, so a stolen PBP key cannot reach it. `--unattended` (with `--yes`) lifts only the terminal check, for an admin's automation ([Unattended setup](setup.md#unattended-setup)); the forced-command, sudo-rule and root checks stay, flag or not. A `--reply-file` holds the token secret: it is created with mode 0600 and never over an existing file, and it should be deleted once the PBP host has read it. `pbp setup` runs on the PBP host and writes only there.

## The APT repository key

The [APT repository](install-apt.md) is signed with its own OpenPGP key (APT cannot use the SSH release key). Like the release key, it stays on the maintainer's machine and never goes to CI. Its public half is in [`packaging/apt/pbp-archive-keyring.asc`](../packaging/apt/pbp-archive-keyring.asc), and the published key file is signed with the release key, so `allowed_signers` vouches for it.

**What the key can do:** sign a repository whose packages APT installs as root on every host that uses it. It is as sensitive as the release key: a stolen one could publish a package that APT trusts. The publish script verifies each release's `SHA256SUMS.sig` with `allowed_signers` before it signs anything, so publishing a package also needs the release key's signature on it, but a stolen APT key alone is enough to sign a repository by hand. If it is ever exposed, the repository gets a new key, and every host has to fetch the new key file once.

**No expiry on the index (accepted).** The repository's `Release` file carries no `Valid-Until`, so APT accepts an old index as long as its signature is good. Whoever controls what a host downloads (the CDN in front of the repository, or someone between the host and it) could keep serving an older, validly signed index and hold back an update. They cannot add or change a package: every package is checked against the signed index. An expiry date would close this, but the index would then have to be re-signed before every expiry, by hand, since the key never goes to CI; a missed date would stop `apt update` for every host. Many third-party repositories leave it out for the same reason. To notice a held-back update, compare `apt policy pbp` with the [releases page](https://github.com/Breadth-Security/PVE-Backup-Proofing/releases).
