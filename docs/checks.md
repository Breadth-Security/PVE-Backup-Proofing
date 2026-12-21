# Checks inside the guest

Once a restored guest has booted, PBP looks inside it: the system state, failed units, a read-write root filesystem, and service checks. This page explains what counts as a failure, how to add your own checks, and what PBP deliberately does not blame on a backup. The settings live under `checks:` in `config.yaml`.

## The ignore list

A guest is `FAILED` if any systemd unit has failed, **unless** the unit is on the ignore list. A service that keeps crashing under `Restart=` counts as failed too, although systemd shows it restarting rather than failed: one in `auto-restart` that restarted after a failed run, or after 3 restarts at all. Proof guests have no uplink: the bridge is isolated on purpose. Units that only make sense with a network therefore fail in a perfectly good restore. Ignored failures are still written to the log, as "ignored"; they are never silently dropped.

PBP's built-in list is below. Units you put in `checks.ignore_units` are **added** to it, so you only list your own, and new built-in entries in later PBP versions apply without editing your config. To use exactly your own lists (Linux and Windows) instead, set `checks.use_default_ignores: false`.

| Unit | Why it fails with no uplink |
|------|-----------------------------|
| `systemd-networkd-wait-online.service`, `NetworkManager-wait-online.service` | Wait for a network that never comes |
| `chronyd.service`, `chrony.service`, `systemd-timesyncd.service`, `ntp.service`, `ntpd.service`, `ntpsec.service` | No time source is reachable |
| `remote-fs.target`, `nfs-client.target`, `rpc-statd.service` | Network mounts and NFS servers are unreachable |
| `cloud-init.service`, `cloud-init-network.service`, `cloud-final.service`, `cloud-config.service` | The metadata source is unreachable |

A `checks.guests` entry can carry its own `ignore_units` and `windows_ignore_services`. They add to these lists for the guests the entry matches only, for a unit that fails by design on one guest but must still count everywhere else:

```yaml
checks:
  guests:
    - match: { vmid: 114 }
      ignore_units: [sep5.service]          # a driver loader that cannot run in a container
    - match: { tag: kerberos }
      ignore_units: [kinit.service, rpc-svcgssd.service]
```

Entries in both lists are patterns as well as names: `*` matches any run of characters and `?` one character (for example `media-*.mount`, or `Bonjour*`). Linux unit names compare exactly; Windows service names ignore case.

For Windows VMs, automatic-start services that are not running count as failures, minus `checks.windows_ignore_services`. Because services can still be starting when the guest agent first answers, PBP re-checks the list every 15 seconds until none is left or `restore.probe_timeout` runs out; only the services still stopped at that point make the guest `FAILED`. For each of them the guest's log file says why it stopped, from the newest Service Control Manager event since boot about that service and the service's exit code, for example `Bonjour Service stopped: event 7024: The Bonjour Service service terminated with the following service-specific error: … (service-specific exit code 0xFFFFFFFF)`, or `not started since boot`. Delayed-start automatic services count only when they failed (an error exit code, or a Service Control Manager failure event): one that stopped cleanly after its work is fine. Windows starts them about two minutes after the other automatic services, so while one has not started yet PBP keeps re-checking for up to 4 minutes (within `restore.probe_timeout`) to catch one that fails when it starts; one still not started after that is passed. If the service query itself fails or times out, PBP asks again the same way, and a query still failing at the end makes the guest `ERROR`, since PBP could not judge it. Service profiles and per-guest checks (below) are not run on Windows guests. The default: `sppsvc` (needs activation servers), `gupdate` and `edgeupdate` (updaters), `wuauserv` and `BITS` (Windows Update and background transfer), `W32Time` (no time source), `CDPSvc` (needs a network), and `MapsBroker`, `RemoteRegistry`, `tiledatamodelsvc` and `WslInstaller` (delayed-start, disabled or self-stopping by design; `WslInstaller` checks or installs WSL at boot on Windows 11, then exits). Services you put in `checks.windows_ignore_services` are added to this list (names compare ignoring case), for example a third-party service that cannot run on the isolated network, such as `Bonjour Service`.

## Profiles and guest checks

PBP reads the units enabled inside each restored guest, which reflects the original host. For every enabled unit that matches a **profile**, the profile's checks run. A failing check is `FAILED`. Check kinds are `services` (must be active), `ports` (a TCP port is listening; any listed port suffices) and `commands` (must exit 0). Every command PBP runs inside a guest is bounded by `checks.command_timeout` (default 60s): a check whose command times out fails (`check timed out: <check>`). The one exception is the initial wait for boot to settle (`systemctl is-system-running --wait`). It may use most of `restore.probe_timeout`, because on the isolated proof network DHCP and wait-online services can keep a healthy guest starting for a minute or two. If the guest is still `starting` when that time runs out, the result is `ERROR` (`guest still starting after …`), not `FAILED`. All checks of one guest are bounded by `restore.probe_timeout` (default 5m): if that runs out, the guest is `ERROR` (`probe timed out`), not `FAILED`. The boot wait keeps back a quarter of that time (at most 30s) for the checks, so for a guest that settles late, or one with many checks (each one over the QEMU guest agent takes a few seconds), raise `probe_timeout`.

Built-in profiles: postgresql (`pg_isready`), mariadb and mysql (ping), nginx, apache2 and httpd (80 or 443 listening), docker (`docker info`), redis (`redis-cli ping`), sshd/ssh (22 listening), and cron.

Add your own under `checks.profiles`, keyed by a unit glob; a profile with the same name as a built-in replaces it. Add per-guest checks under `checks.guests`, matched by `vmid`, name or PVE tag, in addition to profiles. The entries below are examples: use your own guests' VMIDs, names and tags, since an entry checks whatever guest it matches.

```yaml
checks:
  profiles:
    - name: myapp
      unit: "myapp*.service"
      ports: [8080]
      commands: ["curl -sf http://127.0.0.1:8080/health"]
  guests:
    - match: { vmid: 105 }
      services: [postgresql]
    - match: { tag: haos }
      allow_readonly_root: true   # root is read-only by design (Home Assistant OS, Fedora CoreOS)
```

A guest's root filesystem mounted read-only makes it `FAILED` (a damaged filesystem is often remounted read-only), unless a matching `checks.guests` entry sets `allow_readonly_root: true` for a system whose root is read-only by design.

## VMs and the guest agent

PBP looks inside a VM through the QEMU guest agent. A VM is `BOOTED`, never `PROVEN` or `FAILED`, when PBP cannot use it:

- `guest agent not enabled for this VM`: the VM's options do not enable the agent (Options > QEMU Guest Agent, or `qm set <vmid> --agent 1`). Enable it, and install `qemu-guest-agent` inside the guest.
- `guest agent did not answer within 5m0s: is qemu-guest-agent installed and running?`: the agent is enabled, but nothing answered while the copy booted. Install or start `qemu-guest-agent` in the guest (Linux: `apt install qemu-guest-agent`, then enable its service; Windows: the VirtIO guest tools).
  If the reason also says `copy has no usb0 (…)`, the copy may be waiting for a USB disk listed in the guest's `/etc/fstab`: without `nofail`, a missing disk stops the boot. Add `nofail` to that line in the original guest (it takes effect from its next backup), or exclude the guest.
- `guest agent turned on for the proof copy (off in the backup) did not answer within 5m0s: …`: `enable_guest_agent` (below) turned the agent on for the copy, but nothing answered. `qemu-guest-agent` is probably not installed in the guest.
- `the guest agent refuses to run commands`: the agent answers, but its policy disables `guest-exec`, so PBP cannot run its checks. Allow `guest-exec` in the agent's configuration.

**When the agent is installed but the VM's option is off**, the best fix is to turn it on for the VM itself (`qm set <vmid> --agent 1`). Then vzdump can also freeze the guest's filesystems for a consistent snapshot backup. If you cannot change the VM, a `checks.guests` entry can turn the agent on for its proof copy only:

```yaml
checks:
  guests:
    - match: { vmid: 502 }        # or name / tag
      enable_guest_agent: true
```

PBP then sets `agent` on the copy in the same config change that makes it safe. It keeps the agent's other options and logs the change (`guest agent turned on for this copy …`). The source VM and its backup are never changed, a VM whose backup already has the agent on is left as it is, and containers ignore the setting.

The setting is per guest, not global, because a VM without `qemu-guest-agent` installed then waits the whole `restore.boot_timeout` for an agent that never answers, instead of being `BOOTED` at once. Turning the agent on adds one virtio-serial device. PVE always places it at the same PCI address, so NIC names inside the guest (such as `ens18`) do not change. On Windows without the VirtIO guest tools, the device has no driver; that is harmless.

## Containers without nesting

In an unprivileged container without `features: nesting=1`, systemd 252 and later cannot set up the mount namespaces that sandboxed units use (`PrivateTmp=`, `ProtectSystem=` and similar). Those units fail with `226/NAMESPACE` ("Failed to set up mount namespacing … Permission denied"), and so do systemd's own mounts such as `tmp.mount` and `dev-mqueue.mount`. Proxmox warns about it when such a container starts: "Systemd 252 detected. You may need to enable nesting."

The production container has the same failures, so they say nothing about the backup. PBP therefore ends such a container `BOOTED`, not `FAILED`, naming the units: `container without nesting: 4 units cannot start sandboxed (systemd-logind.service, …); enable nesting=1`. It counts a unit this way only when its failure is the namespace denial: a service that exited `226/NAMESPACE`, one of systemd's API mounts, or a socket whose service (from its `Triggers=`) failed so. Any other failed unit still makes the guest `FAILED`. Checks that failed too are named in the reason (`…; checks also failed: …`). A privileged container can set up its namespaces, so this rule applies only to unprivileged ones.

To fix it, enable nesting on the production container (Options > Features > Nesting, or `pct set <vmid> --features nesting=1`) and restart it; the next backup is then proven normally.

## What "not covered by backup" means

A restore can legitimately lack things the original guest used: disks marked `backup=0`, other drives the backup does not hold (such as a leftover EFI disk on a SeaBIOS VM, which vzdump skips; PBP removes its line, which would otherwise name the production volume, when its token has `VM.Config.Disk`, see [Security](security.md#the-api-token)), container mount points excluded from backup, passthrough devices that PBP removes for safety, devices of a container's raw `lxc.*` lines that PVE drops on restore, a VM's USB devices and serial ports, which the copy is restored without (for both, see [Security](security.md#guests-pbp-cannot-proof)), bind mounts (vzdump never backs them up, and PBP restores the container without them, which needs `VM.Config.Disk`: see [Security](security.md#guests-pbp-cannot-proof)), and network storage (NFS, CIFS, iSCSI) that the isolated bridge cannot reach.

When a failed unit can be traced to one of these (for example a `.mount` unit for an excluded disk, or a service that requires such a mount), PBP does **not** count it toward `FAILED`. It writes it to the log explicitly, for example `postgresql.service depends on /srv/pgdata (disk scsi1, backup=0): not backed up, skipped` (for a device, which no backup holds: `not in the copy, skipped`), and lists it in the run summary and notification under **not covered by backup**. That is a feature: it tells you when a backup is missing something a service needs, which no boot test of the backup alone can show. Tracing is conservative; if PBP cannot connect a failure to a missing piece, it is a real failure.

Inside a container, a service rarely declares the device it needs, so for devices dropped with raw `lxc.*` lines PBP reads each failed unit's recent journal in the copy: the unit counts as not covered when the journal names a dropped device's path (or a path under a dropped directory, such as `/dev/serial/by-id/…`) and that path does not exist in the copy. A unit it cannot tie to a device keeps the guest `FAILED`, and the reason ends with the missing devices and a pointer here, for example `failed: zigbee2mqtt.service · copy has no /dev/ttyUSB0 (raw lxc lines); if a unit needs them: checks.guests ignore_units`. If the unit fails only for lack of its device, list it in that guest's `checks.guests` `ignore_units` (above). The profile of a not-covered unit (such as the postgresql profile's `pg_isready`) is not run either, since it would fail for the same reason; your per-guest checks under `checks.guests` still run. A check can also fail for lack of a device before any unit has failed, for example `docker info` while a Docker plugin that needs `/dev/net/tun` keeps dockerd restarting. Then the reason names the missing devices without a pointer, such as `check failed: docker (command docker info) · copy has no /dev/net/tun (raw lxc lines)`: `ignore_units` does not skip a check. If the device is `/dev/net/tun` or `/dev/fuse`, passing it as `devN` instead of a raw line lets the copy keep it (see [Security](security.md#guests-pbp-cannot-proof)).

A VM restored without its USB devices is treated the same way: a failed unit counts as not covered when its recent journal names a path that USB hardware creates (`/dev/ttyUSB*`, `/dev/ttyACM*`, `/dev/serial/…`, `/dev/hidraw*`, `/dev/usb/…` or `/dev/bus/usb/…`) and that path does not exist in the copy. Otherwise the guest is `FAILED`, and the reason ends with the missing devices, for example `failed: zigbee2mqtt.service · copy has no usb0 (10c4:ea60); if a unit needs it: checks.guests ignore_units`. If the unit fails only for lack of its device, list it for that guest:

```yaml
checks:
  guests:
    - match: { vmid: 112 }
      ignore_units: [zigbee2mqtt.service]
```

For a Windows VM, use `windows_ignore_services`; its services are never tied to a device automatically. Units that need a serial port are not either, since the copy still has `/dev/ttyS0`, nor those that need a camera (`/dev/video*`), since a kernel module can create such a path without hardware.

## OpenRC guests

Alpine and Gentoo containers, and VMs without `systemctl`, are checked with OpenRC. After boot settles, PBP reads `rc-status --format ini` (or `rc-status --crashed` on an OpenRC too old for it): a service of the runlevel that is `stopped` (it failed to start), or any service that is `crashed` or `failed`, makes the guest `FAILED`. Services OpenRC pulled in as dependencies, hotplugged or started by hand are judged only when they crashed or failed. `checks.ignore_units` applies to OpenRC service names too (for example `chronyd`). The read-only-root check and per-guest checks run as on systemd guests (a per-guest service check uses `rc-service <name> status`); the built-in service profiles, written for systemd units, do not.

## When a tool is missing

PBP reads the root filesystem's mount options with `findmnt`, or from `/proc/self/mounts` when `findmnt` is missing, and lists listening ports with `ss`, or from `/proc/net/tcp` and `/proc/net/tcp6`. If neither source can be read, the guest is `ERROR`: PBP does not pass a guest it could not check, nor fail one on a guess.
