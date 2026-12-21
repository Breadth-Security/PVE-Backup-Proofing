# Proof VMs with USB and serial passthrough without the devices (issue #148)

Short design, 2026-12-21.

## Why

A user on the Proxmox forum runs PBP on a dedicated proofing node. One of
their VMs passes a Zigbee stick and a second USB device through, so PBP
refuses it: `PBP cannot proof usb0 (10c4:ea60): only root@pam can (…)`. The
same VM restores and boots there by hand. The disks, the system and nearly
all services can be proofed without the hardware, and today none of it is.

## Goals

- A VM with real or mapped USB devices (`usbN`), or real serial ports
  (`serialN`), is restored, booted and checked like any other, without them.
- The guest's log says which devices the copy lacked, and a failure that
  may come from one says so.

## Non-goals

- PCI passthrough, `parallelN`, `ivshmem` and hookscripts. They have no
  harmless stand-in, so a real one still ends `ERROR` before the restore.
- A setting to turn this off. Exclude the VM to keep it from being proofed.
- Containers' `devN`. PVE restores those differently (#140, #141).

## Anti-goals

- The copy never has a real device, not even between restore and sanitize.
- PBP's token needs no new privilege.
- A failure is never excused just because the VM has a USB device. It takes
  evidence from the unit's own journal.

## Approaches

- **A. Stand-ins in the restore call (chosen).** PVE merges the call's own
  parameters over the backed-up config before it checks permissions. PBP
  sends `usbN=spice` and `serialN=socket`, which need only
  `VM.Config.HWType`, already in `PBPProofer`.
- **B. Strip the keys in the node helper, as root.** It would also cover
  PCI. But the helper would then edit guest configs as root, a much larger
  thing to trust, and PVE would still refuse the restore itself.
- **C. An opt-in setting,** as the request suggests. The owner chose on by
  default: the copy never touches hardware either way, and containers with
  device-only raw lines already work like this.

## What PVE does (read from qemu-server 9.0.4 and 9.2.24)

- `restore_merge_config` overlays the parameters, and
  `check_restore_permissions` then checks the merged config. That happens
  before the restore, and again before the config is written.
- `usbN: spice` and `serialN: socket` pass for a token with
  `VM.Config.HWType`, as parameters too. Any other `host` value is
  `root@pam`'s alone, and a `mapping` needs `Mapping.Use`.
- The check of the merged config covers USB but **not** serial ports. A
  backup with `serial0: /dev/ttyS0` would restore with the real port, which
  PBP's token could then not delete. The stand-in keeps it out from the
  start.
- The same privilege is enough to delete a `spice` port. PVE also takes a
  deleted device out of the boot order.

## How it works

1. **Preflight of the guest.** `sanitize.RootOnly` no longer lists `usbN` or
   `serialN`. A VM that also has a key with no stand-in is refused as today,
   and the reason names only that key.
2. **Restore.** `sanitize.StandIns(orig)` returns `spice` for each `usbN`
   that is not already `spice`, and `socket` for each `serialN` that is not
   already `socket`. The PVE client accepts only those exact values for a
   VM, as it accepts only volumes for a container's mount points.
3. **Sanitize.** The `usbN` stand-ins are deleted. A `serialN: socket`
   stays: it reaches nothing on the node, and a `vga: serial0` console needs
   it. A `usbN: spice` that the backup itself had stays, as today.
4. **Check before start.** `verifySanitized` already refuses to start a copy
   that has a real USB or serial device. It stays as the second guard.
5. **Reporting.** Each replaced device becomes a "not covered" piece with
   its original value, for example `usb0 (passthrough, 10c4:ea60)`.

Mapped USB devices take the same path. They stop needing `Mapping.Use`, and
a mapping that the proofing node lacks no longer ends `ERROR`.

## Failures for lack of a device

- **Tied to the device (Linux):** a failed unit counts as not covered when
  its journal names a path that USB hardware creates, and that path is
  absent in the copy. The paths are `/dev/ttyUSB*`, `/dev/ttyACM*`,
  `/dev/serial/…`, `/dev/hidraw*`, `/dev/usb/…` and `/dev/bus/usb/…`. (Not
  `/dev/video*`, dropped after the review: v4l2loopback creates those
  without hardware.) This applies only to VMs that lost a USB device. With
  several, the piece names them all (`usb0/usb1`), since PBP cannot tell
  which one made the path.
- **Not tied:** the VM is `FAILED`, and the reason ends with
  `copy has no usb0 (10c4:ea60); if a unit needs it: checks.guests
  ignore_units`. For Windows services it points to
  `windows_ignore_services`. A failed check gets the first half only,
  because ignoring a unit does not skip a check.
- **Serial ports** get only this hint: the copy still has `/dev/ttyS0`, so
  no absent path can show the cause.

**Effect on existing users:** a VM that ended `ERROR` every run may now end
`FAILED` until its hardware-dependent units are ignored. The CHANGELOG and
the docs say so.

## Tests

- **Unit:** stand-ins for real, mapped and already virtual values; `RootOnly`
  with mixed keys; the client's refusal of any other value; tracing and
  hints, including a path that exists and a VM with no USB device.
- **PVE fake:** it applies the merge, then the permission check, so a
  restore without stand-ins fails as it does on PVE.
- **Run:** one VM through the real target, from restore to verdict.
- **Live, on the test node:** a throwaway VM just past PBP's range, made
  from an existing small VM's backup, with its network on the isolated
  bridge and never started. It gets two absent USB IDs, a mapped USB device
  and a real serial port. It is backed up, proofed by a test build, and
  removed with its backups and the mapping.

## Docs

`docs/security.md` (guests PBP cannot proof), `docs/checks.md` (not covered),
`docs/dedicated-node.md` (mapped devices), `docs/troubleshooting.md` and the
CHANGELOG.
