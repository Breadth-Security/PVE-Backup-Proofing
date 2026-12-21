# USB and serial passthrough Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A VM with real or mapped USB devices, or real serial ports, is restored, booted and checked without them instead of ending `ERROR` (issue #148).

**Architecture:**
- **`internal/sanitize`:** `StandIns` names the harmless values to restore with. `RootOnly` stops listing `usbN` and `serialN`. `MissingFromOriginal` reports the replaced devices.
- **`internal/pve`:** `Client.Restore` accepts `usbN=spice` and `serialN=socket` for a VM, and nothing else.
- **`internal/target`:** `Restore` sends the stand-ins, and `Sanitize` deletes the USB ones.
- **`internal/run`:** passes the stand-ins to `Sanitize` and logs the replaced devices.
- **`internal/probe`:** ties a failed unit to a lost USB device by its journal, and names the lost devices in other failures.

**Tech Stack:** Go 1.26, `internal/pve/pvefake`, `internal/probe/probetest`, the run and target fixtures.

**Spec:** `specs/2026-12-21-usb-serial-passthrough-design.md`

## Global Constraints

- **Where tests run:** on the owner's development host, not the workstation. Sync the tree there without `.git`, `.superpowers`, `.remember` and `dist`. "Run:" lines give only the `go test` part.
- **Before each commit:** `gofmt -l` is clean, and `go vet ./...` and `golangci-lint run` are clean on the development host.
- **Commits:** signed with the owner's SSH signing key. Each message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- **No lab details in repo files:** no host names, guest names or IDs, storage names or IPs.
- **Stand-in values, exact:** `spice` for `usbN`, `socket` for `serialN`. No other VM parameter is ever sent.
- **Already virtual, so left alone:** a `usbN` whose host is `spice` in any case (as PVE compares it) and that has no `mapping`; a `serialN` that is exactly `socket`.
- **Piece for a replaced device:** `{Kind: "passthrough", Key: "usb0", Detail: "10c4:ea60"}`. The detail of a mapped device is `mapping <name>`, and that of a serial port is its path.
- **USB paths:** `/dev/ttyUSB*`, `/dev/ttyACM*`, `/dev/serial/…`, `/dev/hidraw*`, `/dev/usb/…`, `/dev/bus/usb/…`, `/dev/video*`.
- **Hint wording, exact** (`it` for one device, `them` for several):
  - units: ` · copy has no usb0 (10c4:ea60); if a unit needs it: checks.guests ignore_units`
  - Windows services: ` · copy has no usb0 (10c4:ea60); if a service needs it: checks.guests windows_ignore_services`
  - checks: ` · copy has no usb0 (10c4:ea60)`

  The container hint for raw lxc lines keeps today's wording.
- **No new setting and no new privilege.**

## Review Focus

1. **A VM with a USB device and a PCI device.** It still ends `ERROR` before the restore, and the reason names only `hostpci0`. Test in Task 1.
2. **A USB device listed in the boot order.** The copy still boots from its disk. PVE drops the deleted device from the order, so the live test covers it (Task 7).
3. **A unit that fails while its device path exists in the copy, or whose journal names only `/dev/ttyS0`.** It is not excused. Test in Task 5.
4. **A backup whose own `usb0` is `spice`, next to a real `usb1`.** `usb0` stays, only `usb1` is deleted. Test in Task 3.
5. **Long mapping names and many devices.** The hint still fits the notes line. Test in Task 5.

---

### Task 1: Stand-ins and pieces in `sanitize`

**Files:**
- Create: `internal/sanitize/standins.go`, `internal/sanitize/standins_test.go`
- Modify: `internal/sanitize/rootonly.go`, `internal/sanitize/sanitize.go` (`isVirtualDevice`, the `rePCIEtc` case), `internal/sanitize/original.go`
- Test: also `rootonly_test.go`, `sanitize_test.go`, `original_test.go`, and `internal/run/runner_test.go` (drop the "vm serial device" row of `TestRunRootOnlyIsError`)

**Interfaces:**
- Produces: `func StandIns(kind model.GuestKind, orig map[string]string) map[string]string` (nil for a container, or when nothing needs one)
- Produces: `func Replaced(kind model.GuestKind, orig map[string]string) []model.MissingPiece`, one per `StandIns` key in `indexedKeys` order

- [ ] **Step 1: Write the failing tests.**
  - `TestStandIns`, as a table of config → stand-ins and pieces:

    | Config | Stand-in | Detail |
    |---|---|---|
    | `usb0: host=10c4:ea60,usb3=1` | `spice` | `10c4:ea60` |
    | `usb0: 1-1.2` | `spice` | `1-1.2` |
    | `usb0: mapping=stick` | `spice` | `mapping stick` |
    | `usb0: spice`, `usb0: host=SPICE,usb3=1` | none | |
    | `serial0: /dev/ttyS0` | `socket` | `/dev/ttyS0` |
    | `serial0: socket` | none | |
    | `hostpci0: 01:00.0`, `parallel0: /dev/lp0` | none | |
    | a container with `usb0: x` | none | |

    `usb10` and `usb2` come out as `usb2`, `usb10`.
  - `TestRootOnly`: the usb and serial rows move to "nothing listed"; `usb0` with `hostpci0: 01:00.0` lists only `hostpci0`.
  - `TestMissingFromOriginalDevices`: a VM with `usb0: host=10c4:ea60` and `serial0: socket` gives exactly the `usb0` piece.
  - `TestSanitize…`: a real `usbN` or `serialN` still in a copy is still deleted, now with its detail; `usb0: SPICE` is kept.
- [ ] **Step 2: Run** `go test ./internal/sanitize/`. Expected: a build failure, `undefined: StandIns`.
- [ ] **Step 3: Implement.** `isVirtualDevice` and `StandIns` share one `virtualUSB(v string) bool`. `MissingFromOriginal` appends `Replaced`.
- [ ] **Step 4: Run** `go test ./internal/sanitize/ ./internal/run/`. Expected: PASS.
- [ ] **Step 5: Commit** `Sanitize: stand-ins for a VM's USB and serial devices (#148)`.

### Task 2: The PVE client and the fake

**Files:**
- Modify: `internal/pve/guests.go` (`Restore`), `internal/pve/api.go` (comment), `internal/pve/pvefake/fake.go` (`Restore`, `SetGuestConfig`)
- Test: `internal/pve/guests_test.go`, `internal/pve/pvefake/fake_test.go`

**Interfaces:**
- Produces: `Restore(ctx, node, kind, vmid, volid, storage string, params map[string]string)`, the same signature with `mounts` renamed to `params`

- [ ] **Step 1: Write the failing tests.**
  - `TestRestoreQEMUStandIns`: `{"usb0": "spice", "serial1": "socket"}` is sent as form values beside `archive`.
  - `TestRestoreQEMUParamsRefused`: no request is sent for `usb0=host=1-1`, `usb0=spice,usb3=1`, `serial0=/dev/ttyS0`, `serial0=spice`, `hostpci0=spice`, `usb=spice`, `args=x` or `scsi0=scratch:8`. A container with `usb0=spice` is refused too.
  - `TestRestoreVMDevices` (fake): real USB without a stand-in ends in a failed task, `only root can set 'usb0' config for real devices`; a mapped one in `Permission check failed (/mapping/usb/stick, Mapping.Use)`; a real serial port restores as it is; stand-ins replace all three.
  - `TestSetGuestConfigVMDevices` (fake): deleting a real `usb0` or `serial0` is refused with `only root can set 'usb0' config for real devices` and `only root can delete 'serial0' config for real devices` (status 500); deleting `spice` or `socket` works.
- [ ] **Step 2: Run** `go test ./internal/pve/...`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement.** The fake merges `params` first and then checks, as PVE does, and leaves no guest behind on a refusal.
- [ ] **Step 4: Run** `go test ./internal/pve/...`. Expected: PASS.
- [ ] **Step 5: Commit** `PVE client: restore a VM with stand-ins for its devices (#148)`.

### Task 3: Restore and sanitize in the target

**Files:**
- Modify: `internal/target/existing.go` (`Restore`, `Sanitize`), `internal/target/target.go` (`SanitizeOpts`)
- Test: `internal/target/existing_test.go`

**Interfaces:**
- Consumes: `sanitize.StandIns` and the client's `params`
- Produces: `SanitizeOpts.StandIns map[string]string`, what `Restore` was sent; `Sanitize` deletes its `usbN` keys

- [ ] **Step 1: Write the failing tests.**
  - `TestRestoreVMStandIns`: a VM with `usb0: spice`, `usb1: host=10c4:ea60`, `usb2: mapping=stick` and `serial0: /dev/ttyS0`. After `Restore` the copy never held a real value: `usb1` and `usb2` are `spice`, `serial0` is `socket`. After `Sanitize` with the stand-ins, `usb0: spice` and `serial0: socket` remain, `usb1` and `usb2` are gone, and `Start` succeeds.
  - `TestSanitizeReportsChanges`: with the stand-in, the line is `usb0 removed (spice)`.
- [ ] **Step 2: Run** `go test ./internal/target/`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test ./internal/target/...`. Expected: PASS.
- [ ] **Step 5: Commit** `Target: restore VMs without their USB and serial devices (#148)`.

### Task 4: The run

**Files:**
- Modify: `internal/run/job.go`, `internal/run/runner.go` (comment at the `RootOnly` refusal)
- Test: `internal/run/job_test.go`, `internal/run/ownership_test.go` (real target)

**Interfaces:**
- Consumes: `sanitize.StandIns`, `sanitize.Replaced`, `SanitizeOpts.StandIns`

- [ ] **Step 1: Write the failing tests.**
  - `TestReplacedDevicesLogged`: the guest's log has `restored without usb0 (10c4:ea60), serial0 (/dev/ttyS0): only root@pam can give a copy real devices` and `not covered by the proof: serial0 (passthrough, /dev/ttyS0), usb0 (passthrough, 10c4:ea60)`, each once.
  - `TestUSBPassthroughVMIsProofed`: through the real target and the PVE fake, a VM with `usb0: host=10c4:ea60` ends `PROVEN`, and the copy is destroyed.
- [ ] **Step 2: Run** `go test ./internal/run/`. Expected: FAIL.
- [ ] **Step 3: Implement.** For a mapped device alone the restore line still reads the same.
- [ ] **Step 4: Run** `go test ./internal/run/`. Expected: PASS.
- [ ] **Step 5: Commit** `Run: proof VMs without their USB and serial devices (#148)`.

### Task 5: Failures for lack of a device

**Files:**
- Modify: `internal/probe/missing.go`, `internal/probe/windows.go`
- Test: `internal/probe/devices_test.go`, `internal/probe/windows_test.go`

**Interfaces:**
- Consumes: pieces of kind `passthrough` with a `usbN` or `serialN` key

- [ ] **Step 1: Write the failing tests.**
  - `TestUSBInJournalCovered`: for each USB path form, a unit whose journal names an absent path is covered by the `usb0` piece. With two devices the piece's key is `usb0/usb1`.
  - `TestUSBNotCovered`: the path exists; the journal names `/dev/ttyS0` or `/dev/ttyUSBx/../sda`; the VM lost only a serial port; the VM lost nothing.
  - `TestVMDeviceHint`: the exact unit and check wordings for one device, two devices, a serial port, and four devices with long mapping names, where the whole reason stays within 160 runes.
  - `TestWindowsDeviceHint`: `stopped auto services: Spooler · copy has no usb0 (10c4:ea60); if a service needs it: checks.guests windows_ignore_services`.
- [ ] **Step 2: Run** `go test ./internal/probe/`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test ./internal/probe/`. Expected: PASS, with every raw lxc test unchanged.
- [ ] **Step 5: Commit** `Probe: name a VM's missing USB and serial devices (#148)`.

### Task 6: Docs

**Files:** `docs/security.md`, `docs/checks.md`, `docs/dedicated-node.md`, `docs/troubleshooting.md`, `CHANGELOG.md` (`## Unreleased`), `README.md` if it names the limit

- [ ] **Step 1: Update them.** The CHANGELOG says that a VM that ended `ERROR` may now end `FAILED` until its hardware-dependent units are ignored. `docs/security.md` drops USB from the `Mapping.Use` line and `usbN`/`serialN` from the refused keys.
- [ ] **Step 2: Run** the whole suite with `-race`, vet, the linter (default, `integration` and `nodee2e` tags) and the packaging tests. Expected: PASS.
- [ ] **Step 3: Commit** `Docs: USB and serial passthrough (#148)`.

### Task 7: Live test (approved by the owner)

- [ ] **Step 1: Make the test guest** on the test node: a small VM's backup restored just past PBP's range, on the isolated bridge, never started, with two absent USB IDs, a mapped USB device, a real serial port, and one USB device in the boot order. Back it up.
- [ ] **Step 2: Proof that backup** with a test build. Expected: `PROVEN`, or `FAILED` with the hint, and a log that lists all four devices.
- [ ] **Step 3: Remove** the VM, its backups and the mapping, and check that nothing of the test is left.
