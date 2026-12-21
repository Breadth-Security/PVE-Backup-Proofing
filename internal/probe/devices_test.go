package probe_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/config"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/model"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/probe"
	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/probe/probetest"
)

// Devices a container copy was restored without: PVE drops raw lxc lines
// for PBP's token, so units that need those devices fail (issue #141).
func devPiece(path, detail string) model.MissingPiece {
	return model.MissingPiece{Kind: "passthrough", Key: "lxc.mount.entry", Path: path, Detail: detail}
}

var allowPiece = model.MissingPiece{Kind: "passthrough", Key: "lxc.cgroup2.devices.allow", Detail: "c 188:* rwm"}

func journalC(unit string) string { return "journalctl -u " + unit + " -b --no-pager -n 50 -o cat" }

// zigbee is a guest whose z2m.service failed, with its journal.
func zigbee(journal string) probetest.Scripted {
	ex := failing(map[string]string{"z2m.service": "Type=simple\n"})
	ex[journalC("z2m.service")] = out(journal)
	return ex
}

func TestDeviceInJournalCovered(t *testing.T) {
	ex := zigbee("Starting Zigbee2MQTT…\nError: open(\"/dev/ttyUSB0\"): No such file or directory\n")
	ex["test -e /dev/ttyUSB0"] = probe.ExecResult{ExitCode: 1}
	o := runMissing(ex, allowPiece, devPiece("/dev/ttyUSB0", ""))
	if o.Verdict != model.Proven || len(o.FailedUnits) != 0 {
		t.Fatalf("got %+v", o)
	}
	if c := coveredMap(o)["z2m.service"]; c.Piece != devPiece("/dev/ttyUSB0", "") {
		t.Fatalf("covered %+v", o.NotCovered)
	}
}

// A service logs the path inside the container, under a bound directory.
func TestDeviceUnderBoundDirectoryCovered(t *testing.T) {
	ex := zigbee("cannot open /dev/serial/by-id/usb-x-port0: no such device\n")
	ex["test -e /dev/serial/by-id/usb-x-port0"] = probe.ExecResult{ExitCode: 1}
	o := runMissing(ex, devPiece("/dev/serial/by-id", ""))
	if o.Verdict != model.Proven || coveredMap(o)["z2m.service"].Piece.Path != "/dev/serial/by-id" {
		t.Fatalf("got %+v", o)
	}
}

// The piece is matched on its target, the path the guest sees.
func TestDeviceMatchedOnTarget(t *testing.T) {
	ex := zigbee("/dev/ttyZB: No such file or directory\n")
	ex["test -e /dev/ttyZB"] = probe.ExecResult{ExitCode: 1}
	o := runMissing(ex, devPiece("/dev/ttyZB", "/dev/serial/by-id/usb-x"))
	if o.Verdict != model.Proven {
		t.Fatalf("got %+v", o)
	}
	ex = zigbee("/dev/serial/by-id/usb-x: No such file or directory\n")
	ex["test -e /dev/serial/by-id/usb-x"] = probe.ExecResult{ExitCode: 1}
	if o := runMissing(ex, devPiece("/dev/ttyZB", "/dev/serial/by-id/usb-x")); o.Verdict != model.Failed {
		t.Fatalf("host source matched: %+v", o)
	}
}

func TestDeviceNotCovered(t *testing.T) {
	present := zigbee("open /dev/ttyUSB0: permission denied\n")
	present["test -e /dev/ttyUSB0"] = out("")
	longer := zigbee("open /dev/ttyUSB10 failed\n")
	longer["test -e /dev/ttyUSB10"] = probe.ExecResult{ExitCode: 1}
	journalFails := zigbee("")
	journalFails[journalC("z2m.service")] = probe.ExecResult{ExitCode: 1, Stdout: "/dev/ttyUSB0 missing\n"}
	journalFails["test -e /dev/ttyUSB0"] = probe.ExecResult{ExitCode: 1}
	for name, tc := range map[string]struct {
		ex    probe.Executor
		piece model.MissingPiece
	}{
		"present in the copy": {present, devPiece("/dev/ttyUSB0", "")},
		"longer name":         {longer, devPiece("/dev/ttyUSB1", "")},
		"journal fails":       {journalFails, devPiece("/dev/ttyUSB0", "")},
	} {
		if o := runMissing(tc.ex, tc.piece); o.Verdict != model.Failed || len(o.NotCovered) != 0 {
			t.Errorf("%s: got %+v", name, o)
		}
	}
}

// recorder records every command the probe runs.
type recorder struct {
	probe.Executor
	mu    sync.Mutex
	calls []string
}

func (r *recorder) Exec(ctx context.Context, argv []string) (probe.ExecResult, error) {
	r.mu.Lock()
	r.calls = append(r.calls, strings.Join(argv, " "))
	r.mu.Unlock()
	return r.Executor.Exec(ctx, argv)
}

func (r *recorder) ran(prefix string) bool {
	for _, c := range r.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// Only a guest with dropped devices that have a path reads unit journals.
func TestJournalReadOnlyForDevicePaths(t *testing.T) {
	for name, missing := range map[string][]model.MissingPiece{
		"no pieces":          nil,
		"allow lines only":   {allowPiece},
		"a bind mount":       {{Kind: "bind-mount", Key: "mp0", Path: "/media"}},
		"a removed dev0 key": {{Kind: "passthrough", Key: "dev0"}},
	} {
		r := &recorder{Executor: zigbee("/dev/ttyUSB0 missing\n")}
		if o := runMissing(r, missing...); o.Verdict != model.Failed {
			t.Errorf("%s: got %+v", name, o)
		}
		if r.ran("journalctl -u") {
			t.Errorf("%s: read a unit journal: %q", name, r.calls)
		}
	}
}

// A transport error reading the journal leaves the unit untraced, and the
// guest cannot be judged.
func TestJournalExecErrorUntraced(t *testing.T) {
	o := runMissing(cmdErr{zigbee(""), "journalctl", errors.New("boom")}, devPiece("/dev/ttyUSB0", ""))
	if len(o.NotCovered) != 0 || o.Verdict == model.Proven {
		t.Fatalf("got %+v", o)
	}
}

// A unit the journal cannot tie to a dropped device fails the guest, and
// the reason says which devices the copy lacks and how to ignore the unit.
func TestDeviceHint(t *testing.T) {
	ex := zigbee("crashed\n")
	o := runMissing(ex, allowPiece, devPiece("/dev/ttyUSB0", ""), devPiece("/dev/ttyACM0", ""))
	want := "failed: z2m.service · copy has no /dev/ttyUSB0, /dev/ttyACM0 (raw lxc lines); if a unit needs them: checks.guests ignore_units"
	if o.Verdict != model.Failed || o.Reason != want {
		t.Fatalf("got %s %q\nwant %q", o.Verdict, o.Reason, want)
	}
	o = runMissing(zigbee("crashed\n"), allowPiece)
	want = "failed: z2m.service · copy has no device rules (raw lxc lines); if a unit needs them: checks.guests ignore_units"
	if o.Reason != want {
		t.Fatalf("got %q\nwant %q", o.Reason, want)
	}
	if o := runMissing(zigbee("crashed\n"), model.MissingPiece{Kind: "passthrough", Key: "dev0"}); o.Reason != "failed: z2m.service" {
		t.Fatalf("hint without dropped raw lines: %q", o.Reason)
	}
}

// The hint survives the notes line's cut (160 runes): the unit list is cut
// before it, and at most two devices are named.
func TestDeviceHintFitsTheNotes(t *testing.T) {
	props := map[string]string{}
	for _, u := range []string{"zigbee2mqtt", "mosquitto", "homeassistant", "node-red", "esphome-dashboard", "frigate"} {
		props[u+".service"] = "Type=simple\n"
	}
	o := runMissing(failing(props), devPiece("/dev/ttyUSB0", ""), devPiece("/dev/ttyACM0", ""), devPiece("/dev/serial/by-id", ""))
	tail := " · copy has no /dev/ttyUSB0 and 2 more (raw lxc lines); if a unit needs them: checks.guests ignore_units"
	if !strings.HasPrefix(o.Reason, "failed: ") || !strings.HasSuffix(o.Reason, "…"+tail) {
		t.Fatalf("reason %q", o.Reason)
	}
	if n := len([]rune(o.Reason)); n > 160 {
		t.Fatalf("%d runes: %q", n, o.Reason)
	}
}

// A device path as long as a real by-id serial adapter's must not break the
// reason: it is shortened so the units and the pointer still fit.
func TestDeviceHintLongPaths(t *testing.T) {
	long := "/dev/serial/by-id/usb-Silicon_Labs_CP2102N_USB_to_UART_Bridge_Controller_0123456789abcdef-if00-port0"
	for name, pieces := range map[string][]model.MissingPiece{
		"one long":      {devPiece(long, "")},
		"two medium":    {devPiece("/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0", ""), devPiece("/dev/serial/by-id/usb-ITead_Sonoff_Zigbee-if00-port0", "")},
		"three and one": {devPiece(long, ""), devPiece("/dev/ttyUSB0", ""), devPiece("/dev/ttyACM0", "")},
	} {
		o := runMissing(zigbee("crashed\n"), pieces...)
		if o.Verdict != model.Failed || !strings.HasPrefix(o.Reason, "failed: z2m.service · ") ||
			!strings.HasSuffix(o.Reason, "; if a unit needs them: checks.guests ignore_units") {
			t.Errorf("%s: got %s %q", name, o.Verdict, o.Reason)
		}
		if n := len([]rune(o.Reason)); n > 160 {
			t.Errorf("%s: %d runes: %q", name, n, o.Reason)
		}
	}
}

// A check can fail for lack of a dropped device before any unit has failed
// (CT101 on the owner's node: a Docker plugin needs /dev/net/tun, dockerd
// is still restarting when the probe looks, and the docker profile's
// `docker info` fails). The reason names the devices the copy lacks; it
// gives no ignore_units pointer, which would not skip the check.
func TestCheckFailedDeviceHint(t *testing.T) {
	tun := devPiece("/dev/net/tun", "")
	ex := healthy()
	ex[enabledC] = out("docker.service enabled enabled\n")
	ex["sh -c docker info"] = probe.ExecResult{ExitCode: 1}
	o := runMissing(ex, tun)
	if want := "check failed: docker (command docker info) · copy has no /dev/net/tun (raw lxc lines)"; o.Verdict != model.Failed || o.Reason != want {
		t.Fatalf("got %s %q\nwant %q", o.Verdict, o.Reason, want)
	}

	ck := config.Checks{CommandTimeout: 20 * time.Millisecond, Guests: []config.GuestChecks{
		{Match: config.GuestMatch{VMID: 7}, CheckSet: config.CheckSet{Commands: []string{"hang-cmd"}}},
	}}
	o = probe.Run(context.Background(), hanging(healthy(), "sh -c hang-cmd"),
		probe.Input{OS: probe.Linux, Checks: ck, Guest: probe.GuestInfo{VMID: 7}, Missing: []model.MissingPiece{allowPiece}})
	if want := "check timed out: command hang-cmd · copy has no device rules (raw lxc lines)"; o.Reason != want {
		t.Fatalf("got %q\nwant %q", o.Reason, want)
	}

	// Without dropped raw lines the reason is unchanged.
	if o := runMissing(ex, model.MissingPiece{Kind: "passthrough", Key: "dev0"}); o.Reason != "check failed: docker (command docker info)" {
		t.Fatalf("hint without dropped raw lines: %q", o.Reason)
	}
}

// A long check label is cut so the hint still fits the notes line.
func TestCheckFailedDeviceHintFits(t *testing.T) {
	cmd := "/opt/app/bin/healthcheck --endpoint http://127.0.0.1:8080/api/v1/health --timeout 30 --retries 5 --expect-status 200"
	ck := config.Checks{Guests: []config.GuestChecks{
		{Match: config.GuestMatch{VMID: 7}, CheckSet: config.CheckSet{Commands: []string{cmd}}},
	}}
	ex := healthy()
	ex["sh -c "+cmd] = probe.ExecResult{ExitCode: 1}
	long := "/dev/serial/by-id/usb-Silicon_Labs_CP2102N_USB_to_UART_Bridge_Controller_0123456789abcdef-if00-port0"
	o := probe.Run(context.Background(), ex, probe.Input{OS: probe.Linux, Checks: ck, Guest: probe.GuestInfo{VMID: 7},
		Missing: []model.MissingPiece{devPiece(long, ""), devPiece("/dev/ttyUSB0", "")}})
	if !strings.HasPrefix(o.Reason, "check failed: command /opt/app") || !strings.HasSuffix(o.Reason, " and 1 more (raw lxc lines)") {
		t.Fatalf("reason %q", o.Reason)
	}
	if n := len([]rune(o.Reason)); n > 160 {
		t.Fatalf("%d runes: %q", n, o.Reason)
	}
}

// Devices a VM's copy was restored without (issue #148).
func vmPiece(key, detail string) model.MissingPiece {
	return model.MissingPiece{Kind: "passthrough", Key: key, Detail: detail}
}

// A unit whose journal names a path only USB hardware creates, absent in
// the copy, is covered by the VM's lost USB device.
func TestUSBInJournalCovered(t *testing.T) {
	stick := vmPiece("usb0", "10c4:ea60")
	for _, p := range []string{
		"/dev/ttyUSB0", "/dev/ttyACM1", "/dev/serial/by-id/usb-x-port0", "/dev/serial/by-id", "/dev/hidraw0",
		"/dev/usb/lp0", "/dev/bus/usb/001/004",
	} {
		ex := zigbee("Error: cannot open \"" + p + "\": No such file or directory\n")
		ex["test -e "+p] = probe.ExecResult{ExitCode: 1}
		o := runMissing(ex, stick)
		if o.Verdict != model.Proven || coveredMap(o)["z2m.service"].Piece != stick {
			t.Errorf("%s: got %s %q covered %+v", p, o.Verdict, o.Reason, o.NotCovered)
		}
	}
	// PBP cannot tell which of several devices made the path.
	ex := zigbee("/dev/ttyUSB0: No such file or directory\n")
	ex["test -e /dev/ttyUSB0"] = probe.ExecResult{ExitCode: 1}
	o := runMissing(ex, vmPiece("serial0", "/dev/ttyS0"), stick, vmPiece("usb1", "046d:0a01"))
	if got, want := coveredMap(o)["z2m.service"].Piece, vmPiece("usb0/usb1", ""); o.Verdict != model.Proven || got != want {
		t.Errorf("two devices: got %s, piece %+v, want %+v", o.Verdict, got, want)
	}
}

func TestUSBNotCovered(t *testing.T) {
	absent := func(journal, p string) probetest.Scripted {
		ex := zigbee(journal)
		ex["test -e "+p] = probe.ExecResult{ExitCode: 1}
		return ex
	}
	present := zigbee("open /dev/ttyUSB0: permission denied\n")
	present["test -e /dev/ttyUSB0"] = out("")
	stick := vmPiece("usb0", "10c4:ea60")
	for name, tc := range map[string]struct {
		ex      probe.Executor
		missing []model.MissingPiece
	}{
		"present in the copy": {present, []model.MissingPiece{stick}},
		"a plain serial port": {absent("open /dev/ttyS0 failed\n", "/dev/ttyS0"), []model.MissingPiece{stick}},
		"a disk":              {absent("open /dev/sdb1 failed\n", "/dev/sdb1"), []model.MissingPiece{stick}},
		"leaves the usb path": {absent("open /dev/ttyUSB0/../sdb1 failed\n", "/dev/sdb1"), []model.MissingPiece{stick}},
		// v4l2loopback makes these without hardware (review finding).
		"a video device":     {absent("open /dev/video10 failed\n", "/dev/video10"), []model.MissingPiece{stick}},
		"similar name":       {absent("open /dev/usbmon0 failed\n", "/dev/usbmon0"), []model.MissingPiece{stick}},
		"only a serial port": {absent("open /dev/ttyUSB0 failed\n", "/dev/ttyUSB0"), []model.MissingPiece{vmPiece("serial0", "/dev/ttyUSB0")}},
		"a pci device":       {absent("open /dev/ttyUSB0 failed\n", "/dev/ttyUSB0"), []model.MissingPiece{vmPiece("hostpci0", "")}},
		"nothing missing":    {absent("open /dev/ttyUSB0 failed\n", "/dev/ttyUSB0"), nil},
	} {
		if o := runMissing(tc.ex, tc.missing...); o.Verdict != model.Failed || len(o.NotCovered) != 0 {
			t.Errorf("%s: got %+v", name, o)
		}
	}
}

// A failure PBP cannot tie to a lost device names what the copy lacks.
func TestVMDeviceHint(t *testing.T) {
	stick, zwave, port := vmPiece("usb0", "10c4:ea60"), vmPiece("usb1", "046d:0a01"), vmPiece("serial0", "/dev/ttyS0")
	for _, tc := range []struct {
		missing []model.MissingPiece
		want    string
	}{
		{[]model.MissingPiece{stick}, " · copy has no usb0 (10c4:ea60); if a unit needs it: checks.guests ignore_units"},
		{[]model.MissingPiece{stick, zwave}, " · copy has no usb0 (10c4:ea60), usb1 (046d:0a01); if a unit needs them: checks.guests ignore_units"},
		{[]model.MissingPiece{port}, " · copy has no serial0 (/dev/ttyS0); if a unit needs it: checks.guests ignore_units"},
		// USB first: the likelier cause.
		{[]model.MissingPiece{port, stick, zwave}, " · copy has no usb0 (10c4:ea60) and 2 more; if a unit needs them: checks.guests ignore_units"},
		{[]model.MissingPiece{vmPiece("usb0", "")}, " · copy has no usb0; if a unit needs it: checks.guests ignore_units"},
		{[]model.MissingPiece{vmPiece("hostpci0", "")}, ""},
	} {
		o := runMissing(zigbee("crashed\n"), tc.missing...)
		if want := "failed: z2m.service" + tc.want; o.Verdict != model.Failed || o.Reason != want {
			t.Errorf("got %s %q\nwant %q", o.Verdict, o.Reason, want)
		}
	}

	// Long names and many devices leave room for the pointer.
	long := "mapping a-very-long-name-for-the-zigbee-coordinator-stick-in-the-cellar"
	o := runMissing(zigbee("crashed\n"), vmPiece("usb0", long), vmPiece("usb1", long), vmPiece("usb2", long), vmPiece("usb3", long))
	if !strings.Contains(o.Reason, "copy has no usb0 (") || !strings.HasSuffix(o.Reason, " and 3 more; if a unit needs them: checks.guests ignore_units") {
		t.Errorf("long names: %q", o.Reason)
	}
	if n := len([]rune(o.Reason)); n > 160 {
		t.Errorf("%d runes: %q", n, o.Reason)
	}

	// A check: ignore_units would not skip it, so there is no pointer.
	ex := healthy()
	ex[enabledC] = out("docker.service enabled enabled\n")
	ex["sh -c docker info"] = probe.ExecResult{ExitCode: 1}
	if o, want := runMissing(ex, stick), "check failed: docker (command docker info) · copy has no usb0 (10c4:ea60)"; o.Reason != want {
		t.Errorf("got %q\nwant %q", o.Reason, want)
	}
}

// A USB disk in /etc/fstab without nofail puts the copy in emergency mode.
func TestSystemStateDeviceNote(t *testing.T) {
	ex := healthy()
	for c := range ex {
		if strings.HasPrefix(c, "systemctl is-system-running") {
			ex[c] = probe.ExecResult{ExitCode: 1, Stdout: "maintenance\n"}
		}
	}
	o := runMissing(ex, vmPiece("usb0", "10c4:ea60"))
	if want := "system state: maintenance · copy has no usb0 (10c4:ea60)"; o.Verdict != model.Failed || o.Reason != want {
		t.Errorf("got %s %q, want %q", o.Verdict, o.Reason, want)
	}
}

func TestWindowsDeviceHint(t *testing.T) {
	run := func(missing ...model.MissingPiece) probe.Outcome {
		return probe.Run(context.Background(), probetest.Scripted{winCmd: out("Spooler\r\n")}, probe.Input{OS: probe.Windows, Missing: missing})
	}
	if o, want := run(vmPiece("usb0", "10c4:ea60")), "stopped auto services: Spooler · copy has no usb0 (10c4:ea60); if a service needs it: checks.guests windows_ignore_services"; o.Verdict != model.Failed || o.Reason != want {
		t.Errorf("got %s %q\nwant %q", o.Verdict, o.Reason, want)
	}
	if o := run(scsi1); o.Reason != "stopped auto services: Spooler" {
		t.Errorf("hint without a device: %q", o.Reason)
	}
}
