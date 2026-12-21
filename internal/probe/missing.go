package probe

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/model"
)

// unitProps is the subset of `systemctl show` properties tracing needs.
type unitProps struct {
	Type, What, Where string
	RequiresMountsFor []string
	Requires, BindsTo []string
	ok                bool // properties were read successfully
	isMount           bool
}

var (
	networkFSTypes = map[string]bool{"nfs": true, "nfs4": true, "cifs": true, "smb3": true}
	networkSource  = regexp.MustCompile(`^([^/]+:/|//)`)
	sourcePrefixes = []struct{ tag, dir string }{
		{"UUID=", "/dev/disk/by-uuid/"},
		{"LABEL=", "/dev/disk/by-label/"},
		{"PARTUUID=", "/dev/disk/by-partuuid/"},
	}
)

// traceMissing splits failed units into those explained by a piece missing
// from the backup (covered) and those that are not (untraced). It is
// conservative: a unit whose properties cannot be read, or whose failure
// cannot be tied to a missing piece, stays untraced. Both results keep the
// order of failed.
func traceMissing(ctx context.Context, ex Executor, failed []string, missing []model.MissingPiece) (covered []model.NotCovered, untraced []string) {
	props := make(map[string]unitProps, len(failed))
	for _, u := range failed {
		props[u] = showUnit(ctx, ex, u)
	}

	pieceOf := map[string]model.MissingPiece{} // covered unit -> piece
	var mountWheres []string                   // Where of covered mount units, parallel to mountPieces
	var mountPieces []model.MissingPiece

	for _, u := range failed {
		p := props[u]
		if !p.ok || !p.isMount {
			continue
		}
		if piece, ok := traceMount(ctx, ex, p, missing); ok {
			pieceOf[u] = piece
			mountWheres = append(mountWheres, p.Where)
			mountPieces = append(mountPieces, piece)
		}
	}

	// Devices PVE dropped with a container's raw lxc lines (issue #141),
	// or a VM's USB devices (issue #148): a unit whose own journal names one
	// is covered by it. Units covered here can explain their dependents
	// below.
	if lost := lostDevice(missing); lost != nil {
		absent := map[string]bool{}
		for _, u := range failed {
			if _, done := pieceOf[u]; done {
				continue
			}
			if piece, ok := traceDevice(ctx, ex, u, lost, absent); ok {
				pieceOf[u] = piece
			}
		}
	}

	for changed := true; changed; {
		changed = false
		for _, u := range failed {
			p := props[u]
			if _, done := pieceOf[u]; done || !p.ok {
				continue
			}
			if piece, ok := traceDependent(p, pieceOf, mountWheres, mountPieces, missing); ok {
				pieceOf[u] = piece
				if p.isMount && p.Where != "" {
					mountWheres = append(mountWheres, p.Where)
					mountPieces = append(mountPieces, piece)
				}
				changed = true
			}
		}
	}

	for _, u := range failed {
		if piece, ok := pieceOf[u]; ok {
			covered = append(covered, model.NotCovered{Unit: u, Piece: piece})
		} else {
			untraced = append(untraced, u)
		}
	}
	return covered, untraced
}

// showUnit reads the unit's properties; ok is false on any exec error or
// non-zero exit.
func showUnit(ctx context.Context, ex Executor, unit string) unitProps {
	res, err := ex.Exec(ctx, []string{"systemctl", "show",
		"-p", "Type", "-p", "What", "-p", "Where", "-p", "RequiresMountsFor",
		"-p", "Requires", "-p", "BindsTo", "--", unit})
	if err != nil || res.ExitCode != 0 {
		return unitProps{}
	}
	p := unitProps{ok: true, isMount: strings.HasSuffix(unit, ".mount")}
	for _, line := range strings.Split(res.Stdout, "\n") {
		k, v, found := strings.Cut(strings.TrimRight(line, "\r"), "=")
		if !found {
			continue
		}
		switch k {
		case "Type":
			p.Type = strings.TrimSpace(v)
		case "What":
			p.What = strings.TrimSpace(v)
		case "Where":
			p.Where = strings.TrimSpace(v)
		case "RequiresMountsFor":
			p.RequiresMountsFor = strings.Fields(v)
		case "Requires":
			p.Requires = strings.Fields(v)
		case "BindsTo":
			p.BindsTo = strings.Fields(v)
		}
	}
	return p
}

// traceMount decides whether a failed mount unit is explained by a missing piece.
func traceMount(ctx context.Context, ex Executor, p unitProps, missing []model.MissingPiece) (model.MissingPiece, bool) {
	if p.Where == "" {
		return model.MissingPiece{}, false
	}
	if piece, ok := pieceForPath(p.Where, missing); ok {
		return piece, true
	}
	if networkFSTypes[p.Type] || networkSource.MatchString(p.What) {
		return model.MissingPiece{Kind: "network-storage", Path: p.Where, Detail: p.What}, true
	}
	var disks []model.MissingPiece
	for _, m := range missing {
		// EFI and TPM state hold no filesystem: they cannot explain a mount
		// (orphan-disk review).
		if m.Kind == "excluded-disk" && !strings.HasPrefix(m.Key, "efidisk") && !strings.HasPrefix(m.Key, "tpmstate") {
			disks = append(disks, m)
		}
	}
	if len(disks) == 0 {
		return model.MissingPiece{}, false
	}
	dev := resolveSource(p.What)
	if dev == "" {
		return model.MissingPiece{}, false
	}
	// `test -e` exits 1 when the path is absent; any other outcome (present,
	// usage error, command missing, exec failure) is not proof of absence.
	res, err := ex.Exec(ctx, []string{"test", "-e", dev})
	if err != nil || res.ExitCode != 1 {
		return model.MissingPiece{}, false
	}
	piece := model.MissingPiece{Kind: "excluded-disk", Path: p.Where, Detail: disks[0].Detail}
	keys := make([]string, len(disks))
	for i, d := range disks {
		keys[i] = d.Key
		if d.Detail != piece.Detail {
			piece.Detail = ""
		}
	}
	piece.Key = strings.Join(keys, "/")
	return piece, true
}

// traceDependent decides whether a failed unit is explained by a covered
// mount or piece path it requires, or a covered unit it Requires/BindsTo.
func traceDependent(p unitProps, pieceOf map[string]model.MissingPiece, mountWheres []string, mountPieces []model.MissingPiece, missing []model.MissingPiece) (model.MissingPiece, bool) {
	for _, rp := range p.RequiresMountsFor {
		for i, w := range mountWheres {
			if pathWithin(rp, w) {
				return mountPieces[i], true
			}
		}
		if piece, ok := pieceForPath(rp, missing); ok {
			return piece, true
		}
	}
	for _, deps := range [][]string{p.Requires, p.BindsTo} {
		for _, d := range deps {
			if piece, ok := pieceOf[d]; ok {
				return piece, true
			}
		}
	}
	return model.MissingPiece{}, false
}

// pieceForPath returns the first missing guest-path piece (bind mount or
// excluded mount point) that p is equal to or under.
func pieceForPath(p string, missing []model.MissingPiece) (model.MissingPiece, bool) {
	for _, m := range missing {
		if (m.Kind == "bind-mount" || m.Kind == "excluded-mountpoint") && m.Path != "" && pathWithin(p, m.Path) {
			return m, true
		}
	}
	return model.MissingPiece{}, false
}

// pathWithin reports whether p equals base or lies under it, comparing whole
// path segments (/media2 is not under /media). Both must be absolute, and a
// base of / never matches.
func pathWithin(p, base string) bool {
	if !strings.HasPrefix(p, "/") || !strings.HasPrefix(base, "/") {
		return false
	}
	p, base = path.Clean(p), path.Clean(base)
	if base == "/" {
		return false // the root cannot be missing; treating it as such would cover everything
	}
	return p == base || strings.HasPrefix(p, base+"/")
}

// resolveSource turns a mount source into a device path under /dev/,
// resolving UUID=/LABEL=/PARTUUID= tags. It returns "" for anything else
// (loop-mounted image files and other paths are not disks).
func resolveSource(what string) string {
	for _, sp := range sourcePrefixes {
		if v, ok := strings.CutPrefix(what, sp.tag); ok && v != "" && !strings.Contains(v, "/") {
			return sp.dir + v
		}
	}
	if p := path.Clean(what); strings.HasPrefix(p, "/dev/") {
		return p
	}
	return ""
}

// reDevPath finds device paths in journal text, ending before characters
// that cannot be part of one: `open("/dev/ttyUSB0"): …` yields /dev/ttyUSB0.
var reDevPath = regexp.MustCompile(`/dev/[^\s"'()<>\[\]{}:,;=]+`)

// droppedDevicePaths returns the device pieces of raw lxc lines PVE dropped
// that carry a path inside the container (bind mounts of devices; allow
// rules have none).
func droppedDevicePaths(missing []model.MissingPiece) []model.MissingPiece {
	var out []model.MissingPiece
	for _, m := range missing {
		if m.Kind == "passthrough" && strings.HasPrefix(m.Key, "lxc.") && m.Path != "" {
			out = append(out, m)
		}
	}
	return out
}

// lostDevice returns how to tell which device missing from the copy a /dev
// path belongs to, or nil when none is missing that a path can name: a raw
// lxc line's device by its own path, and a VM's USB devices by the paths
// only USB hardware creates. A VM's serial ports have none: the copy still
// has /dev/ttyS0.
func lostDevice(missing []model.MissingPiece) func(p string) (model.MissingPiece, bool) {
	devices := droppedDevicePaths(missing)
	usb, hasUSB := lostUSB(missing)
	if len(devices) == 0 && !hasUSB {
		return nil
	}
	return func(p string) (model.MissingPiece, bool) {
		for _, d := range devices {
			if pathWithin(p, d.Path) {
				return d, true
			}
		}
		return usb, hasUSB && reUSBPath.MatchString(p)
	}
}

var (
	reUSBKey = regexp.MustCompile(`^usb\d+$`)
	// reVMDevice matches the keys of the devices a VM's copy is restored
	// with stand-ins for (sanitize.StandIns).
	reVMDevice = regexp.MustCompile(`^(usb|serial)\d+$`)
	// reUSBPath matches the cleaned paths that USB hardware creates in a
	// VM: serial adapters, HID devices, printers, raw USB. Not /dev/video*:
	// a kernel module (v4l2loopback) makes those without hardware, and its
	// failure is the backup's own.
	reUSBPath = regexp.MustCompile(`^/dev/((ttyUSB|ttyACM|hidraw)[^/]*|(serial|usb|bus/usb)(/.*)?)$`)
)

// lostUSB returns the piece for the USB devices a VM's copy lacks: PBP
// cannot tell which of several a path belongs to, so it names them all
// ("usb0/usb1"), with the detail only when there is one.
func lostUSB(missing []model.MissingPiece) (model.MissingPiece, bool) {
	var keys []string
	detail := ""
	for _, m := range missing {
		if m.Kind == "passthrough" && reUSBKey.MatchString(m.Key) {
			keys = append(keys, m.Key)
			detail = m.Detail
		}
	}
	if len(keys) != 1 {
		detail = ""
	}
	return model.MissingPiece{Kind: "passthrough", Key: strings.Join(keys, "/"), Detail: detail}, len(keys) > 0
}

// traceDevice decides whether a failed unit is explained by a missing
// device: lost must know a path its recent journal names, and that path
// must be absent in the copy (`test -e` exits 1, as for disks). It is
// conservative: a journal that cannot be read, or a path that exists,
// explains nothing. absent caches test -e results by path.
func traceDevice(ctx context.Context, ex Executor, unit string, lost func(string) (model.MissingPiece, bool), absent map[string]bool) (model.MissingPiece, bool) {
	res, err := ex.Exec(ctx, []string{"journalctl", "-u", unit, "-b", "--no-pager", "-n", "50", "-o", "cat"})
	if err != nil || res.ExitCode != 0 {
		return model.MissingPiece{}, false
	}
	for _, p := range reDevPath.FindAllString(res.Stdout, -1) {
		p = path.Clean(strings.TrimRight(p, "."))
		piece, ok := lost(p)
		if !ok {
			continue
		}
		gone, seen := absent[p]
		if !seen {
			r, err := ex.Exec(ctx, []string{"test", "-e", p})
			gone = err == nil && r.ExitCode == 1
			absent[p] = gone
		}
		if gone {
			return piece, true
		}
	}
	return model.MissingPiece{}, false
}

// deviceHint is appended to a FAILED reason for failed units when the copy
// was restored without devices: units that need them fail, and tracing
// cannot always tell. It is devicesNote and how to ignore such a unit; ""
// when the copy lacks no device.
func deviceHint(missing []model.MissingPiece) string {
	return ignoreHint(missing, "unit", "ignore_units")
}

// windowsDeviceHint is deviceHint for a Windows guest's stopped services.
func windowsDeviceHint(missing []model.MissingPiece) string {
	return ignoreHint(missing, "service", "windows_ignore_services")
}

func ignoreHint(missing []model.MissingPiece, what, setting string) string {
	note := devicesNote(missing)
	if note == "" {
		return ""
	}
	them := "them"
	if len(vmDevices(missing)) == 1 {
		them = "it"
	}
	return note + "; if a " + what + " needs " + them + ": checks.guests " + setting
}

// devicesNote names the devices a copy was restored without: a VM's USB
// devices and serial ports, or those of a container's raw lxc lines ("device
// rules" when only allow rules were dropped); "" when there are none. On
// its own it is appended to a failed or timed-out check, which can fail for
// lack of a device before any unit has (a daemon still restarting):
// ignore_units would not skip the check, so it names no remedy.
func devicesNote(missing []model.MissingPiece) string {
	if names := vmDevices(missing); len(names) > 0 {
		return " · copy has no " + devicesNamed(names)
	}
	var paths []string
	dropped := false
	for _, m := range missing {
		if m.Kind != "passthrough" || !strings.HasPrefix(m.Key, "lxc.") {
			continue
		}
		dropped = true
		if m.Path != "" && !slices.Contains(paths, m.Path) {
			paths = append(paths, m.Path)
		}
	}
	if !dropped {
		return ""
	}
	return " · copy has no " + devicesNamed(paths) + " (raw lxc lines)"
}

// vmDevices names the USB devices and serial ports a VM's copy was restored
// without: "usb0 (10c4:ea60)". USB devices come first, as the likelier cause
// of a failure when only the first is named.
func vmDevices(missing []model.MissingPiece) []string {
	var usb, serial []string
	for _, m := range missing {
		if m.Kind != "passthrough" || !reVMDevice.MatchString(m.Key) {
			continue
		}
		name := m.Key
		if m.Detail != "" {
			name += " (" + m.Detail + ")"
		}
		if reUSBKey.MatchString(m.Key) {
			usb = append(usb, name)
		} else {
			serial = append(serial, name)
		}
	}
	return append(usb, serial...)
}

// WithDevicesNote appends the devices a copy was restored without to the
// reason of a guest that did not come up far enough to be probed.
func WithDevicesNote(reason string, missing []model.MissingPiece) string {
	return withHint(reason, devicesNote(missing))
}

// hintDeviceRunes bounds the devices a hint names, so the hint (at most
// 120 runes) leaves the reason at least 40 of the notes line's 160.
const hintDeviceRunes = 39

// devicesNamed names missing devices within hintDeviceRunes: up to two in
// full, else the first and a count, a long name shortened in the middle
// (by-id paths run to 100 runes), or only the count.
func devicesNamed(names []string) string {
	if len(names) == 0 {
		return "device rules"
	}
	if len(names) <= 2 {
		if s := strings.Join(names, ", "); utf8.RuneCountInString(s) <= hintDeviceRunes {
			return s
		}
	}
	more := ""
	if len(names) > 1 {
		more = fmt.Sprintf(" and %d more", len(names)-1)
	}
	if room := hintDeviceRunes - len(more); room >= 15 {
		return middleCut(names[0], room) + more
	}
	return fmt.Sprintf("%d devices", len(names))
}

// middleCut shortens s to n runes by replacing its middle with "…".
func middleCut(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	head := (n - 1) / 2
	return string(r[:head]) + "…" + string(r[len(r)-(n-1-head):])
}

// notedReasonRunes is the reason's share of the backup's notes line (the
// run cuts reasons to it): a hint appended to a reason must fit within it.
const notedReasonRunes = 160

// withHint appends hint to reason, cutting reason first so the hint stays
// within the notes line.
func withHint(reason, hint string) string {
	if hint == "" {
		return reason
	}
	room := notedReasonRunes - utf8.RuneCountInString(hint)
	if room < 2 {
		return reason // cannot happen with devicesNamed's bound; never panic
	}
	if utf8.RuneCountInString(reason) > room {
		reason = string([]rune(reason)[:room-1]) + "…"
	}
	return reason + hint
}
