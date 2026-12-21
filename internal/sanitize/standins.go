package sanitize

import (
	"regexp"
	"strings"

	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/model"
)

// Stand-ins for a VM's passed-through devices (issue #148): a SPICE USB
// port and a serial port on a socket. Neither reaches anything on the node.
const (
	standInUSB    = "spice"
	standInSerial = "socket"
)

var reStandIn = regexp.MustCompile(`^(usb|serial)\d+$`)

// StandIns returns what to restore a VM's USB devices (real or mapped) and
// real serial ports as, by config key; nil when it has none, and for a
// container. PVE lays the restore call's own parameters over the backed-up
// config before it checks permissions, so with these the copy never has the
// devices, not even before Sanitize, and PBP's token may restore it: a real
// USB device is root@pam's alone and a mapped one needs Mapping.Use, while a
// real serial port would restore but then only root@pam could remove it.
//
// PCI devices, parallel ports, ivshmem and hookscripts have no such
// harmless value; see RootOnly.
func StandIns(kind model.GuestKind, orig map[string]string) map[string]string {
	if kind != model.KindQEMU {
		return nil
	}
	var out map[string]string
	for k, v := range orig {
		if !reStandIn.MatchString(k) || isVirtualDevice(k, v) {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[k] = standInUSB
		if strings.HasPrefix(k, "serial") {
			out[k] = standInSerial
		}
	}
	return out
}

// Replaced lists the devices StandIns replaces, as pieces the copy lacks,
// ordered by name and number.
func Replaced(kind model.GuestKind, orig map[string]string) []model.MissingPiece {
	standIns := StandIns(kind, orig)
	var out []model.MissingPiece
	for _, k := range indexedKeys(orig, reStandIn) {
		if _, ok := standIns[k]; ok {
			out = append(out, model.MissingPiece{Kind: "passthrough", Key: k, Detail: deviceDetail(k, orig[k])})
		}
	}
	return out
}

// deviceDetail names the device of a VM's usbN or serialN value: a USB
// ID or port, "mapping <name>", or a serial port's path. It is "" for any
// other key and for a value that names none.
func deviceDetail(k, v string) string {
	switch {
	case strings.HasPrefix(k, "serial"):
		return strings.TrimSpace(firstField(v))
	case strings.HasPrefix(k, "usb"):
		if m, _ := optValue(v, "mapping"); m != "" {
			return "mapping " + m
		}
		return deviceHost(v)
	}
	return ""
}

// deviceHost returns the host device of a usbN or hostpciN value, written
// as "host=…" or as a bare first field.
func deviceHost(v string) string {
	if host, ok := optValue(v, "host"); ok {
		return host
	}
	if first := strings.TrimSpace(firstField(v)); !strings.Contains(first, "=") {
		return first
	}
	return ""
}

// isVirtualDevice reports whether the value of key (serialN, usbN,
// parallelN, hostpciN) attaches no host hardware: a socket serial port, or
// a SPICE-redirected USB device ("spice" in any case, as PVE reads it) with
// no mapping.
func isVirtualDevice(key, v string) bool {
	switch {
	case strings.HasPrefix(key, "serial"):
		return strings.TrimSpace(v) == standInSerial
	case strings.HasPrefix(key, "usb"):
		_, mapped := optValue(v, "mapping")
		return !mapped && strings.EqualFold(deviceHost(v), standInUSB)
	}
	return false
}
