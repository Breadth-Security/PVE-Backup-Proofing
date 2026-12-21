package sanitize

import (
	"reflect"
	"testing"

	"git.breadthanalytics.com/tdiana/PVE-Backup-Proofing/internal/model"
)

// A VM's real or mapped USB devices and real serial ports are restored as
// harmless stand-ins and reported as missing from the copy (issue #148).
func TestStandIns(t *testing.T) {
	pass := func(k, d string) model.MissingPiece {
		return model.MissingPiece{Kind: "passthrough", Key: k, Detail: d}
	}
	tests := []struct {
		name   string
		kind   model.GuestKind
		cfg    map[string]string
		want   map[string]string
		pieces []model.MissingPiece
	}{
		{"usb id", model.KindQEMU, map[string]string{"usb0": "host=10c4:ea60,usb3=1"}, map[string]string{"usb0": "spice"}, []model.MissingPiece{pass("usb0", "10c4:ea60")}},
		{"usb port, bare", model.KindQEMU, map[string]string{"usb0": "1-1.2"}, map[string]string{"usb0": "spice"}, []model.MissingPiece{pass("usb0", "1-1.2")}},
		{"usb mapped", model.KindQEMU, map[string]string{"usb0": "mapping=stick,usb3=1"}, map[string]string{"usb0": "spice"}, []model.MissingPiece{pass("usb0", "mapping stick")}},
		{"usb without a host or mapping", model.KindQEMU, map[string]string{"usb0": "usb3=1"}, map[string]string{"usb0": "spice"}, []model.MissingPiece{pass("usb0", "")}},
		{"usb spice", model.KindQEMU, map[string]string{"usb0": "spice", "usb1": "host=SPICE,usb3=1"}, nil, nil},
		{"usb spice with a mapping", model.KindQEMU, map[string]string{"usb0": "host=spice,mapping=stick"}, map[string]string{"usb0": "spice"}, []model.MissingPiece{pass("usb0", "mapping stick")}},
		{"serial device", model.KindQEMU, map[string]string{"serial0": "/dev/ttyS0"}, map[string]string{"serial0": "socket"}, []model.MissingPiece{pass("serial0", "/dev/ttyS0")}},
		{"serial socket", model.KindQEMU, map[string]string{"serial0": "socket"}, nil, nil},
		{"no stand-in", model.KindQEMU, map[string]string{"hostpci0": "01:00.0", "parallel0": "/dev/parport0", "usb": "x"}, nil, nil},
		{"container", model.KindLXC, map[string]string{"usb0": "host=1-1", "serial0": "/dev/ttyS0"}, nil, nil},
		{"order", model.KindQEMU, map[string]string{"usb10": "1-1", "usb2": "1-2", "serial0": "/dev/ttyS0"},
			map[string]string{"usb10": "spice", "usb2": "spice", "serial0": "socket"},
			[]model.MissingPiece{pass("serial0", "/dev/ttyS0"), pass("usb2", "1-2"), pass("usb10", "1-1")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := StandIns(tc.kind, tc.cfg); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("StandIns = %v, want %v", got, tc.want)
			}
			if got := Replaced(tc.kind, tc.cfg); !reflect.DeepEqual(got, tc.pieces) {
				t.Errorf("Replaced = %v, want %v", got, tc.pieces)
			}
			// What a VM is restored with is all virtual, so nothing real is
			// left for Sanitize or a second pass.
			if again := StandIns(tc.kind, tc.want); again != nil {
				t.Errorf("stand-ins need stand-ins: %v", again)
			}
		})
	}
}

func TestMissingFromOriginalDevices(t *testing.T) {
	got := MissingFromOriginal(model.KindQEMU, map[string]string{"usb0": "host=10c4:ea60", "serial0": "socket", "scsi1": "s:vm-1-disk-1,backup=0"})
	want := []model.MissingPiece{
		{Kind: "excluded-disk", Key: "scsi1", Detail: "backup=0"},
		{Kind: "passthrough", Key: "usb0", Detail: "10c4:ea60"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
