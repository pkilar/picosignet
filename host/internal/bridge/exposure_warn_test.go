package bridge

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExposureWarnings(t *testing.T) {
	dir := t.TempDir()
	sock := func(name string, mode os.FileMode) *net.UnixAddr {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return &net.UnixAddr{Name: p, Net: "unix"}
	}
	remote := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5000}
	loopback := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5000}

	for _, tc := range []struct {
		name     string
		spec     string
		addr     net.Addr
		mgmt     bool
		want     int
		wantMgmt bool
	}{
		{"loopback tcp signer", "tcp:127.0.0.1:5000", loopback, false, 0, false},
		{"loopback tcp mgmt", "tcp:127.0.0.1:5000", loopback, true, 0, false},
		{"remote tcp signer", "tcp:192.0.2.10:5000", remote, false, 1, false},
		{"remote tcp mgmt", "tcp:192.0.2.10:5000", remote, true, 2, true},
		{"private unix mgmt", "unix:private", sock("private", 0o600), true, 0, false},
		{"group-writable unix mgmt", "unix:shared", sock("shared", 0o660), true, 1, true},
		{"group-writable unix signer", "unix:signer", sock("signer", 0o660), false, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := exposureWarnings(tc.spec, tc.addr, tc.mgmt)
			if len(got) != tc.want {
				t.Fatalf("got %d warnings, want %d: %q", len(got), tc.want, got)
			}
			mentionsMgmt := false
			for _, w := range got {
				if strings.Contains(w, "management commands") {
					mentionsMgmt = true
				}
			}
			if mentionsMgmt != tc.wantMgmt {
				t.Errorf("management warning = %v, want %v: %q", mentionsMgmt, tc.wantMgmt, got)
			}
		})
	}
}
