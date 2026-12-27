package cli

import (
	"bufio"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkilar/picosignet/host/internal/hsmproto"
)

func TestInitRejectsOutOfRangeRetryBudgetsBeforeDeviceAccess(t *testing.T) {
	for _, retries := range []string{"0", "256", "999"} {
		if err := cmdInit([]string{"--prod", "--max-retries", retries}); err == nil {
			t.Errorf("cmdInit(--max-retries %s) succeeded", retries)
		}
	}
}

func TestOpenDeviceBridgeAndPortExclusive(t *testing.T) {
	_, err := openDevice(&commonFlags{port: "/dev/ttyACM0", bridge: "unix:/tmp/x.sock"})
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("got %v, want mutually exclusive error", err)
	}
}

func TestOpenDeviceSerialExclusive(t *testing.T) {
	for _, c := range []*commonFlags{
		{port: "/dev/ttyACM0", serial: "abcd"},
		{bridge: "unix:/tmp/x.sock", serial: "abcd"},
	} {
		if _, err := openDevice(c); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
			t.Errorf("%+v: got %v, want mutually exclusive error", c, err)
		}
	}
}

func TestOpenDeviceBridgeRejectsBadSpec(t *testing.T) {
	if _, err := openDevice(&commonFlags{bridge: "vsock:5000"}); err == nil {
		t.Fatal("expected error for unsupported bridge scheme")
	}
}

func TestSendHsmOverBridge(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "m.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = bufio.NewReader(c).ReadString('\n')
		_, _ = c.Write([]byte(`{"hsm":{"lock":{"ok":true}}}` + "\n"))
	}()
	conn, err := openDevice(&commonFlags{bridge: "unix:" + sock, timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sendHsm(conn, &hsmproto.Request{Lock: &hsmproto.Empty{}}, time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestBridgeRefusesPositionalArguments(t *testing.T) {
	// The port does not exist, so no device is opened whatever happens.
	for _, stray := range [][]string{
		{"unix:/run/x.sock"},
		{"--listen", "unix:/run/a.sock,", "vsock:5000"},
		{"--", "--listen", "unix:/run/a.sock"},
		{""},
	} {
		err := cmdBridge(append([]string{"--port", "/nonexistent/picosignet"}, stray...))
		if err == nil || !strings.Contains(err.Error(), "unexpected argument") {
			t.Errorf("%q: got %v, want the stray argument refused before the device is opened", stray, err)
		}
	}
}

func TestBridgeConnLifetimeFlag(t *testing.T) {
	err := cmdBridge([]string{"--port", "/nonexistent/picosignet", "--max-conn-lifetime", "-1s"})
	if err == nil || !strings.Contains(err.Error(), "--max-conn-lifetime") {
		t.Errorf("negative lifetime: %v", err)
	}
	// A good value gets as far as opening the device.
	err = cmdBridge([]string{"--port", "/nonexistent/picosignet", "--max-conn-lifetime", "1h"})
	if err == nil || !strings.Contains(err.Error(), "opening /nonexistent/picosignet") {
		t.Errorf("1h: %v", err)
	}
}
