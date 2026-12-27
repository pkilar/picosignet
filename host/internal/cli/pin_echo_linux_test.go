package cli

import (
	"bytes"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func ioctl(fd int, req uintptr, arg unsafe.Pointer) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg)); errno != 0 {
		return errno
	}
	return nil
}

// ttyStdin replaces fd 0 with a new pseudo-terminal and returns its master.
func ttyStdin(t *testing.T) int {
	t.Helper()
	master, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Close(master) })
	var unlock, n int32
	if err := ioctl(master, syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err != nil {
		t.Skipf("unlocking the pseudo-terminal: %v", err)
	}
	if err := ioctl(master, syscall.TIOCGPTN, unsafe.Pointer(&n)); err != nil {
		t.Skipf("naming the pseudo-terminal: %v", err)
	}
	slave, err := syscall.Open(fmt.Sprintf("/dev/pts/%d", n), syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("opening the pseudo-terminal: %v", err)
	}
	saved, err := syscall.Dup(0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Dup3(slave, 0, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Dup3(saved, 0, 0)
		_ = syscall.Close(saved)
		_ = syscall.Close(slave)
	})
	return master
}

// At a terminal the PIN is read with echo off, and appears neither on the
// screen nor in the command's output.
func TestPINTypedAtATerminalIsNotEchoed(t *testing.T) {
	const pin = "typed-s3cr3t-PIN"
	master := ttyStdin(t)
	sock, requests := serveDevice(t, func(string) string { return `{"hsm":{"unlock":{"ok":true}}}` })

	var code int
	var screen []byte
	stdout, stderr := captureOutput(t, func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			code = Run([]string{"unlock", "--bridge", "unix:" + sock, "--timeout", "5s"})
		}()
		// Type only once the command has turned echo off.
		deadline := time.Now().Add(5 * time.Second)
		for {
			var tio syscall.Termios
			if err := ioctl(0, syscall.TCGETS, unsafe.Pointer(&tio)); err != nil {
				t.Error(err)
				break
			}
			if tio.Lflag&syscall.ECHO == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Error("echo was never turned off for the PIN prompt")
				break
			}
			time.Sleep(time.Millisecond)
		}
		if _, err := syscall.Write(master, []byte(pin+"\n")); err != nil {
			t.Error(err)
		}
		<-done

		// Everything the terminal showed comes before this marker.
		if _, err := syscall.Write(0, []byte("END")); err != nil {
			t.Error(err)
		}
		if err := syscall.SetNonblock(master, true); err != nil {
			t.Error(err)
			return
		}
		buf := make([]byte, 256)
		for end := time.Now().Add(5 * time.Second); !bytes.Contains(screen, []byte("END")) && time.Now().Before(end); {
			n, err := syscall.Read(master, buf)
			if n > 0 {
				screen = append(screen, buf[:n]...)
			} else if err != syscall.EAGAIN {
				break
			}
		}
	})

	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if string(screen) != "END" {
		t.Errorf("terminal showed %q while the PIN was typed", screen)
	}
	if all := stdout + stderr; strings.Contains(all, pin) {
		t.Errorf("PIN in output: %q", all)
	}
	if got := lastRequest(t, requests()); !strings.Contains(got, pin) {
		t.Errorf("device did not receive the typed PIN: %s", got)
	}
}
