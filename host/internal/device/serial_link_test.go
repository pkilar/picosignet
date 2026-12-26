package device

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// faultPort is a fakePort whose calls can be made to fail, and whose input can
// survive ResetInputBuffer, as bytes arriving just after a flush do.
type faultPort struct {
	*fakePort
	timeoutErr, resetErr, writeErr error
	keepInput                      bool
	writes                         []string
}

func (p *faultPort) SetReadTimeout(time.Duration) error { return p.timeoutErr }

func (p *faultPort) ResetInputBuffer() error {
	if p.resetErr != nil || p.keepInput {
		return p.resetErr
	}
	return p.fakePort.ResetInputBuffer()
}

func (p *faultPort) Write(b []byte) (int, error) {
	p.writes = append(p.writes, string(b))
	if p.writeErr != nil {
		return 0, p.writeErr
	}
	return p.fakePort.Write(b)
}

// statusReply is a device's answer to the status request that a reopened link
// is identified by.
func statusReply(serial string) string {
	return `{"hsm":{"status":{"serial":"` + serial + `"}}}`
}

// answering returns a write hook that answers the status request with serial's
// status and every other request with reply.
func answering(serial, reply string) func(*fakePort, []byte) {
	return func(f *fakePort, b []byte) {
		if strings.Contains(string(b), `"status"`) {
			f.feed(statusReply(serial) + "\n")
			return
		}
		f.feed(reply + "\n")
	}
}

// replying returns a port that answers every request with reply, and the
// status request with a status.
func replying(reply string) *faultPort {
	return &faultPort{fakePort: &fakePort{onWrite: answering("aa", reply)}}
}

// reopenWith makes s reconnect to next, counting the reopens.
func reopenWith(s *Serial, next linkPort) *int {
	opens := new(int)
	s.open = func(string) (linkPort, error) {
		*opens++
		return next, nil
	}
	return opens
}

func exchange(t *testing.T, s *Serial, req string) (string, error) {
	t.Helper()
	got, err := s.RoundTrip(context.Background(), []byte(req))
	return string(got), err
}

// A reply that arrives after its exchange timed out belongs to nobody: neither
// what the old port still holds nor what shows up on the reopened one may
// answer the next request.
func TestReplyAfterTheDeadlineIsNotGivenToTheNextCaller(t *testing.T) {
	old := &faultPort{fakePort: &fakePort{}, keepInput: true}
	s := newFakeSerial(t, old.fakePort, time.Second)
	s.port = old
	next := replying("mine")
	next.keepInput = true
	next.feed("late on the new port\n")
	reopenWith(s, next)

	if got, err := exchange(t, s, "first"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %q, %v; want a timeout", got, err)
	}
	old.feed("late on the old port\n")

	if got, err := exchange(t, s, "second"); err != nil || got != "mine" {
		t.Fatalf("got %q, %v; want the second request's own reply", got, err)
	}
}

func TestPortFaultsPoisonTheLinkAndItReopensOnce(t *testing.T) {
	boom := errors.New("boom")
	for name, tc := range map[string]struct {
		port   func() *faultPort
		writes int // request writes the faulty port may see
	}{
		"flush fails":           {func() *faultPort { p := replying("x"); p.resetErr = boom; return p }, 0},
		"write fails":           {func() *faultPort { p := replying("x"); p.writeErr = boom; return p }, 1},
		"setting timeout fails": {func() *faultPort { p := replying("x"); p.timeoutErr = boom; return p }, 1},
	} {
		t.Run(name, func(t *testing.T) {
			bad := tc.port()
			s := newFakeSerial(t, bad.fakePort, time.Second)
			s.port = bad
			opens := reopenWith(s, replying("good"))
			if got, err := exchange(t, s, "a"); !errors.Is(err, boom) || got != "" {
				t.Fatalf("got %q, %v", got, err)
			}
			if len(bad.writes) != tc.writes {
				t.Errorf("faulty port saw writes %q, want %d", bad.writes, tc.writes)
			}
			for range 3 {
				if got, err := exchange(t, s, "b"); err != nil || got != "good" {
					t.Fatalf("after the fault: %q, %v", got, err)
				}
			}
			if *opens != 1 {
				t.Errorf("port reopened %d times, want once", *opens)
			}
			if !bad.closed || len(bad.writes) != tc.writes {
				t.Errorf("faulty port not abandoned: closed=%t writes=%q", bad.closed, bad.writes)
			}
		})
	}
}

// Close is final: a link that would otherwise recover must not reopen, so a
// shutting-down process cannot take the port back.
func TestClosedSerialNeverReopensThePort(t *testing.T) {
	s := newFakeSerial(t, &fakePort{}, time.Second)
	opens := reopenWith(s, replying("x"))
	if _, err := exchange(t, s, "a"); err == nil { // times out, poisoning the link
		t.Fatal("expected a timeout")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := exchange(t, s, "b"); err == nil || !strings.Contains(err.Error(), "device closed") {
		t.Fatalf("err = %v", err)
	}
	if *opens != 0 {
		t.Errorf("port reopened %d times after Close", *opens)
	}
}

// liveThenCancelled is a context that is alive when first asked and cancelled
// from then on: it expires exactly while the caller takes the lock.
type liveThenCancelled struct {
	context.Context
	asked bool
}

func (c *liveThenCancelled) Err() error {
	if !c.asked {
		c.asked = true
		return nil
	}
	return context.Canceled
}

// A caller whose context ended while it waited for the link must not send
// anything, and must not cost the link its health (a reopen relocks a
// production device).
func TestBudgetSpentWaitingForTheLinkSendsNothing(t *testing.T) {
	p := replying("x")
	s := newFakeSerial(t, p.fakePort, time.Second)
	s.port = p
	opens := reopenWith(s, replying("y"))

	ctx := &liveThenCancelled{Context: context.Background()}
	if _, err := s.RoundTrip(ctx, []byte("late")); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if len(p.writes) != 0 {
		t.Errorf("sent %q for a cancelled caller", p.writes)
	}
	if got, err := exchange(t, s, "next"); err != nil || got != "x" || *opens != 0 {
		t.Fatalf("next exchange: %q, %v, %d reopen(s)", got, err, *opens)
	}
}

// Many callers share one link; each gets the reply to its own request, and a
// reply already handed out is not overwritten by later traffic.
func TestConcurrentExchangesStayPaired(t *testing.T) {
	f := &fakePort{onWrite: func(f *fakePort, b []byte) { f.feed("re:" + string(b)) }}
	s := newFakeSerial(t, f, 5*time.Second)

	const callers, each = 16, 25
	replies := make([][][]byte, callers)
	var wg sync.WaitGroup
	for c := range callers {
		wg.Go(func() {
			for n := range each {
				got, err := s.RoundTrip(context.Background(), fmt.Appendf(nil, "%d-%d", c, n))
				if err != nil {
					t.Error(err)
					return
				}
				replies[c] = append(replies[c], got)
			}
		})
	}
	wg.Wait()
	for c := range callers {
		for n, got := range replies[c] {
			if want := fmt.Sprintf("re:%d-%d", c, n); string(got) != want {
				t.Fatalf("caller %d request %d holds %q, want %q", c, n, got, want)
			}
		}
	}
}

// An over-long reply fails its own request but must not cost the unlock: the
// link resynchronizes on the newline instead of reopening the port.
func TestOversizeDeviceReplyDoesNotReopenTheLink(t *testing.T) {
	calls := 0
	f := &fakePort{onWrite: func(f *fakePort, _ []byte) {
		if calls++; calls == 1 {
			f.feed(strings.Repeat("a", 70*1024) + "\n")
			return
		}
		f.feed("good\n")
	}}
	s := newFakeSerial(t, f, time.Second)
	opens := reopenWith(s, replying("good"))

	if got, err := exchange(t, s, "a"); !errors.Is(err, ErrReplyTooLarge) || got != "" {
		t.Fatalf("oversize reply: %d bytes, %v; want ErrReplyTooLarge", len(got), err)
	}
	if got, err := exchange(t, s, "b"); err != nil || got != "good" {
		t.Fatalf("next exchange: %q, %v", got, err)
	}
	if *opens != 0 || f.closed {
		t.Errorf("port reopened %d times (closed=%t)", *opens, f.closed)
	}
}

// The boundaries of the two caps, both counted with the newline.
func TestReplyLengthBoundaries(t *testing.T) {
	for name, tc := range map[string]struct {
		n       int // bytes before the newline
		tooBig  bool
		reopens bool
	}{
		"at the line cap":      {n: maxLine - 1},
		"one over":             {n: maxLine, tooBig: true},
		"at the discard cap":   {n: maxDiscard - 1, tooBig: true},
		"past the discard cap": {n: maxDiscard, reopens: true},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			f := &fakePort{onWrite: func(f *fakePort, _ []byte) {
				if calls++; calls == 1 {
					f.feed(strings.Repeat("a", tc.n) + "\n")
					return
				}
				f.feed("good\n")
			}}
			s := newFakeSerial(t, f, 5*time.Second)
			opens := reopenWith(s, replying("good"))

			got, err := exchange(t, s, "a")
			switch {
			case tc.reopens:
				if err == nil || errors.Is(err, ErrReplyTooLarge) || !s.poisoned {
					t.Fatalf("err = %v, poisoned = %t; want a dead link", err, s.poisoned)
				}
			case tc.tooBig:
				if !errors.Is(err, ErrReplyTooLarge) || s.poisoned {
					t.Fatalf("err = %v, poisoned = %t", err, s.poisoned)
				}
			default:
				if err != nil || len(got) != tc.n {
					t.Fatalf("%d bytes, %v; want %d", len(got), err, tc.n)
				}
			}
			if got, err := exchange(t, s, "b"); err != nil || got != "good" {
				t.Fatalf("next exchange: %q, %v", got, err)
			}
			if want := map[bool]int{true: 1}[tc.reopens]; *opens != want {
				t.Errorf("port reopened %d times, want %d", *opens, want)
			}
		})
	}
}

// An over-long reply only leaves the link usable if it ends where it should.
func TestBrokenOversizeReplyStillPoisonsTheLink(t *testing.T) {
	long := strings.Repeat("a", maxLine+10)
	for name, fed := range map[string]string{
		"no newline before the deadline": long,
		"a second line behind it":        long + "\nextra\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakePort{onWrite: func(f *fakePort, _ []byte) { f.feed(fed) }}
			s := newFakeSerial(t, f, time.Second)
			if _, err := exchange(t, s, "a"); err == nil || errors.Is(err, ErrReplyTooLarge) {
				t.Fatalf("err = %v", err)
			}
			if !s.poisoned {
				t.Error("link not poisoned")
			}
		})
	}
}

// identified returns a Serial that has read its device's serial from f, as
// OpenSerial does.
func identified(t *testing.T, f *fakePort, timeout time.Duration) *Serial {
	t.Helper()
	s := newFakeSerial(t, f, timeout)
	if err := s.identify(); err != nil {
		t.Fatal(err)
	}
	return s
}

// lose makes the next exchange of s find the link poisoned.
func lose(s *Serial) { s.poisoned = true }

func TestReconnectRefusesADifferentDevice(t *testing.T) {
	first := &fakePort{onWrite: answering("aa", "mine")}
	s := identified(t, first, 300*time.Millisecond)
	if got, err := exchange(t, s, "a"); err != nil || got != "mine" {
		t.Fatalf("%q, %v", got, err)
	}
	for name, serial := range map[string]string{
		"another serial":      "bb",
		"a prefix":            "a",
		"an extension":        "aaa",
		"another letter case": "AA",
		"no serial at all":    "",
	} {
		t.Run(name, func(t *testing.T) {
			other := &faultPort{fakePort: &fakePort{onWrite: answering(serial, "theirs")}}
			reopenWith(s, other)
			lose(s)
			for range 2 {
				got, err := exchange(t, s, "PIN")
				if err == nil || got != "" {
					t.Fatalf("got %q, %v; want a refusal", got, err)
				}
			}
			for _, w := range other.writes {
				if !strings.Contains(w, `"status"`) {
					t.Errorf("sent %q to the other device", w)
				}
			}
			if !other.closed || !s.poisoned || s.Reconnects() != 0 {
				t.Errorf("closed=%t poisoned=%t reconnects=%d", other.closed, s.poisoned, s.Reconnects())
			}
		})
	}
	// The device that was there comes back.
	reopenWith(s, replying("back"))
	if got, err := exchange(t, s, "b"); err != nil || got != "back" || s.Reconnects() != 1 {
		t.Fatalf("%q, %v, %d reconnect(s)", got, err, s.Reconnects())
	}
}

// Replies the device still owes when the port is reopened arrive after the
// drain window here; none may answer the next request.
func TestLateRepliesAfterTheDrainAreNotDelivered(t *testing.T) {
	stale := `{"signSshKey":{"signed_key":"someone else's"}}`
	for name, owed := range map[string][]string{
		"one signer reply":     {stale},
		"several replies":      {stale, `{"pong":{}}`, "not json", `{"hsm":{"lock":{"ok":true}}}`},
		"an error reply":       {`{"error":"x"}`, `{"hsm":{"error":{"code":"ERR_BUSY"}}}`},
		"an over-long reply":   {strings.Repeat("a", maxLine+1)},
		"an abandoned status":  {statusReply("aa")},
		"status behind others": {stale, statusReply("aa")},
	} {
		t.Run(name, func(t *testing.T) {
			s := identified(t, &fakePort{onWrite: answering("aa", "first")}, 5*time.Second)
			asked := false
			next := &fakePort{onWrite: func(f *fakePort, b []byte) {
				if !asked {
					asked = true
					// What was owed comes out just ahead of the status reply.
					for _, line := range owed {
						f.feed(line + "\n")
					}
					f.feed(statusReply("aa") + "\n")
					return
				}
				f.feed("mine\n")
			}}
			reopenWith(s, next)
			lose(s)
			for _, req := range []string{"b", "c"} {
				if got, err := exchange(t, s, req); err != nil || got != "mine" {
					t.Fatalf("got %.80q, %v; want the request's own reply", got, err)
				}
			}
		})
	}
}

// A reopened link that never answers the status request is not trusted.
func TestSilentDeviceIsNotTrustedAfterReopen(t *testing.T) {
	s := identified(t, &fakePort{onWrite: answering("aa", "x")}, 200*time.Millisecond)
	silent := &faultPort{fakePort: &fakePort{}}
	opens := reopenWith(s, silent)
	lose(s)
	if _, err := exchange(t, s, "a"); err == nil || !strings.Contains(err.Error(), "recovering serial link") {
		t.Fatalf("err = %v", err)
	}
	if !s.poisoned || !silent.closed || *opens != 1 || len(silent.writes) != 1 {
		t.Errorf("poisoned=%t closed=%t opens=%d writes=%q", s.poisoned, silent.closed, *opens, silent.writes)
	}
}

// Close during the handshake of a reopen is final.
func TestCloseDuringReconnectHandshake(t *testing.T) {
	s := identified(t, &fakePort{onWrite: answering("aa", "x")}, 5*time.Second)
	next := &fakePort{}
	next.onWrite = func(f *fakePort, _ []byte) {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
		f.feed(statusReply("aa") + "\n")
	}
	reopenWith(s, next)
	lose(s)
	if _, err := exchange(t, s, "a"); err == nil || !strings.Contains(err.Error(), "device closed") {
		t.Fatalf("err = %v", err)
	}
	if !next.closed || s.Reconnects() != 0 {
		t.Errorf("closed=%t reconnects=%d", next.closed, s.Reconnects())
	}
}

// timedPort is a fakePort whose Read waits out the read timeout for input, as a
// serial port does, so that bytes arriving a moment later are seen.
type timedPort struct {
	*fakePort
	wait atomic.Int64
}

func (p *timedPort) SetReadTimeout(d time.Duration) error {
	p.wait.Store(int64(d))
	return nil
}

func (p *timedPort) Read(b []byte) (int, error) {
	for end := time.Now().Add(time.Duration(p.wait.Load())); ; time.Sleep(time.Millisecond) {
		if n, err := p.fakePort.Read(b); n > 0 || err != nil || !time.Now().Before(end) {
			return n, err
		}
	}
}

// The abandoned request was a status: its reply looks like the one being waited
// for, and the real one follows a moment later.
func TestSecondStatusReplyIsDrainedAfterReconnect(t *testing.T) {
	s := identified(t, &fakePort{onWrite: answering("aa", "first")}, 5*time.Second)
	next := &timedPort{fakePort: &fakePort{}}
	var wg sync.WaitGroup
	late := make(chan struct{})
	next.onWrite = func(f *fakePort, b []byte) {
		if !strings.Contains(string(b), `"status"`) {
			// The device answers in order: behind the status reply it still owes.
			wg.Go(func() {
				<-late
				f.feed("mine\n")
			})
			return
		}
		f.feed(statusReply("aa") + "\n")
		wg.Go(func() {
			defer close(late)
			time.Sleep(drainTimeout / 4)
			f.feed(statusReply("aa") + "\n")
		})
	}
	reopenWith(s, next)
	lose(s)
	got, err := exchange(t, s, "b")
	wg.Wait()
	if err != nil || got != "mine" {
		t.Fatalf("got %q, %v; want the request's own reply", got, err)
	}
}
