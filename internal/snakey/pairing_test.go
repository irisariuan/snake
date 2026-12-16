package snakey

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

func pairServer(t *testing.T) (*Waiting, string, chan pair.Device) {
	t.Helper()
	sc := testServer(t)
	sc.MambaPort = 7443
	var err error
	if sc.MambaKey, err = NewMambaKey(); err != nil {
		t.Fatal(err)
	}
	invite, err := sc.Invite("home.example.net")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan pair.Device, 1)
	w, err := WaitForDevice("127.0.0.1:0", "test", nil, func(d pair.Device) (string, string, error) {
		got <- d
		return "added-" + d.Name, invite, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Cancel)
	return w, w.ln.Addr().String(), got
}

func waitState(t *testing.T, f func() PairStatus, want string) PairStatus {
	t.Helper()
	for i := 0; i < 300; i++ {
		if st := f(); st.State == want {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("state %q never came (now %+v)", want, f())
	return PairStatus{}
}

// One router waits, another joins: same icons, and after a match on both
// the joiner has a working configuration with the keys it sent.
func TestPairRouterToRouter(t *testing.T) {
	w, addr, got := pairServer(t)
	j, err := JoinServer(context.Background(), []string{addr}, "r2", nil)
	if err != nil {
		t.Fatal(err)
	}
	st := waitState(t, w.Status, PairIcons)
	if len(st.Icons) != 7 || len(j.Status().Icons) != 7 {
		t.Fatal("no icons")
	}
	for i := range st.Icons {
		if st.Icons[i].N != j.Status().Icons[i].N || strings.Contains(st.Icons[i].SVG, "#153f35") {
			t.Fatalf("icon %d differs or keeps its fixed colour", i)
		}
	}
	if err := w.Answer(true); err != nil {
		t.Fatal(err)
	}
	conf, err := j.Answer(true)
	if err != nil {
		t.Fatal(err)
	}
	dev := <-got
	if dev.Name != "r2" || dev.Pin != conf.Pin || dev.MambaKey != conf.MambaPublic() || conf.Mamba == nil {
		t.Fatalf("sent %+v, conf pin %s mamba %s", dev, conf.Pin, conf.MambaPublic())
	}
	if _, err := Parse(conf.Text()); err != nil {
		t.Fatal(err)
	}
	if st := waitState(t, w.Status, PairDone); st.Device != "added-r2" {
		t.Fatalf("%+v", st)
	}
	if j.Status().Device != "added-r2" {
		t.Fatalf("joiner: %+v", j.Status())
	}
}

func TestPairRefusedOnEitherSide(t *testing.T) {
	for _, serverSays := range []bool{false, true} {
		w, addr, got := pairServer(t)
		j, err := JoinServer(context.Background(), []string{addr}, "r2", nil)
		if err != nil {
			t.Fatal(err)
		}
		waitState(t, w.Status, PairIcons)
		w.Answer(serverSays)
		if _, err := j.Answer(!serverSays); err == nil {
			t.Fatalf("server %v: the joiner got a configuration after a no", serverSays)
		}
		waitState(t, w.Status, PairFailed)
		select {
		case <-got:
			t.Fatal("a device was added after a no")
		default:
		}
	}
}

func TestPairWaitCancel(t *testing.T) {
	w, addr, _ := pairServer(t)
	w.Cancel()
	waitState(t, w.Status, PairCanceled)
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		// The listener may close a moment later; give it that moment.
		time.Sleep(50 * time.Millisecond)
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			t.Fatal("still listening after cancel")
		}
	}
}

func TestPairAddFails(t *testing.T) {
	w, err := WaitForDevice("127.0.0.1:0", "test", nil, func(d pair.Device) (string, string, error) {
		return "", "", errors.New("full")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Cancel()
	j, err := JoinServer(context.Background(), []string{w.ln.Addr().String()}, "r2", nil)
	if err != nil {
		t.Fatal(err)
	}
	waitState(t, w.Status, PairIcons)
	w.Answer(true)
	if _, err := j.Answer(true); err == nil || !strings.Contains(err.Error(), "full") {
		t.Fatalf("joiner: %v", err)
	}
}

func TestQRSVGAndTargets(t *testing.T) {
	svg, err := QRSVG(PairPrefix + "192.168.50.1:7445")
	if err != nil || !strings.HasPrefix(svg, "<svg") {
		t.Fatal(err)
	}
	got, err := PairTargets("snakey-pair:192.168.50.1:7445,home.example.net:7445")
	if err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
	if got, _ := PairTargets("10.0.0.1"); got[0] != "10.0.0.1:7445" {
		t.Fatal(got)
	}
}
