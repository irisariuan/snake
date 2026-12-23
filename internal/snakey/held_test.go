package snakey

import (
	"context"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// pipeDev hands out the packets sent to in, and records writes.
type pipeDev struct {
	in  chan []byte
	out [][]byte
	// reads counts the calls of Read. The holder queues a packet before
	// it reads the next one, so after n packets were sent to in, reads
	// reaching n+1 says all of them are queued.
	reads atomic.Int32
}

func (d *pipeDev) Read(b []byte) (int, error) {
	d.reads.Add(1)
	p, ok := <-d.in
	if !ok {
		return 0, io.EOF
	}
	return copy(b, p), nil
}
func (d *pipeDev) Write(b []byte) (int, error) {
	d.out = append(d.out, append([]byte(nil), b...))
	return len(b), nil
}
func (d *pipeDev) Close() error { return nil }

func TestViewReadBatch(t *testing.T) {
	d := &pipeDev{in: make(chan []byte, 8)}
	h := hold(d)
	v := h.view(context.Background(), true, false)
	bd, ok := v.(tunnel.BatchDevice)
	if !ok {
		t.Fatal("the view is not a BatchDevice")
	}
	// Two IPv4 packets around an IPv6 one, which the view drops.
	d.in <- []byte{0x45, 1}
	d.in <- []byte{0x60, 2}
	d.in <- []byte{0x45, 3}
	time.Sleep(50 * time.Millisecond)
	bufs := [][]byte{make([]byte, 64), make([]byte, 64), make([]byte, 64)}
	sizes := make([]int, 3)
	n, err := bd.ReadBatch(bufs, sizes)
	if err != nil || n != 2 || bufs[0][1] != 1 || bufs[1][1] != 3 || sizes[0] != 2 || sizes[1] != 2 {
		t.Fatalf("ReadBatch: n=%d err=%v bufs=%v sizes=%v", n, err, bufs, sizes)
	}
	if err := bd.WriteBatch([][]byte{{0x45, 7}, {0x45, 8}}); err != nil || len(d.out) != 2 || d.out[1][1] != 8 {
		t.Fatalf("WriteBatch: %v %v", err, d.out)
	}
	close(d.in)
}

func TestMambaNoOffload(t *testing.T) {
	sc := testServer(t)
	sc.MambaPort = 7443
	var err error
	if sc.MambaKey, err = NewMambaKey(); err != nil {
		t.Fatal(err)
	}
	line, _ := sc.Invite("home.example.net")
	c, err := Import(line, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.Text(), "no_offload") {
		t.Fatal("offload is off in a new configuration")
	}
	c.Mamba.NoOffload = true
	c2, err := Parse(c.Text())
	if err != nil || !c2.Mamba.NoOffload {
		t.Fatalf("no_offload lost: %v", err)
	}
	c2.Transports = []string{"mamba"}
	if _, targets, err := c2.Dialer(); err != nil || len(targets) != 1 {
		t.Fatalf("build: %v %v", targets, err)
	}
}
