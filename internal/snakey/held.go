package snakey

import (
	"context"
	"io"
	"sync"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// heldDevice lets one interface outlive the sessions that use it, so that
// the interface, and the policy routes pointing at it, stay through every
// reconnect. A single reader takes packets off the interface for as long
// as it exists. A session gets a view of it; while no view is reading,
// packets are thrown away: traffic routed into a tunnel that is down is
// dropped, as with a WireGuard interface whose server is gone, until the
// health check fails the policy over.
type heldDevice struct {
	dev  tunnel.Device
	pkts chan []byte
	pool sync.Pool
}

func hold(dev tunnel.Device) *heldDevice {
	h := &heldDevice{dev: dev, pkts: make(chan []byte, 256)}
	h.pool.New = func() any { return make([]byte, tunnel.MaxMTU+64) }
	go func() {
		defer close(h.pkts)
		for {
			buf := h.pool.Get().([]byte)
			n, err := dev.Read(buf[:cap(buf)])
			if err != nil {
				return
			}
			select {
			case h.pkts <- buf[:n]:
			default:
				h.pool.Put(buf)
			}
		}
	}()
	return h
}

// view returns the device as one session sees it. Packets that queued up
// before the session existed are discarded first. v4 and v6 say which IP
// versions the session has an address for; the other one is dropped.
func (h *heldDevice) view(ctx context.Context, v4, v6 bool) tunnel.Device {
	for {
		select {
		case p, ok := <-h.pkts:
			if ok {
				h.pool.Put(p)
				continue
			}
		default:
		}
		return &deviceView{h: h, ctx: ctx, v4: v4, v6: v6}
	}
}

type deviceView struct {
	h      *heldDevice
	ctx    context.Context
	v4, v6 bool
}

func (v *deviceView) Read(b []byte) (int, error) {
	for {
		select {
		case p, ok := <-v.h.pkts:
			if !ok {
				return 0, io.EOF
			}
			n := 0
			if len(p) > 0 && (p[0]>>4 == 4 && v.v4 || p[0]>>4 == 6 && v.v6) {
				n = copy(b, p)
			}
			v.h.pool.Put(p)
			if n > 0 {
				return n, nil
			}
		case <-v.ctx.Done():
			return 0, v.ctx.Err()
		}
	}
}

func (v *deviceView) Write(b []byte) (int, error) { return v.h.dev.Write(b) }

// Close does nothing: the interface belongs to the tunnel's runner.
func (v *deviceView) Close() error { return nil }

// newest takes every packet queued so far and returns a copy of the last
// one, or nil (snakey-protocol cmd/snakey/held.go). The older ones are
// dropped, as view would drop them: the newest is the one most likely
// still wanted (a connection attempt or a name lookup).
func (h *heldDevice) newest() []byte {
	var last []byte
	for {
		select {
		case p, ok := <-h.pkts:
			if !ok {
				return last
			}
			if len(p) > 0 && (p[0]>>4 == 4 || p[0]>>4 == 6) {
				last = append(last[:0], p...)
			}
			h.pool.Put(p[:cap(p)])
			continue
		default:
		}
		return last
	}
}

// ReadBatch waits for one packet, then takes whatever else is queued
// (snakey-protocol cmd/snakey/held.go). With it the view is a
// tunnel.BatchDevice, and Mamba moves packets in batches.
func (v *deviceView) ReadBatch(bufs [][]byte, sizes []int) (int, error) {
	n, err := v.Read(bufs[0])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	k := 1
	for k < len(bufs) {
		select {
		case p, ok := <-v.h.pkts:
			if !ok {
				return k, nil
			}
			if len(p) > 0 && (p[0]>>4 == 4 && v.v4 || p[0]>>4 == 6 && v.v6) {
				sizes[k] = copy(bufs[k], p)
				k++
			}
			v.h.pool.Put(p[:cap(p)])
		default:
			return k, nil
		}
	}
	return k, nil
}

// WriteBatch passes a batch through to the interface when it takes
// batches.
func (v *deviceView) WriteBatch(pkts [][]byte) error {
	if bd, ok := v.h.dev.(tunnel.BatchDevice); ok {
		return bd.WriteBatch(pkts)
	}
	for _, p := range pkts {
		if _, err := v.h.dev.Write(p); err != nil {
			return err
		}
	}
	return nil
}
