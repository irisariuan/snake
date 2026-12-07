package dnsfwd

import (
	"bytes"
	"testing"
)

// query builds a one-question DNS query, with an OPT record advertising
// edns bytes when edns > 0.
func tquery(edns int) []byte {
	q := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	q = append(q, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 16, 0, 1)
	if edns > 0 {
		q[11] = 1
		q = append(q, 0, 0, 41, byte(edns>>8), byte(edns), 0, 0, 0, 0, 0, 0)
	}
	return q
}

func TestUDPSize(t *testing.T) {
	for edns, want := range map[int]int{0: 512, 100: 512, 1232: 1232, 4096: 4096} {
		if got := udpSize(tquery(edns)); got != want {
			t.Errorf("udpSize(edns %d) = %d, want %d", edns, got, want)
		}
	}
	if got := udpSize([]byte{1, 2, 3}); got != 512 {
		t.Errorf("short query: %d", got)
	}
	bad := tquery(1232)
	if got := udpSize(bad[:len(bad)-5]); got != 512 {
		t.Errorf("cut OPT record: %d", got)
	}
}

// An answer over the asker's UDP size goes out as header + question with
// TC set; one that fits is untouched.
func TestTruncate(t *testing.T) {
	q := tquery(0)
	resp := append([]byte(nil), q...)
	resp[2] |= 0x80
	resp[7] = 1 // one answer
	resp = append(resp, 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0x03, 0x20)
	resp = append(resp, bytes.Repeat([]byte{'x'}, 800)...)
	if got := truncate(resp, 1232); !bytes.Equal(got, resp) {
		t.Error("answer that fits was changed")
	}
	got := truncate(resp, udpSize(q))
	if len(got) != len(q) {
		t.Fatalf("truncated to %d bytes, want %d (header + question)", len(got), len(q))
	}
	if got[2]&0x02 == 0 || got[2]&0x80 == 0 {
		t.Errorf("flags %08b: want QR and TC", got[2])
	}
	if !bytes.Equal(got[:2], q[:2]) || !bytes.Equal(got[12:], q[12:]) {
		t.Error("id or question not kept")
	}
	if !bytes.Equal(got[4:12], []byte{0, 1, 0, 0, 0, 0, 0, 0}) {
		t.Errorf("counts %v", got[4:12])
	}
	if resp[2]&0x02 != 0 {
		t.Error("truncate changed its input")
	}
	// A question that does not parse: header only.
	junk := append(append([]byte(nil), resp[:12]...), bytes.Repeat([]byte{63}, 700)...)
	if got := truncate(junk, 512); len(got) != 12 || got[5] != 0 || got[2]&0x02 == 0 {
		t.Errorf("unparsable answer: %v", got)
	}
}
