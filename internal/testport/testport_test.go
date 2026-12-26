package testport

import (
	"net"
	"strconv"
	"testing"
)

func TestFree(t *testing.T) {
	for i := 0; i < 200; i++ {
		if p := Free(t, 3); p < first || p+2 > last {
			t.Fatalf("ports %d to %d are outside %d to %d", p, p+2, first, last)
		}
	}
	// A taken port is noticed, also as the last one of a row.
	p := Free(t, 2)
	l, err := net.Listen("tcp", ":"+strconv.Itoa(p+1))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if free(p, 2) || free(p+1, 1) {
		t.Error("a taken port counts as free")
	}
}
