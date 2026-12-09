package mitm

import (
	"testing"
	"time"
)

func TestBenchRuns(t *testing.T) {
	v, err := Bench(700 * time.Millisecond)
	if err != nil || v <= 0 {
		t.Fatal(v, err)
	}
	t.Logf("%.0f MB/s", v)
}
