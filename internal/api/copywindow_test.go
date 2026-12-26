package api

import (
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCopyWindowTries(t *testing.T) {
	now := time.Now()
	var c copyWindow
	if no := c.enter(now, nil, ""); no == nil || no.Error != copyClosed {
		t.Fatalf("closed: %+v", no)
	}
	c.open(now, 10*time.Minute)
	right := slices.Clone(c.icons)
	wrong := slices.Clone(right)
	wrong[3] = (wrong[3] + 1) % 64
	for i := 1; i < copyTries; i++ {
		if no := c.enter(now, wrong, "a"); no == nil || no.Error != copyWrong || no.Icons != copyIcons {
			t.Fatalf("wrong try %d: %+v", i, no)
		}
	}
	if no := c.enter(now, wrong, "a"); no == nil || no.Error != copyWrongEnd || no.Icons != 0 {
		t.Fatalf("last wrong try: %+v", no)
	}
	if no := c.enter(now, right, "a"); no == nil || no.Error != copyClosed {
		t.Fatalf("the right icons after too many wrong ones: %+v", no)
	}
	if v := c.view(now); v.Open || v.Ended != "wrong" || v.Icons != nil {
		t.Fatalf("view: %+v", v)
	}
	// A new window counts from zero.
	c.open(now, 10*time.Minute)
	c.enter(now, append(slices.Clone(c.icons[:3]), (c.icons[3]+1)%64), "a")
	if no := c.enter(now, slices.Clone(c.icons), "a"); no != nil {
		t.Fatalf("right after one wrong: %+v", no)
	}
	// Good for one device, which may ask again if the answer got lost.
	used := slices.Clone(c.icons)
	if no := c.enter(now.Add(time.Second), used, "b"); no == nil || no.Error != copyClosed {
		t.Fatalf("another device with the same icons: %+v", no)
	}
	if no := c.enter(now.Add(copyAgain-time.Second), used, "a"); no != nil {
		t.Fatalf("the same device again: %+v", no)
	}
	if no := c.enter(now.Add(copyAgain), used, "a"); no == nil || no.Error != copyClosed {
		t.Fatalf("the same device too late: %+v", no)
	}
	if v := c.view(now); v.Ended != "copied" || v.From != "a" || v.Icons != nil {
		t.Fatalf("view after a copy: %+v", v)
	}
	if v := c.view(now.Add(copyTold)); v.Ended != "" {
		t.Fatalf("view long after a copy: %+v", v)
	}
	// Time ends it.
	c.open(now, 10*time.Minute)
	if no := c.enter(now.Add(10*time.Minute), slices.Clone(c.icons), "a"); no == nil || no.Error != copyClosed {
		t.Fatalf("after ten minutes: %+v", no)
	}
	if v := c.view(now.Add(10 * time.Minute)); v.Open || v.Icons != nil {
		t.Fatalf("view after ten minutes: %+v", v)
	}
}

// Many requests at once get no more tries, and no more than one copy.
func TestCopyWindowAtOnce(t *testing.T) {
	now := time.Now()
	var c copyWindow
	c.open(now, time.Minute)
	right := slices.Clone(c.icons)
	var got, wrong atomic.Int32
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			if c.enter(now, right, strconv.Itoa(i)) == nil {
				got.Add(1)
			}
		})
	}
	wg.Wait()
	if got.Load() != 1 {
		t.Errorf("%d devices copied with the same icons", got.Load())
	}
	c.open(now, time.Minute)
	bad := slices.Clone(c.icons)
	bad[0] = (bad[0] + 1) % 64
	for range 50 {
		wg.Go(func() {
			if no := c.enter(now, bad, "a"); no != nil && strings.HasPrefix(no.Error, "those are not") {
				wrong.Add(1)
			}
		})
	}
	wg.Wait()
	if wrong.Load() != copyTries {
		t.Errorf("%d tries, want %d", wrong.Load(), copyTries)
	}
}
