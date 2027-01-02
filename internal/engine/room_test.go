package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/dnsinspect"
	"github.com/irisariuan/snake/internal/system"
)

func TestSiteSet(t *testing.T) {
	for name, want := range map[string]bool{"SNK_1_d4": true, "SNK_12_x6": true, "SNK_3_h4": true, "SNK_1_n4": false, "SNK_1_d4_t": false,
		"SNK_1_xn4": false, "SNK_DOH4": false, "SNK_UP4": false, "other_d4": false, "SNK_1_": false} {
		if siteSet(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}

func TestMakeRoom(t *testing.T) {
	const set = "SNK_1_d4"
	now := time.Now()
	setup := func(started time.Duration, members ...string) (*Engine, *system.Recorder) {
		rec := &system.Recorder{Responses: map[string]string{
			"ipset list " + set: "Name: " + set + "\nMembers:\n" + strings.Join(members, "\n") + "\n",
			"ipset list -t":     fmt.Sprintf("Name: %s\nNumber of entries: %d\n\nName: SNK_2_d4\nNumber of entries: %d\n", set, nearlyFull, nearlyFull-1)}}
		e := New(DefaultPaths(t.TempDir()), rec)
		e.started = now.Add(-started)
		e.conntrackPath = filepath.Join(t.TempDir(), "conntrack")
		if err := os.WriteFile(e.conntrackPath, []byte("ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.1.9 dst=10.0.0.3 sport=5001 dport=443 src=10.0.0.3 dst=198.51.100.2 sport=443 dport=5001 [ASSURED] mark=0 use=2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		e.dns.LoadRecords([]dnsinspect.Record{
			{Set: set, Addr: "10.0.0.1", LastSeen: now.Add(-time.Hour)},
			{Set: set, Addr: "10.0.0.2", LastSeen: now.Add(-48 * time.Hour)},
			{Set: set, Addr: "10.0.0.3", LastSeen: now.Add(-90 * 24 * time.Hour)}})
		return e, rec
	}
	out := func(rec *system.Recorder) (a []string) {
		for _, l := range strings.Split(rec.Joined(), "\n") {
			if s, ok := strings.CutPrefix(l, "del "+set+" "); ok {
				a = append(a, s)
			}
		}
		return a
	}
	all := []string{"10.0.0.1 timeout 55", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.1.0.0/16"}

	// Looked up today, in use and a range stay. One without a record goes first.
	e, rec := setup(48*time.Hour, all...)
	e.keepRoom()
	if e.room.made[set].IsZero() {
		t.Error("an add that waited would make room once more")
	}
	if got := fmt.Sprint(out(rec)); got != "[10.0.0.4 10.0.0.2]" {
		t.Errorf("taken out: %s", got)
	}
	if strings.Contains(rec.Joined(), "SNK_2_d4") {
		t.Error("a set with room was looked at")
	}
	// Soon after a start, one without a record may be new.
	e, rec = setup(time.Hour, all...)
	if !e.makeRoom(set, true) || fmt.Sprint(out(rec)) != "[10.0.0.2]" {
		t.Errorf("taken out after a start: %s", out(rec))
	}
	// Nothing can go: that is not looked at again for each new site.
	e, rec = setup(48*time.Hour, "10.0.0.1", "10.0.0.3")
	if e.makeRoom(set, true) || e.makeRoom(set, true) || len(out(rec)) != 0 || strings.Count(rec.Joined(), "ipset list "+set) != 1 {
		t.Errorf("nothing to take out:\n%s", rec.Joined())
	}
	if e.makeRoom("SNK_1_f4", true) {
		t.Error("room in a set of connections")
	}

	// Added just now without a lookup, such as by the name in a connection: it stays.
	e, rec = setup(48*time.Hour, all...)
	if err := e.ipset().AddMany(set, []string{"10.0.0.4"}); err != nil {
		t.Fatal(err)
	}
	if !e.makeRoom(set, true) || fmt.Sprint(out(rec)) != "[10.0.0.2]" {
		t.Errorf("taken out after an add: %s", out(rec))
	}
	// Also when that is after the set was listed.
	gone, err := e.ipset().TakeOut(set, []string{"10.0.0.4", "10.0.0.5"}, now.Add(-staysFor), func(a []string) []string { return a })
	if err != nil || fmt.Sprint(gone) != "[10.0.0.5]" {
		t.Errorf("TakeOut: %s %v", gone, err)
	}
	// An error is not "nothing can go": soon it is tried again.
	for _, cmd := range []string{"ipset list " + set, "ipset -exist restore"} {
		e, rec = setup(48*time.Hour, all...)
		rec.Fail = map[string]bool{cmd: true}
		if e.makeRoom(set, true) {
			t.Errorf("%s failed, and there is room", cmd)
		}
		rec.Fail = nil
		if e.makeRoom(set, true) {
			t.Errorf("%s: tried again at once", cmd)
		}
		if w := time.Until(e.room.wait[set]); w > roomFailed {
			t.Errorf("%s: left alone for %s", cmd, w)
		}
		e.room.wait[set] = time.Time{}
		if !e.makeRoom(set, true) {
			t.Errorf("%s: no room afterwards", cmd)
		}
	}
	// A device's answer does not wait for what another does.
	e.room.mu.Lock()
	if e.dns.IPSet.MakeRoom(set) {
		t.Error("room while it is being made")
	}
	e.room.mu.Unlock()
	// The hourly check of a set with new addresses only leaves no pause.
	e, _ = setup(48*time.Hour, "10.0.0.1")
	e.keepRoom()
	if len(e.room.wait) != 0 {
		t.Error("a pause after the hourly check")
	}
}
