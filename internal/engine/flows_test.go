package engine

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/system"
)

func TestLiveFlows(t *testing.T) {
	s := config.DefaultSettings() // policy id at bit 22 of the mark
	table := strings.Join([]string{
		"ipv4     2 udp      17 170 src=192.168.1.5 dst=203.0.113.9 sport=5000 dport=443 src=203.0.113.9 dst=10.9.1.2 sport=443 dport=1024 [ASSURED] mark=29360128 use=2", // 7
		"ipv4     2 tcp      6 100 ESTABLISHED src=192.168.1.5 dst=203.0.113.9 sport=5001 dport=443 src=203.0.113.9 dst=10.9.1.2 sport=443 dport=5001 [ASSURED] mark=29360128 use=2",
		"ipv4     2 tcp      6 100 TIME_WAIT src=192.168.1.5 dst=203.0.113.9 sport=5002 dport=443 src=203.0.113.9 dst=10.9.1.2 sport=443 dport=5002 [ASSURED] mark=29360128 use=2",
		"ipv4     2 udp      17 170 src=192.168.1.5 dst=203.0.113.9 sport=5003 dport=443 src=203.0.113.9 dst=10.9.1.2 sport=443 dport=1024 [ASSURED] mark=0 use=2",
		"ipv4     2 udp      17 170 src=192.168.1.6 dst=203.0.113.9 sport=5004 dport=443 src=203.0.113.9 dst=10.9.1.2 sport=443 dport=1024 [ASSURED] mark=29360128 use=2",
		"ipv6     10 udp     17 170 src=fd00:0000:0000:0000:0000:0000:0000:0005 dst=2001:0db8:0000:0000:0000:0000:0000:0009 sport=5005 dport=443 src=2001:0db8:0000:0000:0000:0000:0000:0009 dst=fd00:0000:0000:0000:0000:0000:0000:0005 sport=443 dport=5005 mark=29360128 use=2",
	}, "\n")
	known := map[string]map[string]bool{
		"SNK_7_c4": {"192.168.1.5,udp:5000,203.0.113.9": true, "192.168.1.5,tcp:5001,203.0.113.9": true, "192.168.1.5,tcp:5002,203.0.113.9": true, "192.168.1.5,udp:5003,203.0.113.9": true},
		"SNK_7_c6": {"fd00::5,udp:5005,2001:db8::9": true},
	}
	want := map[string][]string{
		"SNK_7_c4": {"192.168.1.5,udp:5000,203.0.113.9", "192.168.1.5,tcp:5001,203.0.113.9"},
		"SNK_7_c6": {"fd00::5,udp:5005,2001:db8::9"},
	}
	if got := liveFlows(strings.NewReader(table), s, known); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// missingRunner answers like a router with two registered connections; each
// read of the connection table misses another one.
type missingRunner struct {
	system.Recorder
	reads int
}

func (r *missingRunner) Run(name string, args ...string) (string, error) {
	switch line := name + " " + strings.Join(args, " "); {
	case line == "ipset list -t":
		return "Name: SNK_7_c4\nType: hash:ip,port,ip\nNumber of entries: 2\n", nil
	case line == "ipset list SNK_7_c4":
		return "Name: SNK_7_c4\nMembers:\n192.168.1.5,udp:5000,203.0.113.9 timeout 60\n192.168.1.5,udp:5001,203.0.113.9 timeout 60\n", nil
	case strings.Contains(line, "conntrack -L") && strings.Contains(line, "ipv4"):
		r.reads++
		port := "5000"
		if r.reads == 2 {
			port = "5001"
		}
		return "ipv4     2 udp      17 170 src=192.168.1.5 dst=203.0.113.9 sport=" + port + " dport=443 src=203.0.113.9 dst=10.9.1.2 sport=443 dport=1024 [ASSURED] mark=29360128 use=2", nil
	}
	return r.Recorder.Run(name, args...)
}

// A read of the kernel's table can miss a live entry. The connections about
// to be forgotten are looked for twice.
func TestRememberFlowsReadsTwice(t *testing.T) {
	e, _ := routeEngine(t)
	r := &missingRunner{}
	e.R, e.conntrackPath = r, filepath.Join(t.TempDir(), "no-procfs")
	e.rememberFlows(7)
	got := r.Joined()
	for _, port := range []string{"5000", "5001"} {
		if n := strings.Count(got, "add SNK_7_c4 192.168.1.5,udp:"+port+",203.0.113.9 timeout "); n != 1 {
			t.Errorf("the connection from port %s was remembered %d times, want once:\n%s", port, n, got)
		}
	}
}
