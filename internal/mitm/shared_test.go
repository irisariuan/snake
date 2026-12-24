package mitm

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"testing"

	"time"

	shared "github.com/irisariuan/snake-core/shared/mitm"

	"golang.org/x/net/dns/dnsmessage"
)

// A resolver that does not answer over UDP, or answers something else, is
// asked over TCP: "no answer" would send the site's name in clear.
func TestLookupECHOverTCP(t *testing.T) {
	want := []byte{0, 4, 1, 2, 3, 4}
	for name, udp := range map[string]func(q []byte) []byte{
		"nothing over UDP": nil,
		"another ID": func(q []byte) []byte {
			a := dnsAnswer(t, q)
			a[0]++
			return a
		},
		"cut short": func(q []byte) []byte {
			a := dnsAnswer(t, q)
			a[2] |= 2 // TC
			return a
		},
	} {
		d := DNS{Server: "resolver:53", Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "udp" && udp == nil {
				return nil, errors.New("refused")
			}
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				if network == "udp" {
					buf := make([]byte, 2048)
					n, _ := b.Read(buf)
					_, _ = b.Write(udp(buf[:n]))
					return
				}
				var l [2]byte
				_, _ = io.ReadFull(b, l[:])
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				_, _ = io.ReadFull(b, q)
				r := dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName(".")}
				r.SetParam(dnsmessage.SVCParamECH, want)
				out := dnsAnswer(t, q, dnsmessage.HTTPSResource{SVCBResource: r})
				_, _ = b.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			}()
			return a, nil
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if cfg, _, err := shared.LookupECH(ctx, d.ask, "a.example"); err != nil || !bytes.Equal(cfg, want) {
			t.Errorf("%s: %v %v", name, cfg, err)
		}
		cancel()
	}
	d := DNS{Dial: func(_ context.Context, network, _ string) (net.Conn, error) {
		return nil, errors.New(network + " refused")
	}}
	if _, _, err := shared.LookupECH(context.Background(), d.ask, "a.example"); err == nil {
		t.Errorf("neither answers: %v", err)
	}
}

// The page translates these texts by their exact words.
func TestReasonTexts(t *testing.T) {
	list, err := os.ReadFile("../../web/i18n/daemon.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range append(slices.Collect(maps.Values(reasons)), firefoxUnknown, noAuthority) {
		if !strings.Contains("\n"+string(list), "\n"+s+"\n") {
			t.Errorf("not in daemon.txt: %q", s)
		}
	}
}

func TestAuthorityTexts(t *testing.T) {
	list, err := os.ReadFile("../../web/i18n/daemon.txt")
	if err != nil {
		t.Fatal(err)
	}
	early := time.Date(2018, 5, 5, 0, 0, 0, 0, time.UTC)
	_, noClock := CreateCA(t.TempDir(), early)
	dir, other := t.TempDir(), t.TempDir()
	for _, d := range []string{dir, other} {
		if _, err := CreateCA(d, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	cert, key, _ := ReadCAFiles(dir)
	_, key2, _ := ReadCAFiles(other)
	_, damaged := ParseCA([]byte("x"), key)
	_, mismatch := ParseCA(cert, key2)
	ca, err := ParseCA(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	at := func(now time.Time) error {
		ca.Now = func() time.Time { return now }
		return ca.Usable()
	}
	for _, err := range []error{noClock, damaged, mismatch, at(early), at(time.Now().AddDate(-1, 0, 0)), at(time.Now().AddDate(11, 0, 0))} {
		if err == nil {
			t.Error("no error")
			continue
		}
		if s := strings.ReplaceAll(err.Error(), "2018-05-05", "{0}"); !strings.Contains("\n"+string(list), "\n"+s+"\n") {
			t.Errorf("not in daemon.txt: %q", s)
		}
	}
	if s := ca.Cert.Subject.CommonName; !strings.HasPrefix(s, "snake router CA ") {
		t.Errorf("name %q", s)
	}
	if mc := string(ca.MobileConfig()); !strings.Contains(mc, "<string>com.github.irisariuan.snake.ca.") || !strings.Contains(mc, "your router (snake TLS interception experiment)") {
		t.Error("the profile's texts")
	}
}
