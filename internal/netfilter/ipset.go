package netfilter

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/irisariuan/snake/internal/logx"
	"github.com/irisariuan/snake/internal/system"
)

// IPSet manages ipsets through the ipset CLI. When NL is set, adds and
// tests of plain addresses go over netlink instead (falling back to the CLI
// if the kernel rejects them).
type IPSet struct {
	R  system.Runner
	NL *NL
	// MakeRoom takes old entries out of a set that is full (see TakeOut) and
	// reports whether an add can be tried again. nil: nobody does.
	MakeRoom func(set string) bool
	Room     *Room
}

// ErrSetFull is the error of AddMany for a set that takes no new entry. Newer
// kernels (ahash_region in ip_set_hash_gen.h) give each part of a set its own
// share of the maximum, and look at the whole only when that is used up: once
// the maximum is reached, a set can be full for one address and not for
// another, and hold a little more.
var ErrSetFull = errors.New("the set is full")

// Room keeps what is added to sets from being taken out to make room.
type Room struct {
	// Covers are the sets that room is made in.
	Covers func(set string) bool
	// Keep is how long the time of an add is kept.
	Keep time.Duration

	mu sync.RWMutex // adds hold it for reading, TakeOut for writing

	amu   sync.Mutex
	added map[string]time.Time // by set and entry
	sweep int                  // at how many the old ones are dropped
}

func (r *Room) note(name string, entries []string) {
	if r.Covers == nil || !r.Covers(name) {
		return
	}
	now := time.Now()
	r.amu.Lock()
	defer r.amu.Unlock()
	if r.added == nil {
		r.added = map[string]time.Time{}
	}
	for _, e := range entries {
		r.added[name+" "+e] = now
	}
	if len(r.added) <= max(r.sweep, 4096) {
		return
	}
	left := map[string]time.Time{} // a new one: a map does not shrink
	for k, t := range r.added {
		if now.Sub(t) < r.Keep {
			left[k] = t
		}
	}
	r.added, r.sweep = left, 2*len(left)
}

// Added is when each entry was last added by AddMany (zero: not lately).
func (r *Room) Added(name string, entries []string) []time.Time {
	out := make([]time.Time, len(entries))
	r.amu.Lock()
	defer r.amu.Unlock()
	for i, e := range entries {
		out[i] = r.added[name+" "+e]
	}
	return out
}

// SetSpec describes a set to create.
type SetSpec struct {
	Name    string
	Type    string // hash:net, hash:ip
	V6      bool
	Timeout int
	MaxElem int
}

func (s SetSpec) createArgs(name string) []string {
	fam := "inet"
	if s.V6 {
		fam = "inet6"
	}
	args := []string{"create", name, s.Type, "family", fam}
	if s.MaxElem > 0 {
		args = append(args, "maxelem", strconv.Itoa(s.MaxElem))
	}
	if s.Timeout > 0 {
		args = append(args, "timeout", strconv.Itoa(s.Timeout))
	}
	return args
}

// Create is the line of "ipset restore" that makes the set.
func (s SetSpec) Create() string { return strings.Join(s.createArgs(s.Name), " ") }

// Ensure creates the set if missing. If a set with the same name but
// different parameters exists, it is recreated when unreferenced.
func (x IPSet) Ensure(s SetSpec) error {
	args := append([]string{"-exist"}, s.createArgs(s.Name)...)
	if _, err := x.R.Run("ipset", args...); err == nil {
		return nil
	}
	// Parameters changed: swap in a fresh set, keeping members where possible.
	tmp := tmpName(s.Name)
	_, _ = x.R.Run("ipset", "destroy", tmp)
	if _, err := x.R.Run("ipset", s.createArgs(tmp)...); err != nil {
		return err
	}
	if _, err := x.R.Run("ipset", "swap", tmp, s.Name); err != nil {
		_, _ = x.R.Run("ipset", "destroy", tmp)
		return fmt.Errorf("ipset %s has incompatible parameters and cannot be swapped: %w", s.Name, err)
	}
	_, _ = x.R.Run("ipset", "destroy", tmp)
	return nil
}

// TempName is the name of the scratch set used to replace set n.
func TempName(n string) string { return tmpName(n) }

// EnsureAll creates the missing sets among specs in one run of the ipset
// tool (an apply ensures some twenty sets: a process each before). If the
// batch is refused, as it is when a set exists with other parameters, each
// set is ensured by itself. It returns the errors of sets that could not
// be created.
func (x IPSet) EnsureAll(specs []SetSpec) []error {
	if len(specs) == 0 {
		return nil
	}
	var b strings.Builder
	for _, s := range specs {
		b.WriteString(strings.Join(s.createArgs(s.Name), " ") + "\n")
	}
	if _, err := x.R.RunInput(b.String(), "ipset", "-exist", "restore"); err == nil {
		return nil
	}
	var errs []error
	for _, s := range specs {
		if err := x.Ensure(s); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

func tmpName(n string) string {
	t := n + "_t"
	if len(t) > 31 {
		t = t[:31]
	}
	return t
}

// Replace atomically replaces the members of a set.
func (x IPSet) Replace(s SetSpec, members []string) error {
	if err := x.Ensure(s); err != nil {
		return err
	}
	tmp := tmpName(s.Name)
	var b strings.Builder
	b.WriteString(strings.Join(s.createArgs(tmp), " ") + "\n")
	b.WriteString("flush " + tmp + "\n")
	for _, m := range members {
		b.WriteString("add " + tmp + " " + m + "\n")
	}
	if _, err := x.R.RunInput(b.String(), "ipset", "-exist", "restore"); err != nil {
		_, _ = x.R.Run("ipset", "destroy", tmp)
		return err
	}
	if _, err := x.R.Run("ipset", "swap", tmp, s.Name); err != nil {
		_, _ = x.R.Run("ipset", "destroy", tmp)
		return err
	}
	_, err := x.R.Run("ipset", "destroy", tmp)
	return err
}

// AddMany adds entries (with -exist) in one call. In a full set old entries
// make room if they can; else the error is ErrSetFull.
func (x IPSet) AddMany(name string, entries []string) error {
	if len(entries) == 0 {
		return nil
	}
	err := x.addMany(name, entries)
	if errors.Is(err, ErrSetFull) && x.MakeRoom != nil && x.MakeRoom(name) {
		err = x.addMany(name, entries)
	}
	return err
}

// TakeOut removes entries from a set to make room. Those added since then
// stay. Meanwhile AddMany adds nothing: still is asked then which of the
// others may go, so one that somebody just asked for stays, and one asked for
// later is added again. It returns those that may have gone, also with an error.
func (x IPSet) TakeOut(name string, entries []string, since time.Time, still func([]string) []string) ([]string, error) {
	x.Room.mu.Lock()
	defer x.Room.mu.Unlock()
	var old []string
	for i, at := range x.Room.Added(name, entries) {
		if !at.After(since) {
			old = append(old, entries[i])
		}
	}
	old = still(old)
	return old, x.Del(name, old)
}

func (x IPSet) addMany(name string, entries []string) (err error) {
	if x.Room != nil {
		x.Room.mu.RLock()
		defer x.Room.mu.RUnlock()
		defer func() {
			if err == nil {
				x.Room.note(name, entries)
			}
		}()
	}
	if x.NL.Usable() {
		if ips := parseIPs(entries); ips != nil {
			err := x.NL.Add(name, ips)
			done, out, fault := addAnswer(name, err)
			noteAnswer(&x.NL.faults, fault, err, "")
			if done {
				return out
			}
		}
	}
	var b strings.Builder
	for _, e := range entries {
		b.WriteString("add " + name + " " + e + "\n")
	}
	out, err := x.R.RunInput(b.String(), "ipset", "-exist", "restore")
	if err != nil && strings.Contains(out, "Hash is full") { // lib/errcode.c of ipset
		return fmt.Errorf("ipset add %s: %w", name, ErrSetFull)
	}
	return err
}

// The kernel's answers to an add that speak of the entry itself: from
// IPSET_ERR_TYPE_SPECIFIC up, each set type has its own (ip_set.h).
// Those of the hash types (ip_set_hash.h) are a set that holds its
// maximum of entries, and an entry a hash set cannot hold, such as the
// address 0.0.0.0 that blocking resolvers answer with.
const (
	ipsetErrTypeSpecific = 4352
	ipsetErrHashFull     = ipsetErrTypeSpecific
	ipsetErrHashElem     = ipsetErrTypeSpecific + 1
)

// nlFaultLimit is how many netlink adds in a row may fail for a reason
// that is not the entry's or the set's before the ipset tool is used for
// good. One such failure can be a passing shortage (ENOMEM while a set
// grows); a kernel that does not take the request fails every time. Until
// the limit, each failed add is repeated with the tool.
const nlFaultLimit = 3

// AddFlow adds one connection to a hash:ip,port,ip set: the source
// address, the protocol ("tcp" or "udp") with the source port, and the
// destination address. It stays for the given seconds (0: the set's own
// timeout); an entry already there starts its timeout again.
// Client apps register every connection they open this way, so it goes
// over netlink when it can: no process is started.
func (x IPSet) AddFlow(name string, src netip.Addr, proto string, port int, dst netip.Addr, seconds int) error {
	var num uint8
	switch proto {
	case "tcp":
		num = 6
	case "udp":
		num = 17
	default:
		return fmt.Errorf("protocol %q: want tcp or udp", proto)
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("port %d out of range", port)
	}
	src, dst = src.Unmap(), dst.Unmap()
	if !src.IsValid() || !dst.IsValid() || src.Is4() != dst.Is4() {
		return errors.New("source and destination must be addresses of one family")
	}
	if src.Zone() != "" || dst.Zone() != "" {
		// A set entry has no zone; the ipset tool refuses such an address.
		return errors.New("source and destination must be addresses without a zone")
	}
	if x.NL.Usable() && x.NL.flowFaults.Load() < nlFaultLimit {
		err := x.NL.AddFlow(name, src, num, uint16(port), dst, seconds)
		done, out, fault := addAnswer(name, err)
		noteAnswer(&x.NL.flowFaults, fault, err, " for registered connections")
		if done {
			return out
		}
	}
	entry := fmt.Sprintf("%s,%s:%d,%s", src, proto, port, dst)
	if seconds > 0 {
		entry += " timeout " + strconv.Itoa(seconds)
	}
	_, err := x.R.RunInput("add "+name+" "+entry+"\n", "ipset", "-exist", "restore")
	return err
}

// DelFlow takes one connection out of sets it may be in (AddFlow).
func (x IPSet) DelFlow(names []string, src netip.Addr, proto string, port int, dst netip.Addr) {
	src, dst = src.Unmap(), dst.Unmap()
	num := map[string]uint8{"tcp": 6, "udp": 17}[proto]
	var b strings.Builder
	for _, n := range names {
		if x.NL.Usable() && x.NL.DelFlow(n, src, num, uint16(port), dst) == nil {
			continue
		}
		fmt.Fprintf(&b, "del %s %s,%s:%d,%s\n", n, src, proto, port, dst)
	}
	if b.Len() > 0 {
		_, _ = x.R.RunInput(b.String(), "ipset", "-exist", "restore")
	}
}

// addAnswer reads the kernel's answer to a netlink add: whether that
// settles the call (done, with the error to return), or the ipset tool has
// to be asked, and whether the failure is a fault of the netlink path
// itself. A missing set, a full set and an entry the set's type refuses
// are answers about the set or the entry: the tool would fail the same
// way, and none of them may cost a process for every further entry.
func addAnswer(name string, err error) (done bool, out error, fault bool) {
	switch en := errno(err); {
	case err == nil:
		return true, nil, false
	case en == syscall.ENOENT:
		return true, fmt.Errorf("ipset add %s: the set does not exist", name), false
	case en == ipsetErrHashFull:
		return true, fmt.Errorf("ipset add %s: %w", name, ErrSetFull), false
	case en == ipsetErrHashElem:
		return true, fmt.Errorf("ipset add %s: an entry the set cannot hold (a zero address?)", name), false
	case en >= ipsetErrTypeSpecific:
		return true, fmt.Errorf("ipset add %s: the set refuses the entry (ipset error %d)", name, int(en)), false
	}
	return false, nil, true
}

// noteAnswer counts an answer for a kind of netlink add: faults in a row
// up to nlFaultLimit, where it says once that the tool takes over. From
// there the count stays: an add that was under way and succeeds late does
// not bring netlink back.
func noteAnswer(faults *atomic.Int32, fault bool, err error, kind string) {
	if fault {
		if faults.Add(1) == nlFaultLimit {
			logx.Warnf("ipset netlink disabled%s, using the ipset tool: %v", kind, err)
		}
		return
	}
	for {
		n := faults.Load()
		if n == 0 || n >= nlFaultLimit || faults.CompareAndSwap(n, 0) {
			return
		}
	}
}

// AddTimeout adds one entry with its own lifetime to a set created with
// timeouts, or changes the lifetime of one already there. 0 seconds: the
// entry does not expire.
func (x IPSet) AddTimeout(name, entry string, seconds int) error {
	_, err := x.R.Run("ipset", "-exist", "add", name, entry, "timeout", strconv.Itoa(seconds))
	return err
}

// Refresh adds networks to a set with a timeout, or starts the timeout of
// those already in it again. It runs every few seconds (the SNI proxy's
// heartbeat), so it goes over netlink when it can: no process is started.
func (x IPSet) Refresh(name string, cidrs []string) error {
	if x.NL.Usable() {
		nets := make([]*net.IPNet, 0, len(cidrs))
		for _, c := range cidrs {
			_, nw, err := net.ParseCIDR(c)
			if err != nil {
				return err
			}
			nets = append(nets, nw)
		}
		if x.NL.AddNets(name, nets) == nil {
			return nil
		}
	}
	var b strings.Builder
	for _, c := range cidrs {
		b.WriteString("add " + name + " " + c + "\n")
	}
	_, err := x.R.RunInput(b.String(), "ipset", "-exist", "restore")
	return err
}

// Del removes entries (missing ones are ignored) in one call.
func (x IPSet) Del(name string, entries []string) error {
	if len(entries) == 0 {
		return nil
	}
	var b strings.Builder
	for _, e := range entries {
		b.WriteString("del " + name + " " + e + "\n")
	}
	_, err := x.R.RunInput(b.String(), "ipset", "-exist", "restore")
	return err
}

// Flush empties a set.
func (x IPSet) Flush(name string) error {
	_, err := x.R.Run("ipset", "flush", name)
	return err
}

// Test reports whether ip is in the set.
func (x IPSet) Test(name, ip string) bool {
	if x.NL.Usable() {
		if a := net.ParseIP(ip); a != nil {
			if in, err := x.NL.Test(name, a); err == nil {
				return in
			}
		}
	}
	_, err := x.R.Run("ipset", "test", name, ip)
	return err == nil
}

// TestFlow is Test for a set of connections. It starts a program.
func (x IPSet) TestFlow(name string, src netip.Addr, proto string, port int, dst netip.Addr) bool {
	_, err := x.R.Run("ipset", "test", name, fmt.Sprintf("%s,%s:%d,%s", src, proto, port, dst))
	return err == nil
}

// In is Test for who must not take a failed test for a no.
func (x IPSet) In(name, ip string) (bool, error) {
	if x.NL.Usable() {
		if a := net.ParseIP(ip); a != nil {
			if in, err := x.NL.Test(name, a); err == nil {
				return in, nil
			}
		}
	}
	out, err := x.R.Run("ipset", "test", name, ip)
	if err != nil && strings.Contains(out, "is NOT in set") {
		return false, nil
	}
	return err == nil, err
}

// Names lists sets with the snake prefix.
func (x IPSet) Names() []string {
	out, err := x.R.Run("ipset", "list", "-n")
	if err != nil {
		return nil
	}
	var names []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, SetPrefix) {
			names = append(names, l)
		}
	}
	return names
}

// Count returns the number of entries in a set (-1 if missing).
func (x IPSet) Count(name string) int {
	out, err := x.R.Run("ipset", "list", name, "-t")
	if err != nil {
		return -1
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "Number of entries:") {
			n, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(l, "Number of entries:")))
			return n
		}
	}
	return 0
}

// Counts returns the number of entries of every snake set, from one
// listing of all sets (the status page needs a dozen sets per policy: a
// process each was most of its cost). A set that is missing is not in the
// result; nil if the sets cannot be listed.
func (x IPSet) Counts() map[string]int {
	out, err := x.R.Run("ipset", "list", "-t")
	if err != nil {
		return nil
	}
	counts := map[string]int{}
	name := ""
	for _, l := range strings.Split(out, "\n") {
		if n, ok := strings.CutPrefix(l, "Name:"); ok {
			name = strings.TrimSpace(n)
			if strings.HasPrefix(name, SetPrefix) {
				counts[name] = 0
			} else {
				name = ""
			}
			continue
		}
		if n, ok := strings.CutPrefix(l, "Number of entries:"); ok && name != "" {
			counts[name], _ = strconv.Atoi(strings.TrimSpace(n))
		}
	}
	return counts
}

// Members lists up to limit members.
func (x IPSet) Members(name string, limit int) []string {
	m, _ := x.List(name, limit)
	return m
}

// List is Members for who must not take a failure for an empty set.
func (x IPSet) List(name string, limit int) ([]string, error) {
	out, err := x.R.Run("ipset", "list", name)
	if err != nil {
		return nil, err
	}
	var m []string
	in := false
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "Members:" {
			in = true
			continue
		}
		if in && l != "" {
			m = append(m, l)
			if limit > 0 && len(m) >= limit {
				break
			}
		}
	}
	return m, nil
}

// Destroy removes a set (fails silently when still referenced).
func (x IPSet) Destroy(name string) error {
	_, err := x.R.Run("ipset", "destroy", name)
	return err
}

// Save writes the named sets to path in ipset restore format.
func (x IPSet) Save(path string, names []string) error {
	var b strings.Builder
	for _, n := range names {
		out, err := x.R.Run("ipset", "save", n)
		if err != nil {
			continue
		}
		b.WriteString(out + "\n")
	}
	_, err := system.WriteIfChanged(path, []byte(b.String()), 0o600)
	return err
}

// RestoreFile loads a saved file, ignoring existing entries.
func (x IPSet) RestoreFile(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil
	}
	_, err = x.R.RunInput(string(b), "ipset", "-exist", "restore")
	return err
}

// SplitFamilies separates CIDRs/IPs into IPv4 and IPv6 lists, written so that
// a hash:net set takes them: it refuses a prefix of length 0, which becomes
// its two halves, and an IPv4 address in IPv6 form.
func SplitFamilies(entries []string) (v4, v6 []string) {
	for _, e := range entries {
		ipStr, bits, hasBits := strings.Cut(e, "/")
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil && strings.Contains(ipStr, ":") {
			n, err := strconv.Atoi(bits)
			if !hasBits {
				e = ip4.String()
			} else if err != nil || n < 96 {
				continue // not only IPv4 addresses, and no real network
			} else {
				bits = strconv.Itoa(n - 96)
				e = ip4.String() + "/" + bits
			}
		}
		switch {
		case ip.To4() != nil && hasBits && bits == "0":
			v4 = append(v4, "0.0.0.0/1", "128.0.0.0/1")
		case ip.To4() != nil:
			v4 = append(v4, e)
		case hasBits && bits == "0":
			v6 = append(v6, "::/1", "8000::/1")
		default:
			v6 = append(v6, e)
		}
	}
	return
}
