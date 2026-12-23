package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/follow"

	"github.com/irisariuan/snake/internal/config"
	"github.com/irisariuan/snake/internal/sniproxy"
	"github.com/irisariuan/snake/internal/system"
)

// Devices that follow the router's policies (package follow has the
// messages). A device asks at follow.Path, which needs no token: the first
// time it is put on a short list for the router's owner, who allows or
// refuses it on the router's page. An allowed device may ask at any time,
// also from outside through a tunnel that ends here, and gets the policies
// that apply to it. Only one the owner ticked may change them.

// follower is a device that is allowed.
type follower struct {
	Device  string    `json:"device"` // its public key
	Name    string    `json:"name"`
	MayEdit bool      `json:"may_edit,omitempty"`
	Added   time.Time `json:"added,omitzero"`
	// MAC and IP are the device's on the LAN when it was last seen there:
	// what policies for certain devices go by, also while it asks from
	// outside. A change of them is written with the next one that has to
	// be, or after followWrite: flash wears.
	MAC       string    `json:"mac,omitempty"`
	IP        string    `json:"ip,omitempty"`
	seq       int64     // of its last request in this session
	wrote     time.Time // its address
	unwritten bool
}

// asker is a device that waits for the owner.
type asker struct {
	Device string `json:"device"`
	Name   string `json:"name"`
	IP     string `json:"ip"`
	mac    string
	seq    int64
	seen   time.Time
}

// left keeps the number of the last request of a device that leaves a list.
// Too many of them, and a new session begins instead. f.mu is held.
func (f *followers) left(device string, seq int64) {
	if len(f.gone) >= goneMax {
		f.newSession()
		return
	}
	if f.gone == nil {
		f.gone = map[string]int64{}
	}
	f.gone[device] = seq
}

func (f *followers) newSession() { f.session, f.gone = rand.Text(), nil }

// host is the device on the network by its MAC address, else by its address
// (an IPv6 one's network: a device has as many of those as it likes).
func (a asker) host() string {
	if a.mac != "" {
		return a.mac
	}
	if ip, _ := netip.ParseAddr(a.IP); ip.Is6() {
		n, _ := ip.Prefix(64)
		return n.String()
	}
	return a.IP
}

const (
	askersMax    = 8                // devices that wait at once
	askerKeep    = 2 * time.Minute  // how long one is shown after it last asked
	refusedMax   = 64               // refused devices remembered
	goneMax      = 256              // devices that left, see followers.gone
	followersMax = 64               // devices that are allowed
	followSmall  = 64 << 10         // a request without a large change
	followRetry  = 30 * time.Second // before an unreadable file is tried again
	followWrite  = 10 * time.Minute // between two writes of a device's address
	followRead   = 15 * time.Second // for a request to come in
)

type followers struct {
	mu      sync.Mutex
	loaded  bool
	tried   time.Time
	err     error
	list    []follower
	askers  []asker
	refused []string
	// session is new with every start and every device that is allowed, so
	// nothing somebody recorded before counts afterwards.
	session string
	// gone has the number of the last request of devices that are on no
	// list any more, in this session.
	gone  map[string]int64
	turns map[string]follow.Turn // by device: the change it may make next
	seen  map[string]time.Time
	revs  map[string]followRev // by device
	large sync.Mutex           // held while a large request is read
}

// followRev is the Rev of what a device got, kept while that is the same.
type followRev struct {
	of   *follow.Policies
	edit bool
	rev  string
}

// policies makes the device's answer from what the engine has for it.
func (f *followers) policies(device string, of *follow.Policies, edit bool, key ed25519.PrivateKey) (follow.Policies, string) {
	p := *of
	p.MayEdit = edit
	f.mu.Lock()
	r := f.revs[device]
	f.mu.Unlock()
	if r.of != of || r.edit != edit {
		r = followRev{of, edit, p.Rev(key)}
		f.mu.Lock()
		if f.revs == nil {
			f.revs = map[string]followRev{}
		}
		f.revs[device] = r
		f.mu.Unlock()
	}
	return p, r.rev
}

var errManyAsk = errors.New("too many devices ask the router at once: try again in a few minutes")

var readFollowers = os.ReadFile // tests replace it

// load reads the file once. One that cannot be read stays as it is, and is
// tried again later. f.mu is held.
func (f *followers) load(path string) error {
	if f.loaded || path == "" {
		f.loaded = true
		return nil
	}
	if f.err != nil && time.Since(f.tried) < followRetry {
		return f.err
	}
	f.tried = time.Now()
	b, err := readFollowers(path)
	if err == nil {
		err = json.Unmarshal(b, &f.list)
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	f.err, f.loaded = err, err == nil
	return err
}

// save writes list and makes it the current one. f.mu is held.
func (f *followers) save(path string, list []follower) error {
	if path != "" {
		b, err := json.MarshalIndent(list, "", " ")
		if err != nil {
			return err
		}
		if err := system.WriteFile(path, append(b, '\n'), 0o600); err != nil {
			return err
		}
	}
	f.list = list
	return nil
}

func (f *followers) find(device string) int {
	return slices.IndexFunc(f.list, func(x follower) bool { return x.Device == device })
}

// neighborMAC is the MAC address of an address on the LAN; tests replace it.
var neighborMAC = sniproxy.MAC

// state says what a device that asks gets, and keeps what is known of it.
// With follow.Again comes what the device should ask with. f.mu is not held.
func (f *followers) state(path string, r follow.Request, ip netip.Addr, now time.Time) (string, follower, follow.Memory, error) {
	mac, _ := config.NormalizeMAC(neighborMAC(ip))
	f.mu.Lock()
	defer f.mu.Unlock()
	none := follow.Memory{}
	if err := f.load(path); err != nil {
		return "", follower{}, none, err
	}
	if slices.Contains(f.refused, r.Device) {
		return follow.Refused, follower{}, none, nil
	}
	i, last := f.find(r.Device), int64(0)
	if i >= 0 {
		last = f.list[i].seq
	} else if k := slices.IndexFunc(f.askers, func(a asker) bool { return a.Device == r.Device }); k >= 0 {
		last = f.askers[k].seq
	} else {
		last = f.gone[r.Device]
	}
	if f.session == "" {
		f.newSession()
	}
	// Somebody may have recorded this request. Taken again, it would give
	// the device the address of whoever sent it.
	if r.Session != f.session || r.Seq <= last {
		return follow.Again, follower{}, follow.Memory{Session: f.session, Seq: last}, nil
	}
	if i >= 0 {
		// It keeps the name it was allowed by: another one could be that of
		// a device the owner trusts more.
		f.list[i].seq = r.Seq
		d := f.list[i]
		if mac != "" || d.MAC == "" {
			// Not to and fro between its IPv4 and IPv6 addresses.
			if was, _ := netip.ParseAddr(d.IP); ip.Is4() || !was.Is4() || d.MAC != mac {
				d.IP = ip.String()
			}
			d.MAC = mac
		}
		moved := d.unwritten || d.MAC != f.list[i].MAC || d.IP != f.list[i].IP
		d.unwritten = moved
		if moved && now.Sub(d.wrote) >= followWrite {
			d.wrote, d.unwritten = now, false
			list := slices.Clone(f.list)
			list[i] = d
			if err := f.save(path, list); err != nil {
				return "", follower{}, none, err
			}
		}
		f.list[i] = d
		if f.seen == nil {
			f.seen = map[string]time.Time{}
		}
		f.seen[d.Device] = now
		return follow.OK, d, none, nil
	}
	// One for each device on the network: nobody fills the list with made-up
	// ones, or takes the place of one that asks.
	a := asker{Device: r.Device, Name: r.Name, IP: ip.String(), mac: mac, seq: r.Seq, seen: now}
	f.askers = slices.DeleteFunc(f.askers, func(x asker) bool {
		if x.Device == a.Device {
			return true
		}
		if x.host() != a.host() && now.Sub(x.seen) <= askerKeep {
			return false
		}
		f.left(x.Device, x.seq)
		return true
	})
	if len(f.askers) >= askersMax {
		return "", follower{}, none, errManyAsk
	}
	f.askers = append(f.askers, a)
	return follow.Waiting, follower{}, none, nil
}

// takeTurn gives the key for the change a device makes now, which is then
// used up; nextTurn the one for its next change, the same until it is used.
func (f *followers) takeTurn(device string) follow.Turn {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.turns[device]
	delete(f.turns, device)
	return t
}

func (f *followers) nextTurn(device string) (follow.Turn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.find(device); i < 0 || !f.list[i].MayEdit {
		return follow.Turn{}, nil
	}
	t, ok := f.turns[device]
	if !ok {
		var err error
		if t, err = follow.NewTurn(); err != nil {
			return t, err
		}
		if f.turns == nil {
			f.turns = map[string]follow.Turn{}
		}
		f.turns[device] = t
	}
	return t, nil
}

// readFollow reads a request. Large ones hold a policy's rules and are read
// one at a time, and only once a device may send any.
func (s *Server) readFollow(w http.ResponseWriter, r *http.Request) (q follow.Request, err error) {
	if r.ContentLength < 0 || r.ContentLength > followSmall {
		s.followers.mu.Lock()
		some := slices.ContainsFunc(s.followers.list, func(f follower) bool { return f.MayEdit })
		s.followers.mu.Unlock()
		if !some {
			return q, errors.New("the request is too large")
		}
		if !s.followers.large.TryLock() {
			return q, errors.New("the router is reading another device's change: try again")
		}
		defer s.followers.large.Unlock()
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, follow.MaxRequest))
	if err == nil {
		_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
		err = json.Unmarshal(b, &q)
	}
	return q, err
}

func (s *Server) followRoutes(mux *http.ServeMux) {
	f := &s.followers
	mux.HandleFunc("POST "+follow.Path, func(w http.ResponseWriter, r *http.Request) {
		// Also for a request that is refused unread: the server reads what
		// is left of it before it answers.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(followRead))
		if r.Header.Get("X-Snake-Client") == "" || !hostIsIP(r.Host) {
			writeErr(w, 403, errors.New("only for the snake app, which asks the router by its IP address"))
			return
		}
		key := s.clientKey()
		if key == nil {
			writeErr(w, 503, errors.New("no client key"))
			return
		}
		q, err := s.readFollow(w, r)
		router := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
		if err == nil {
			err = q.Verify(router)
		}
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		from, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			writeErr(w, 403, errors.New("only for devices on the network"))
			return
		}
		state, d, mem, err := f.state(s.FollowersPath, q, from.Addr().Unmap().WithZone(""), time.Now())
		if err != nil {
			writeErr(w, 503, err)
			return
		}
		if state == follow.Again {
			writeJSON(w, follow.SayAgain(mem, q, key))
			return
		}
		if state != follow.OK {
			writeJSON(w, follow.Say(state, q, key))
			return
		}
		ip, _ := netip.ParseAddr(d.IP)
		var a follow.Answer
		if q.Edit != "" {
			if err := s.followEdit(q, router, d, ip); err != nil {
				a.Problem = err.Error()
			}
		}
		turn, err := f.nextTurn(d.Device)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		a.Turn = turn.Public()
		var pols follow.Policies
		if pols, a.Rev = f.policies(d.Device, s.E.FollowPolicies(d.MAC, ip), a.Turn != "", key); a.Rev != q.Rev {
			a.Policies = &pols
		}
		rep, err := a.Reply(q, key)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, rep)
	})
	mux.HandleFunc("GET /api/followers", func(w http.ResponseWriter, r *http.Request) {
		v, err := f.view(s.FollowersPath, time.Now())
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, v)
	})
	// {"device","do"}: allow (a device that waits), refuse, remove, edit
	// (it may change the policies) or read (it may not).
	mux.HandleFunc("POST /api/followers", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Device string `json:"device"`
			Do     string `json:"do"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&q); err != nil {
			writeErr(w, 400, err)
			return
		}
		if err := f.decide(s.FollowersPath, q.Device, q.Do, time.Now()); err != nil {
			writeErr(w, 400, err)
			return
		}
		v, err := f.view(s.FollowersPath, time.Now())
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, v)
	})
}

func (s *Server) followEdit(q follow.Request, router string, d follower, ip netip.Addr) error {
	if !d.MayEdit {
		return errors.New("this device may not change the router's policies")
	}
	ed, err := s.followers.takeTurn(d.Device).Open(q, router)
	if err != nil {
		return errors.New("the router did not expect this change: try again")
	}
	return s.E.EditFollowed(ed, d.MAC, ip, d.Name, func(p config.Policy) error {
		return legacyRoutes(&config.Config{Policies: []config.Policy{p}})
	})
}

// followersView is what the router's page shows.
type followersView struct {
	Followers []followerView `json:"followers"`
	Waiting   []askerView    `json:"waiting"`
}

type followerView struct {
	Device  string `json:"device"`
	Name    string `json:"name"`
	Code    string `json:"code"`
	MayEdit bool   `json:"may_edit"`
	Seen    string `json:"seen,omitempty"` // RFC 3339, since the daemon started
}

type askerView struct {
	Device string `json:"device"`
	Name   string `json:"name"`
	Code   string `json:"code"`
	IP     string `json:"ip"`
}

func (f *followers) view(path string, now time.Time) (followersView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := followersView{Followers: []followerView{}, Waiting: []askerView{}}
	if err := f.load(path); err != nil {
		return v, err
	}
	for _, d := range f.list {
		x := followerView{Device: d.Device, Name: d.Name, Code: follow.Code(d.Device), MayEdit: d.MayEdit}
		if t, ok := f.seen[d.Device]; ok {
			x.Seen = t.UTC().Format(time.RFC3339)
		}
		v.Followers = append(v.Followers, x)
	}
	for _, a := range f.askers {
		if now.Sub(a.seen) <= askerKeep {
			v.Waiting = append(v.Waiting, askerView{Device: a.Device, Name: a.Name, Code: follow.Code(a.Device), IP: a.IP})
		}
	}
	return v, nil
}

func (f *followers) decide(path, device, do string, now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.load(path); err != nil {
		return err
	}
	list := slices.Clone(f.list)
	i := f.find(device)
	gone := func() {
		f.askers = slices.DeleteFunc(f.askers, func(a asker) bool { return a.Device == device })
	}
	refuse := func() {
		gone()
		if !slices.Contains(f.refused, device) {
			f.refused = append(f.refused, device)
		}
		if len(f.refused) > refusedMax {
			f.refused = f.refused[1:]
		}
	}
	switch do {
	case "allow":
		k := slices.IndexFunc(f.askers, func(a asker) bool { return a.Device == device })
		if i >= 0 {
			return nil
		}
		if k < 0 {
			return errors.New("the device does not ask any more: start again on the device")
		}
		if len(list) >= followersMax {
			return errors.New("too many devices follow this router: remove one first")
		}
		a := f.askers[k]
		if err := f.save(path, append(list, follower{Device: a.Device, Name: a.Name, Added: now.UTC().Truncate(time.Second), MAC: a.mac, IP: a.IP})); err != nil {
			return err
		}
		f.newSession()
		gone()
		return nil
	case "refuse":
		refuse()
		return nil
	case "remove":
		if i < 0 {
			return nil
		}
		seq := list[i].seq
		if err := f.save(path, slices.Delete(list, i, i+1)); err != nil {
			return err
		}
		delete(f.turns, device)
		delete(f.seen, device)
		delete(f.revs, device)
		f.left(device, seq)
		refuse()
		return nil
	case "edit", "read":
		if i < 0 {
			return errors.New("the device is not on the list any more")
		}
		list[i].MayEdit = do == "edit"
		if err := f.save(path, list); err != nil {
			return err
		}
		delete(f.turns, device)
		return nil
	}
	return errors.New("do: want allow, refuse, remove, edit or read, not " + strings.ToValidUTF8(do, ""))
}
