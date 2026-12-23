package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/irisariuan/snake/internal/snakey"
)

// Copying the policies to a device. The owner presses "Let a device copy"
// on the web page, which shows four icons for ten minutes; the person
// enters them in the snake app on the device, and the app sends them with
// its request. The right ones give that one device the policies and close
// the window. After copyTries wrong ones it closes too, and the next press
// shows other icons. Four of 64 icons are about 16.7 million combinations,
// so guessing succeeds about twice in ten million windows.
//
// The icons say that the person at the device sees the router's page. They
// are no encryption: like the policies in the answer, they cross the home
// network as they are, and they are of no use once the window closed.
const (
	copyIcons = 4
	copyTries = 3
	// copyAgain is how long the device that just copied may ask again
	// with its icons, in case the answer got lost on the way.
	copyAgain = 30 * time.Second
	// copyTold is how long the page says how the last window ended.
	copyTold = 10 * time.Minute
)

// copyClosed is what a device is told while copying is closed; the app
// shows it to the person as it is.
const copyClosed = "copying is closed on the router: on the router's snake page, open Policies, press \"Let a device copy\" and try again within 10 minutes"

// copyEnter is what a device is told that asks without icons while copying
// is open. An app that knows icons goes by CopyRefusal.Icons; an older one
// shows these words.
const copyEnter = "the router shows four icons: enter them in the snake app. If the app does not ask for them, update it"

// copyWrong is what a device is told that sent wrong icons, while tries
// are left.
const copyWrong = "those are not the icons the router shows: check them and their order, and enter them again"

// copyWrongEnd is the same with the last try.
const copyWrongEnd = "those are not the icons the router shows, and copying is now closed: press \"Let a device copy\" on the router's snake page again for new icons"

// CopyRefusal is a refused request for the policies. Icons is how many
// icons to enter, when that is what is missing.
type CopyRefusal struct {
	Error string `json:"error"`
	Icons int    `json:"icons,omitempty"`
}

// CopyWindow is the answer to /api/copy-window, for the web page only.
type CopyWindow struct {
	Open  bool          `json:"open"`
	Until string        `json:"until,omitempty"` // RFC 3339, while open
	Icons []snakey.Icon `json:"icons,omitempty"` // to enter on the device, while open
	// Ended says why the last window closed: "copied" (a device at From
	// has the policies) or "wrong" (too many wrong icons).
	Ended string `json:"ended,omitempty"`
	From  string `json:"from,omitempty"`
}

// copyWindow is the state of copying. The zero value is closed.
type copyWindow struct {
	mu    sync.Mutex
	until time.Time
	icons []int
	wrong int
	ended string
	from  string
	at    time.Time // when it ended
}

func (c *copyWindow) openLocked(now time.Time) bool { return now.Before(c.until) }

// open opens the window with new icons.
func (c *copyWindow) open(now time.Time, d time.Duration) {
	b := make([]byte, copyIcons)
	rand.Read(b) // never fails (crypto/rand)
	icons := make([]int, copyIcons)
	for i, v := range b {
		icons[i] = int(v % 64) // 256 is a multiple of 64: no icon is likelier
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.until, c.icons, c.wrong, c.ended, c.from = now.Add(d), icons, 0, "", ""
}

// close closes the window because the owner said so.
func (c *copyWindow) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.until, c.icons, c.ended, c.from = time.Time{}, nil, "", ""
}

// refusal is what a device is told that sent no icons.
func (c *copyWindow) refusal(now time.Time) CopyRefusal {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.openLocked(now) {
		return CopyRefusal{Error: copyClosed}
	}
	return CopyRefusal{Error: copyEnter, Icons: copyIcons}
}

// enter checks the icons a device sent. The right ones close the window:
// they are good for one device. Not nil: refused.
func (c *copyWindow) enter(now time.Time, icons []int, from string) *CopyRefusal {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.openLocked(now) {
		if c.ended == "copied" && from == c.from && now.Sub(c.at) < copyAgain && slices.Equal(icons, c.icons) {
			return nil
		}
		return &CopyRefusal{Error: copyClosed}
	}
	if slices.Equal(icons, c.icons) {
		c.until, c.ended, c.from, c.at = time.Time{}, "copied", from, now
		return nil
	}
	if c.wrong++; c.wrong >= copyTries {
		c.until, c.icons, c.ended, c.from, c.at = time.Time{}, nil, "wrong", "", now
		return &CopyRefusal{Error: copyWrongEnd}
	}
	return &CopyRefusal{Error: copyWrong, Icons: copyIcons}
}

func (c *copyWindow) view(now time.Time) CopyWindow {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.openLocked(now) {
		if now.Sub(c.at) >= copyTold {
			return CopyWindow{}
		}
		return CopyWindow{Ended: c.ended, From: c.from}
	}
	w := CopyWindow{Open: true, Until: c.until.UTC().Format(time.RFC3339)}
	all := snakey.AllIcons()
	for _, n := range c.icons {
		w.Icons = append(w.Icons, all[n])
	}
	return w
}

func refuseCopy(w http.ResponseWriter, r CopyRefusal) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(403)
	json.NewEncoder(w).Encode(r)
}

func (s *Server) copyRoutes(mux *http.ServeMux) {
	// Asked without icons: never the policies, but what is missing.
	mux.HandleFunc("GET /api/client/policies", func(w http.ResponseWriter, r *http.Request) {
		if !hostIsIP(r.Host) {
			writeErr(w, 403, errors.New("ask the router by its IP address"))
			return
		}
		refuseCopy(w, s.copying.refusal(time.Now()))
	})
	mux.HandleFunc("POST /api/client/policies", func(w http.ResponseWriter, r *http.Request) {
		if !hostIsIP(r.Host) {
			writeErr(w, 403, errors.New("ask the router by its IP address"))
			return
		}
		// A web page cannot send this header to another site, so it
		// cannot use up the tries.
		if r.Header.Get("X-Snake-Client") == "" {
			writeErr(w, 403, errors.New("X-Snake-Client header missing"))
			return
		}
		var req struct {
			Nonce string `json:"nonce"`
			Icons []int  `json:"icons"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			writeErr(w, 400, err)
			return
		}
		if b, err := hex.DecodeString(req.Nonce); err != nil || len(b) < 16 || len(b) > 64 {
			writeErr(w, 400, errors.New("nonce: 16 to 64 random bytes in hex"))
			return
		}
		if len(req.Icons) != copyIcons {
			// Not a try: nobody guesses with another number of icons.
			refuseCopy(w, s.copying.refusal(time.Now()))
			return
		}
		key := s.clientKey()
		if key == nil {
			writeErr(w, 503, errors.New("no client key"))
			return
		}
		from, _, _ := net.SplitHostPort(r.RemoteAddr)
		if no := s.copying.enter(time.Now(), req.Icons, from); no != nil {
			refuseCopy(w, *no)
			return
		}
		body, _ := json.Marshal(s.E.CopyPolicies())
		writeJSON(w, Policies{
			Policies: string(body),
			Key:      base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
			Sig:      base64.StdEncoding.EncodeToString(ed25519.Sign(key, policiesMessage(req.Nonce, string(body)))),
		})
	})
	// The copy window (token needed, like every path outside
	// /api/client/): GET tells whether copying is open, until when and
	// with which icons; POST {"minutes": 1-60} opens it with new icons,
	// {"minutes": 0} closes it.
	mux.HandleFunc("GET /api/copy-window", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, s.copying.view(time.Now()))
	})
	mux.HandleFunc("POST /api/copy-window", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Minutes int `json:"minutes"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			writeErr(w, 400, err)
			return
		}
		if req.Minutes < 0 || req.Minutes > 60 {
			writeErr(w, 400, errors.New("minutes: 0 (close) to 60"))
			return
		}
		now := time.Now()
		if req.Minutes == 0 {
			s.copying.close()
		} else {
			s.copying.open(now, time.Duration(req.Minutes)*time.Minute)
		}
		writeJSON(w, s.copying.view(now))
	})
}
