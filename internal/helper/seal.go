// Package helper moves the mitm experiment's work off the router: a
// second machine on the LAN (the helper) terminates and re-opens the TLS
// connections, the router only forwards them there (destination NAT) and
// takes over again when the helper stops answering.
//
// Router and helper share one secret, the pairing token. Everything they
// send each other travels over plain HTTP on the LAN, sealed with
// AES-256-GCM under a key derived from the token: the router's
// certificate authority key and the intercepted requests of the live
// viewer are in there.
package helper

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"
)

// Key is the sealing key of a pairing token.
type Key [32]byte

// KeyOf derives the sealing key from the pairing token.
func KeyOf(token string) Key { return sha256.Sum256([]byte("snake helper v1\x00" + token)) }

// maxSkew is how far the clocks of router and helper may differ. A sealed
// message older or newer than this is refused, which bounds replays. A
// Raspberry Pi has no clock battery, but it keeps time over the network.
const maxSkew = 10 * time.Minute

var errSealed = errors.New("helper: message not sealed with the pairing token, or too old (check the token and both clocks)")

func aead(k Key) cipher.AEAD {
	b, err := aes.NewCipher(k[:])
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return g
}

// Seal encrypts a message, bound to a purpose (the request path) and the
// current time.
func Seal(k Key, purpose string, plain []byte) []byte {
	return sealAt(k, purpose, plain, time.Now())
}

func sealAt(k Key, purpose string, plain []byte, now time.Time) []byte {
	g := aead(k)
	out := make([]byte, g.NonceSize(), g.NonceSize()+8+len(plain)+g.Overhead())
	if _, err := rand.Read(out); err != nil {
		panic(err)
	}
	msg := make([]byte, 8, 8+len(plain))
	binary.BigEndian.PutUint64(msg, uint64(now.Unix()))
	msg = append(msg, plain...)
	return g.Seal(out, out[:g.NonceSize()], msg, []byte(purpose))
}

// Open decrypts a message sealed for the same purpose.
func Open(k Key, purpose string, sealed []byte) ([]byte, error) {
	return openAt(k, purpose, sealed, time.Now())
}

func openAt(k Key, purpose string, sealed []byte, now time.Time) ([]byte, error) {
	g := aead(k)
	if len(sealed) < g.NonceSize()+8+g.Overhead() {
		return nil, errSealed
	}
	msg, err := g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], []byte(purpose))
	if err != nil || len(msg) < 8 {
		return nil, errSealed
	}
	at := time.Unix(int64(binary.BigEndian.Uint64(msg)), 0)
	if d := now.Sub(at); d > maxSkew || d < -maxSkew {
		return nil, errSealed
	}
	return msg[8:], nil
}
