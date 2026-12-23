// Package testport finds TCP ports for tests of code that must be told
// which port to listen on. Where port 0 works, use that instead.
package testport

import (
	"math/rand/v2"
	"net"
	"strconv"
	"testing"
)

// The range ports are picked from. It is below the ports that systems give
// out by themselves (from 32768 on Linux, from 49152 on macOS and
// Windows), so neither an outgoing connection nor another test's port 0
// can take a port between Free and the test's use of it.
const (
	first = 20000
	last  = 32767
)

// Free returns the first of n free TCP ports in a row.
func Free(t testing.TB, n int) int {
	t.Helper()
	for i := 0; i < 100; i++ {
		port := first + rand.IntN(last-first-n+2)
		if free(port, n) {
			return port
		}
	}
	t.Fatalf("no %d free ports in a row", n)
	return 0
}

func free(port, n int) bool {
	for p := port; p < port+n; p++ {
		l, err := net.Listen("tcp", ":"+strconv.Itoa(p))
		if err != nil {
			return false
		}
		_ = l.Close()
	}
	return true
}
