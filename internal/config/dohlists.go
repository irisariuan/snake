package config

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/irisariuan/snake-core/shared/dnslists"
)

// The DoH block lists (Settings.DoHDomains, DoHAddresses, CanaryDomains)
// start as the presets below and are edited in Settings → DNS. One entry
// per line; a line starting with # is a comment or a switched-off entry,
// so a preset can be turned off without losing it.

// The presets are shared with the apps (snake-core shared/dnslists).
var (
	// DefaultDoHDomains are well-known DNS-over-HTTPS hostnames. When DoH
	// is blocked for the whole LAN, dnsmasq answers them with NXDOMAIN.
	DefaultDoHDomains = dnslists.DoHDomains
	// DefaultDoHAddresses are resolver addresses that answer DoH directly
	// by IP. Connections to them on port 443 are rejected for devices with
	// DoH blocked.
	DefaultDoHAddresses = dnslists.DoHAddresses
	// DefaultCanaryDomains make browsers and operating systems turn off
	// their built-in encrypted DNS or relays when answered with NXDOMAIN.
	DefaultCanaryDomains = dnslists.CanaryDomains
)

// Active returns the entries of a block list that are in force: comment
// and switched-off (#) lines are left out.
func Active(list []string) []string { return dnslists.Active(list) }

var hostRe = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// normalizeHostList cleans a hostname block list, keeping comments.
func normalizeHostList(in []string) []string {
	return dedupKeepComments(mapStr(in, func(s string) string {
		if s = strings.TrimSpace(s); strings.HasPrefix(s, "#") {
			return s
		}
		return NormalizeDomain(s)
	}))
}

// normalizeAddrList cleans an address block list, keeping comments.
func normalizeAddrList(in []string) []string {
	return dedupKeepComments(mapStr(in, func(s string) string {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "#") {
			return s
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.Masked().String()
		}
		if a, err := netip.ParseAddr(s); err == nil {
			return a.String()
		}
		return s
	}))
}

func validateHostList(name string, list []string, add func(string, ...any)) {
	for _, h := range Active(list) {
		if len(h) > 253 || !hostRe.MatchString(h) {
			add("%s: %q is not a hostname", name, h)
		}
	}
}

func validateAddrList(name string, list []string, add func(string, ...any)) {
	for _, a := range Active(list) {
		if _, err := netip.ParsePrefix(a); err == nil {
			continue
		}
		if ip, err := netip.ParseAddr(a); err == nil && ip.Zone() == "" {
			continue
		}
		add("%s: %q is not an IP address or CIDR", name, a)
	}
}

// DoHPresets are the default block lists, for "restore defaults".
type DoHPresets struct {
	DoHDomains    []string `json:"doh_domains"`
	DoHAddresses  []string `json:"doh_addresses"`
	CanaryDomains []string `json:"canary_domains"`
}

// DefaultDoHPresets returns copies of the default block lists.
func DefaultDoHPresets() DoHPresets {
	cp := func(s []string) []string { return append([]string(nil), s...) }
	return DoHPresets{cp(DefaultDoHDomains), cp(DefaultDoHAddresses), cp(DefaultCanaryDomains)}
}
