// Package scope is the only package in Specter allowed to open network
// connections. It permits loopback targets only (localhost, *.localhost,
// 127.0.0.0/8, ::1) and rejects everything else. There is deliberately no
// way to widen the scope: no flag, config key, environment variable or
// exported setter.
package scope

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// ErrOutOfScope is returned (wrapped) for any target outside loopback.
var ErrOutOfScope = errors.New("scope: target out of scope")

func outOfScope(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrOutOfScope, fmt.Sprintf(format, args...))
}

// CheckHost reports whether host (a bare hostname or IP literal, without
// port or brackets) is in scope. Only canonical forms are accepted:
// non-canonical IPv4 spellings, IPv6 zones, IPv4-mapped IPv6 addresses and
// trailing dots are rejected rather than interpreted.
func CheckHost(host string) error {
	if host == "" {
		return outOfScope("empty host")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4In6() {
			return outOfScope("IPv4-mapped IPv6 address %q is not accepted", host)
		}
		return checkAddr(ip)
	}
	if !isLocalhostName(host) {
		return outOfScope("host %q is not localhost, *.localhost or a loopback IP", host)
	}
	return nil
}

// checkAddr accepts loopback addresses without a zone.
func checkAddr(ip netip.Addr) error {
	if ip.Zone() != "" {
		return outOfScope("IPv6 zone in %q is not accepted", ip)
	}
	if !ip.Unmap().IsLoopback() {
		return outOfScope("address %s is not loopback", ip)
	}
	return nil
}

// isLocalhostName reports whether name is "localhost" or a well-formed
// "<labels>.localhost" name (RFC 6761). Such names are never sent to DNS.
func isLocalhostName(name string) bool {
	name = strings.ToLower(name)
	labels := strings.Split(name, ".")
	if labels[len(labels)-1] != "localhost" {
		return false
	}
	for _, l := range labels {
		if !isLDHLabel(l) {
			return false
		}
	}
	return true
}

// isLDHLabel checks a DNS label: 1-63 ASCII letters, digits or hyphens,
// not starting or ending with a hyphen.
func isLDHLabel(l string) bool {
	if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		isLetter := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLetter && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

var allowedSchemes = map[string]bool{"http": true, "https": true, "ws": true, "wss": true}

// ParseURL parses raw and returns it only if it is an absolute http(s) or
// ws(s) URL whose host is in scope and which carries no userinfo.
func ParseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, outOfScope("unparseable URL: %v", err)
	}
	if err := CheckURL(u); err != nil {
		return nil, err
	}
	return u, nil
}

// CheckURL validates an already parsed URL with the same rules as ParseURL.
func CheckURL(u *url.URL) error {
	if u == nil {
		return outOfScope("nil URL")
	}
	if !allowedSchemes[strings.ToLower(u.Scheme)] {
		return outOfScope("scheme %q is not allowed", u.Scheme)
	}
	if u.Opaque != "" {
		return outOfScope("opaque URL is not allowed")
	}
	if u.User != nil {
		return outOfScope("userinfo in URL is not allowed")
	}
	if u.Host == "" {
		return outOfScope("URL has no host")
	}
	if strings.HasSuffix(u.Host, ":") {
		return outOfScope("empty port in %q", u.Host)
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return outOfScope("invalid port %q", p)
		}
	}
	return CheckHost(u.Hostname())
}
