package ipresolver

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

type Resolver struct {
	trusted []netip.Prefix
}

func New(trustedCIDRs []string) (*Resolver, error) {
	trusted := make([]netip.Prefix, 0, len(trustedCIDRs))
	for _, c := range trustedCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, err
		}
		trusted = append(trusted, p)
	}
	return &Resolver{trusted: trusted}, nil
}

func (r *Resolver) Resolve(req *http.Request, explicitIP string) (netip.Addr, error) {
	if explicitIP != "" {
		return netip.ParseAddr(strings.TrimSpace(explicitIP))
	}

	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	remoteAddr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, err
	}

	if r.isTrusted(remoteAddr) {
		for _, candidate := range []string{firstForwardedFor(req.Header.Get("X-Forwarded-For")), req.Header.Get("X-Real-IP")} {
			if candidate == "" {
				continue
			}
			ip, err := netip.ParseAddr(strings.TrimSpace(candidate))
			if err == nil {
				return ip, nil
			}
		}
	}

	return remoteAddr, nil
}

func (r *Resolver) isTrusted(ip netip.Addr) bool {
	for _, p := range r.trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func firstForwardedFor(v string) string {
	if v == "" {
		return ""
	}
	parts := strings.Split(v, ",")
	if len(parts) == 0 {
		return ""
	}
	return strings.TrimSpace(parts[0])
}
