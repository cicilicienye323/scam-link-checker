package unshort

import (
	"net/netip"
)

// refused lists ranges netip does not flag but that must never be dialed:
// carrier-grade NAT, "this network", benchmark networks, the reserved block (broadcast included),
// and the three IPv6 forms that carry an IPv4 address and can be translated back to one
// (NAT64, 6to4, IPv4-compatible). Each IPv6 range is refused whole: a public shortener has
// a native address, and checking the address inside would trust the translator.
var refused = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("::/96"),
}

// IsBlockedIP reports whether ip must never be dialed: loopback, private, link-local,
// unspecified, multicast, or one of the refused ranges. IPv4 addresses mapped into IPv6 are checked as IPv4.
func IsBlockedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	for _, p := range refused {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
