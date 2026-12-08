package unshort

import (
	"net/netip"
)

// cgnat is the carrier-grade NAT range, 100.64.0.0/10, which netip does not flag as private.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// IsBlockedIP reports whether ip must never be dialed: loopback, private, link-local,
// carrier-grade NAT, unspecified or multicast. IPv4 addresses mapped into IPv6 are checked as IPv4.
func IsBlockedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || cgnat.Contains(ip)
}
