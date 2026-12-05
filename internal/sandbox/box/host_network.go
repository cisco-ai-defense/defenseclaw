// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"errors"
	"net"
	"net/netip"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
)

// snapshotHostNetworkFrom captures every local address and on-link prefix
// that Box's address guard must protect for a launch. The controller passes
// net.InterfaceAddrs at each launch and when checking for later changes.
func snapshotHostNetworkFrom(list func() ([]net.Addr, error)) (compile.HostNetworkSnapshot, error) {
	addrs, err := list()
	if err != nil || len(addrs) == 0 {
		return compile.HostNetworkSnapshot{}, errors.New("box network: host addresses are unavailable")
	}
	snapshot := compile.HostNetworkSnapshot{Addresses: []netip.Addr{}, OnLink: []netip.Prefix{}}
	for _, raw := range addrs {
		ipnet, ok := raw.(*net.IPNet)
		if !ok || ipnet == nil || ipnet.IP == nil || ipnet.Mask == nil {
			return compile.HostNetworkSnapshot{}, errors.New("box network: host address is not a network prefix")
		}
		ip, ok := netip.AddrFromSlice(ipnet.IP)
		if !ok || !ip.IsValid() || ip.Zone() != "" {
			return compile.HostNetworkSnapshot{}, errors.New("box network: host address is invalid")
		}
		ip = ip.Unmap()
		bits, size := ipnet.Mask.Size()
		if bits < 0 || bits > size || size != ip.BitLen() {
			return compile.HostNetworkSnapshot{}, errors.New("box network: host prefix is invalid")
		}
		prefix := netip.PrefixFrom(ip, bits).Masked()
		if !prefix.IsValid() {
			return compile.HostNetworkSnapshot{}, errors.New("box network: host prefix is invalid")
		}
		snapshot.Addresses = append(snapshot.Addresses, ip)
		snapshot.OnLink = append(snapshot.OnLink, prefix)
	}
	return snapshot, nil
}
