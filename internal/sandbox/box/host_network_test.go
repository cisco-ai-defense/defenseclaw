// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestBoxHostNetworkSnapshotIncludesEveryAddressAndPrefix(t *testing.T) {
	_, v4, err := net.ParseCIDR("192.0.2.4/24")
	if err != nil {
		t.Fatal(err)
	}
	v4.IP = net.ParseIP("192.0.2.4")
	_, v6, err := net.ParseCIDR("2001:db8::1/64")
	if err != nil {
		t.Fatal(err)
	}
	v6.IP = net.ParseIP("2001:db8::1")
	got, err := snapshotHostNetworkFrom(func() ([]net.Addr, error) {
		return []net.Addr{v4, v6}, nil
	})
	if err != nil || len(got.Addresses) != 2 || len(got.OnLink) != 2 ||
		got.Addresses[0] != netip.MustParseAddr("192.0.2.4") ||
		got.OnLink[0] != netip.MustParsePrefix("192.0.2.0/24") ||
		got.Addresses[1] != netip.MustParseAddr("2001:db8::1") ||
		got.OnLink[1] != netip.MustParsePrefix("2001:db8::/64") {
		t.Fatalf("Box host snapshot did not preserve both address families: %+v, %v", got, err)
	}
	for _, tc := range []struct {
		name string
		list func() ([]net.Addr, error)
	}{
		{"enumeration failed", func() ([]net.Addr, error) { return nil, errors.New("unavailable") }},
		{"empty", func() ([]net.Addr, error) { return nil, nil }},
		{"invalid", func() ([]net.Addr, error) { return []net.Addr{&net.IPNet{}}, nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := snapshotHostNetworkFrom(tc.list); err == nil {
				t.Fatal("Box accepted an incomplete host address guard")
			}
		})
	}
}
