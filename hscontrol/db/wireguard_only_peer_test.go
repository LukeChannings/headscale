package db

import (
	"net/netip"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/types/key"
)

func testWireGuardOnlyPeer(
	name string,
	user *types.User,
	ip4, ip6 string,
) *types.WireGuardOnlyPeer {
	v4, v6 := netip.MustParseAddr(ip4), netip.MustParseAddr(ip6)

	return &types.WireGuardOnlyPeer{
		Name:       name,
		UserID:     *user.TypedID(),
		PublicKey:  key.NewNode().Public(),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		Endpoints:  []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:51820")},
		IPv4:       &v4,
		IPv6:       &v6,
	}
}

func TestWireGuardOnlyPeers(t *testing.T) {
	hsdb := dbForTest(t)
	user := hsdb.CreateUserForTest("mullvad")
	node := hsdb.CreateRegisteredNodeForTest(user, "laptop")

	peer := testWireGuardOnlyPeer("relay", user, "100.64.0.50", "fd7a:115c:a1e0::50")

	require.NoError(
		t,
		hsdb.Write(
			func(tx *gorm.DB) error { return CreateWireGuardOnlyPeer(tx, peer) },
		),
	)
	require.Equal(
		t,
		types.NodeID(types.WireGuardOnlyPeerIDOffset),
		peer.ID,
		"peer IDs start past every node's",
	)
	require.Equal(t, "mullvad", peer.User.Name)

	dup := testWireGuardOnlyPeer("relay", user, "100.64.0.51", "fd7a:115c:a1e0::51")
	err := hsdb.Write(
		func(tx *gorm.DB) error { return CreateWireGuardOnlyPeer(tx, dup) },
	)
	require.ErrorIs(t, err, ErrWireGuardOnlyPeerAlreadyExists)

	v4 := netip.MustParseAddr("10.64.0.2")
	conn := &types.WireGuardConnection{
		NodeID:       node.ID,
		WGPeerID:     peer.ID,
		IPv4MasqAddr: &v4,
	}

	require.NoError(
		t,
		hsdb.Write(func(tx *gorm.DB) error { return PutWireGuardConnection(tx, conn) }),
	)

	v4 = netip.MustParseAddr("10.64.0.3")

	require.NoError(
		t,
		hsdb.Write(func(tx *gorm.DB) error { return PutWireGuardConnection(tx, conn) }),
		"a second put replaces the addresses",
	)

	conns, err := Read(hsdb.DB, ListWireGuardConnections)
	require.NoError(t, err)
	require.Len(t, conns, 1)
	require.Equal(t, v4, *conns[0].IPv4MasqAddr)

	peer.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:51820")}

	require.NoError(
		t,
		hsdb.Write(
			func(tx *gorm.DB) error { return UpdateWireGuardOnlyPeer(tx, peer) },
		),
	)

	peers, err := Read(hsdb.DB, ListWireGuardOnlyPeers)
	require.NoError(t, err)
	require.Len(t, peers, 1)
	require.Equal(t, peer.Endpoints, peers[0].Endpoints)

	alloc, err := NewIPAllocator(
		hsdb,
		new(netip.MustParsePrefix("100.64.0.0/10")),
		new(netip.MustParsePrefix("fd7a:115c:a1e0::/48")),
		types.IPAllocationStrategySequential,
	)
	require.NoError(t, err)

	for _, ip := range peer.IPs() {
		require.True(
			t,
			alloc.InUseForTesting(ip),
			"a peer's address %s is not handed to a node",
			ip,
		)
	}

	require.NoError(
		t,
		hsdb.Write(
			func(tx *gorm.DB) error { return DeleteWireGuardOnlyPeer(tx, peer.ID) },
		),
	)

	conns, err = Read(hsdb.DB, ListWireGuardConnections)
	require.NoError(t, err)
	require.Empty(t, conns, "a peer's connections go with it")

	err = hsdb.Write(
		func(tx *gorm.DB) error { return DeleteWireGuardOnlyPeer(tx, peer.ID) },
	)
	require.ErrorIs(t, err, ErrWireGuardOnlyPeerNotFound)
}
