package mapper

import (
	"cmp"
	"net/netip"
	"slices"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func wireGuardOnlyPeerFixture(t *testing.T) (*mapper, []types.NodeView, *types.WireGuardOnlyPeer) {
	t.Helper()

	m, nodes := capMapsMapperFixture(t, 2, `[]`)

	user := m.state.CreateUserForTest("mullvad")
	peer := &types.WireGuardOnlyPeer{
		Name:       "nl-ams-wg-001",
		UserID:     *user.TypedID(),
		PublicKey:  key.NewNode().Public(),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		Endpoints:  []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:51820")},
		ExtraConfig: &types.WireGuardOnlyPeerExtraConfig{
			ExitNodeDNSResolvers: []string{"10.64.0.1"},
			Location:             &tailcfg.Location{Country: "Netherlands", CountryCode: "NL", City: "Amsterdam", CityCode: "ams"},
		},
	}
	require.NoError(t, m.state.CreateWireGuardOnlyPeer(peer))

	masq := netip.MustParseAddr("10.64.1.2")
	changes, err := m.state.PutWireGuardConnection(&types.WireGuardConnection{
		NodeID: nodes[0].ID(), WGPeerID: peer.ID, IPv4MasqAddr: &masq,
	})
	require.NoError(t, err)
	require.Equal(t, []change.Change{change.WireGuardOnlyPeersChanged(nodes[0].ID())}, changes)

	return m, nodes, peer
}

func findPeer(peers []*tailcfg.Node, id tailcfg.NodeID) *tailcfg.Node {
	i := slices.IndexFunc(peers, func(n *tailcfg.Node) bool { return n.ID == id })
	if i < 0 {
		return nil
	}

	return peers[i]
}

func TestWireGuardOnlyPeerInFullMap(t *testing.T) {
	m, nodes, peer := wireGuardOnlyPeerFixture(t)

	resps, err := generateMapResponse(newMockNodeConnection(nodes[0].ID()), m, change.FullUpdate())
	require.NoError(t, err)
	require.Len(t, resps, 1)

	wg := findPeer(resps[0].Peers, peer.ID.NodeID())
	require.NotNil(t, wg, "the connected node gets the peer")
	require.True(t, wg.IsWireGuardOnly)
	require.True(t, wg.IsJailed)
	require.Equal(t, peer.PublicKey, wg.Key)
	require.Equal(t, peer.Endpoints, wg.Endpoints)
	require.Equal(t, peer.AllowedIPs, wg.AllowedIPs)
	require.Equal(t, netip.MustParseAddr("10.64.1.2"), *wg.SelfNodeV4MasqAddrForThisPeer)
	require.Nil(t, wg.SelfNodeV6MasqAddrForThisPeer)
	require.Equal(t, "10.64.0.1", wg.ExitNodeDNSResolvers[0].Addr)
	require.Equal(t, "NL", wg.Hostinfo.Location().CountryCode())
	require.True(t, slices.IsSortedFunc(resps[0].Peers, func(a, b *tailcfg.Node) int { return cmp.Compare(a.ID, b.ID) }))
	require.True(t, slices.ContainsFunc(resps[0].UserProfiles, func(p tailcfg.UserProfile) bool {
		return p.ID == tailcfg.UserID(peer.UserID) //nolint:gosec // a test ID
	}), "the peer's user has a profile")

	resps, err = generateMapResponse(newMockNodeConnection(nodes[1].ID()), m, change.FullUpdate())
	require.NoError(t, err)
	require.Nil(t, findPeer(resps[0].Peers, peer.ID.NodeID()), "a node without a connection does not")
}

func TestWireGuardOnlyPeerSurvivesPolicyChange(t *testing.T) {
	m, nodes, peer := wireGuardOnlyPeerFixture(t)

	nc := newMockNodeConnection(nodes[0].ID())

	resps, err := generateMapResponse(nc, m, change.FullUpdate())
	require.NoError(t, err)
	nc.updateSentPeers(resps[0])

	resps, err = generateMapResponse(nc, m, change.PolicyChange())
	require.NoError(t, err)

	for _, r := range resps {
		require.NotContains(t, r.PeersRemoved, peer.ID.NodeID(), "the policy does not reach the peer")
	}
}

func TestWireGuardOnlyPeerLeavesWithItsConnection(t *testing.T) {
	m, nodes, peer := wireGuardOnlyPeerFixture(t)

	nc := newMockNodeConnection(nodes[0].ID())

	resps, err := generateMapResponse(nc, m, change.FullUpdate())
	require.NoError(t, err)
	nc.updateSentPeers(resps[0])

	changes, err := m.state.DeleteWireGuardConnection(nodes[0].ID(), peer.ID)
	require.NoError(t, err)
	require.Len(t, changes, 1)

	resps, err = generateMapResponse(nc, m, changes[0])
	require.NoError(t, err)
	require.NotEmpty(t, resps)
	require.Equal(t, []tailcfg.NodeID{peer.ID.NodeID()}, resps[0].PeersRemoved)
}
