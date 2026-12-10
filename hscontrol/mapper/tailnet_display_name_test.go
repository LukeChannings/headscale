package mapper

import (
	"testing"

	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

func TestTailnetDisplayNameOnSelfNode(t *testing.T) {
	m, nodes := capMapsMapperFixture(t, 2, `[]`)

	resp, err := m.NewMapResponseBuilder(nodes[0].ID()).
		WithCapabilityVersion(tailcfg.CurrentCapabilityVersion).
		WithSelfNode().
		Build()
	require.NoError(t, err)
	require.NotContains(t, resp.Node.CapMap, nodecap.TailnetDisplayName)

	m.cfg.TailnetDisplayName = `Hartlandia "test"`

	resp, err = m.NewMapResponseBuilder(nodes[0].ID()).
		WithCapabilityVersion(tailcfg.CurrentCapabilityVersion).
		WithSelfNode().
		WithPeers(m.state.ListPeers(nodes[0].ID())).
		Build()
	require.NoError(t, err)

	names, err := tailcfg.UnmarshalNodeCapJSON[string](resp.Node.CapMap, nodecap.TailnetDisplayName)
	require.NoError(t, err)
	require.Equal(t, []string{`Hartlandia "test"`}, names)

	require.Len(t, resp.Peers, 1)
	require.NotContains(t, resp.Peers[0].CapMap, nodecap.TailnetDisplayName)
}
