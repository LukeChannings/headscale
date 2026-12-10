package apiv0

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2/humatest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/require"
	"tailscale.com/types/key"
)

// testWireGuardOnlyPeer stores an exit-node peer of user named name.
func testWireGuardOnlyPeer(
	t *testing.T,
	b Backend,
	user *types.User,
	name string,
) *types.WireGuardOnlyPeer {
	t.Helper()

	p := &types.WireGuardOnlyPeer{
		Name:      name,
		UserID:    *user.TypedID(),
		PublicKey: key.NewNode().Public(),
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:51820")},
	}
	require.NoError(t, b.State.CreateWireGuardOnlyPeer(p))

	return p
}

func wireGuardAPI(
	t *testing.T,
) (Backend, humatest.TestAPI, string, *types.User, []types.NodeView, *[]change.Change) {
	t.Helper()

	b := newBackend(t)

	var sent []change.Change

	b.Change = func(cs ...change.Change) { sent = append(sent, cs...) }

	key, _, err := b.State.CreateAPIKey(nil)
	require.NoError(t, err)

	alice := b.State.CreateUserForTest("alice")
	mullvad := b.State.CreateUserForTest("mullvad")

	nodes := make([]types.NodeView, 0, 2)

	for _, name := range []string{"laptop", "phone"} {
		n := b.State.CreateRegisteredNodeForTest(alice, name)
		nodes = append(nodes, b.State.PutNodeInStoreForTest(*n))
	}

	return b, newTestAPI(t, b), "Authorization: Bearer " + key, mullvad, nodes, &sent
}

func sendJSON(
	api humatest.TestAPI,
	method, path, auth, body string,
) *httptest.ResponseRecorder {
	return api.Do(
		method,
		path,
		auth,
		"Content-Type: application/json",
		strings.NewReader(body),
	)
}

func decodeAs[T any](t *testing.T, rec *httptest.ResponseRecorder, status int) T {
	t.Helper()

	require.Equal(t, status, rec.Code, rec.Body.String())

	var v T
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &v), rec.Body.String())

	return v
}

func TestWireGuardOnlyPeerLifecycle(t *testing.T) {
	b, api, auth, mullvad, nodes, sent := wireGuardAPI(t)

	relayKey := key.NewNode().Public()
	raw, err := hex.DecodeString(relayKey.UntypedHexString())
	require.NoError(t, err)

	b64 := base64.StdEncoding.EncodeToString(raw)

	rec := sendJSON(api, http.MethodPost, Prefix+"/wireguard-only-peers", auth, `{
		"userId": "`+mullvad.StringID()+`",
		"name": "nl-ams-wg-001",
		"publicKey": "`+b64+`",
		"allowedIps": ["0.0.0.0/0", "::/0"],
		"endpoints": ["192.0.2.10:51820"],
		"exitNodeDnsResolvers": ["10.64.0.1"],
		"suggestExitNode": true,
		"location": {"country": "Netherlands", "countryCode": "NL", "city": "Amsterdam", "cityCode": "ams", "latitude": 52.35, "longitude": 4.92}
	}`)
	created := decodeAs[WireGuardOnlyPeer](t, rec, http.StatusCreated)
	require.Equal(
		t,
		Prefix+"/wireguard-only-peers/"+created.ID,
		rec.Header().Get("Location"),
	)
	require.Equal(
		t,
		relayKey.String(),
		created.PublicKey,
		"a base64 key is the same key",
	)
	require.Equal(t, "mullvad", created.User.Name)
	require.Len(t, created.Addresses, 2)
	require.Equal(t, []string{"10.64.0.1"}, created.ExitNodeDNSResolvers)
	require.True(t, created.SuggestExitNode)
	require.Equal(t, "NL", created.Location.CountryCode)
	require.Equal(t, "100000000", created.ID, "peer IDs start past every node's")
	require.Empty(t, *sent, "a peer with no connection reaches no node")

	got := decodeAs[WireGuardOnlyPeer](
		t,
		api.Get(Prefix+"/wireguard-only-peers/"+created.ID, auth),
		http.StatusOK,
	)
	require.Equal(t, created, got)
	require.Empty(t, got.Connections)

	list := decodeAs[WireGuardOnlyPeerList](
		t,
		api.Get(Prefix+"/wireguard-only-peers", auth),
		http.StatusOK,
	)
	require.Equal(t, []WireGuardOnlyPeer{created}, list.Peers)

	connPath := Prefix + "/wireguard-only-peers/" + created.ID + "/connections/" + nodes[0].ID().
		String()

	conn := decodeAs[WireGuardConnection](
		t,
		sendJSON(
			api,
			http.MethodPut,
			connPath,
			auth,
			`{"ipv4MasqAddr": "10.64.1.2"}`,
		),
		http.StatusOK,
	)
	require.Equal(t, "10.64.1.2", conn.IPv4MasqAddr)
	require.Empty(t, conn.IPv6MasqAddr)
	require.Equal(t, nodes[0].ID().String(), conn.Node.ID)
	require.Equal(
		t,
		[]change.Change{change.WireGuardOnlyPeersChanged(nodes[0].ID())},
		*sent,
	)

	cp := b.State.GetWireGuardConnectionsWithPeersForNode(nodes[0].ID())
	require.Len(t, cp, 1)
	require.Equal(t, netip.MustParseAddr("10.64.1.2"), *cp[0].Connection.IPv4MasqAddr)
	require.Empty(t, b.State.GetWireGuardConnectionsWithPeersForNode(nodes[1].ID()))

	*sent = nil
	conn = decodeAs[WireGuardConnection](
		t,
		sendJSON(
			api,
			http.MethodPut,
			connPath,
			auth,
			`{"ipv4MasqAddr": "10.64.1.3", "ipv6MasqAddr": "fc00:bbbb:bbbb:bb01::1:2"}`,
		),
		http.StatusOK,
	)
	require.Equal(t, "10.64.1.3", conn.IPv4MasqAddr)
	require.Equal(t, "fc00:bbbb:bbbb:bb01::1:2", conn.IPv6MasqAddr)
	require.Len(t, *sent, 1, "a new address reaches the node")

	*sent = nil

	sendJSON(
		api,
		http.MethodPut,
		connPath,
		auth,
		`{"ipv4MasqAddr": "10.64.1.3", "ipv6MasqAddr": "fc00:bbbb:bbbb:bb01::1:2"}`,
	)
	require.Empty(t, *sent, "the same connection again changes nothing")

	got = decodeAs[WireGuardOnlyPeer](
		t,
		api.Get(Prefix+"/wireguard-only-peers/"+created.ID, auth),
		http.StatusOK,
	)
	require.Equal(t, []WireGuardConnection{conn}, got.Connections)

	*sent = nil
	replaced := decodeAs[WireGuardOnlyPeer](
		t,
		sendJSON(
			api,
			http.MethodPut,
			Prefix+"/wireguard-only-peers/"+created.ID,
			auth,
			`{
		"name": "nl-ams-wg-002",
		"publicKey": "`+relayKey.String()+`",
		"allowedIps": ["0.0.0.0/0"],
		"endpoints": ["192.0.2.11:51820"]
	}`,
		),
		http.StatusOK,
	)
	require.Equal(t, "nl-ams-wg-002", replaced.Name)
	require.Equal(t, []string{"192.0.2.11:51820"}, replaced.Endpoints)
	require.Equal(t, created.Addresses, replaced.Addresses, "the addresses stay")
	require.Equal(t, created.User, replaced.User, "the user stays")
	require.Equal(
		t,
		[]WireGuardConnection{conn},
		replaced.Connections,
		"the connections stay",
	)
	require.Empty(t, replaced.ExitNodeDNSResolvers, "a field left out is cleared")
	require.Nil(t, replaced.Location)
	require.False(t, replaced.SuggestExitNode)
	require.Equal(
		t,
		[]change.Change{change.WireGuardOnlyPeersChanged(nodes[0].ID())},
		*sent,
	)

	*sent = nil
	rec = api.Delete(connPath, auth)
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	require.Equal(
		t,
		[]change.Change{change.WireGuardOnlyPeersChanged(nodes[0].ID())},
		*sent,
	)
	require.Empty(t, b.State.GetWireGuardConnectionsWithPeersForNode(nodes[0].ID()))

	rec = api.Delete(connPath, auth)
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

	sendJSON(api, http.MethodPut, connPath, auth, `{"ipv4MasqAddr": "10.64.1.3"}`)

	*sent = nil
	rec = api.Delete(Prefix+"/wireguard-only-peers/"+created.ID, auth)
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	require.Equal(
		t,
		[]change.Change{change.WireGuardOnlyPeersChanged(nodes[0].ID())},
		*sent,
		"the nodes connected to a deleted peer lose it",
	)
	require.Empty(t, b.State.GetWireGuardConnectionsWithPeersForNode(nodes[0].ID()))

	rec = api.Get(Prefix+"/wireguard-only-peers/"+created.ID, auth)
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
}

func TestWireGuardOnlyPeerRefusals(t *testing.T) {
	b, api, auth, mullvad, nodes, _ := wireGuardAPI(t)

	existing := testWireGuardOnlyPeer(t, b, mullvad, "taken")
	peerPath := Prefix + "/wireguard-only-peers/" + existing.ID.String()
	k := key.NewNode().Public().String()

	body := func(user, name, pub, ips, eps string) string {
		return `{"userId": "` + user + `", "name": "` + name + `", "publicKey": "` + pub +
			`", "allowedIps": [` + ips + `], "endpoints": [` + eps + `]}`
	}

	tests := []struct {
		name     string
		method   string
		path     string
		body     string
		status   int
		code     Code
		location string
	}{
		{
			name:   "not a key",
			method: http.MethodPost,
			path:   Prefix + "/wireguard-only-peers",
			body: body(
				mullvad.StringID(),
				"a",
				"nope",
				`"0.0.0.0/0"`,
				`"192.0.2.1:1"`,
			),
			status:   http.StatusUnprocessableEntity,
			code:     CodeInvalidField,
			location: "body.publicKey",
		},
		{
			name:     "not a prefix",
			method:   http.MethodPost,
			path:     Prefix + "/wireguard-only-peers",
			body:     body(mullvad.StringID(), "a", k, `"10.0.0.1/8"`, `"192.0.2.1:1"`),
			status:   http.StatusUnprocessableEntity,
			code:     CodeInvalidField,
			location: "body.allowedIps[0]",
		},
		{
			name:     "not an endpoint",
			method:   http.MethodPost,
			path:     Prefix + "/wireguard-only-peers",
			body:     body(mullvad.StringID(), "a", k, `"0.0.0.0/0"`, `"192.0.2.1"`),
			status:   http.StatusUnprocessableEntity,
			code:     CodeInvalidField,
			location: "body.endpoints[0]",
		},
		{
			name:     "no such user",
			method:   http.MethodPost,
			path:     Prefix + "/wireguard-only-peers",
			body:     body("999", "a", k, `"0.0.0.0/0"`, `"192.0.2.1:1"`),
			status:   http.StatusUnprocessableEntity,
			code:     CodeInvalidField,
			location: "body.userId",
		},
		{
			name:   "name taken",
			method: http.MethodPost,
			path:   Prefix + "/wireguard-only-peers",
			body: body(
				mullvad.StringID(),
				"taken",
				k,
				`"0.0.0.0/0"`,
				`"192.0.2.1:1"`,
			),
			status: http.StatusConflict,
			code:   CodeNameTaken,
		},
		{
			name:     "no masquerade address",
			method:   http.MethodPut,
			path:     peerPath + "/connections/" + nodes[0].ID().String(),
			body:     `{}`,
			status:   http.StatusUnprocessableEntity,
			code:     CodeInvalidField,
			location: "body",
		},
		{
			name:     "IPv6 as the IPv4 address",
			method:   http.MethodPut,
			path:     peerPath + "/connections/" + nodes[0].ID().String(),
			body:     `{"ipv4MasqAddr": "fd00::1"}`,
			status:   http.StatusUnprocessableEntity,
			code:     CodeInvalidField,
			location: "body.ipv4MasqAddr",
		},
		{
			name:   "no such node",
			method: http.MethodPut,
			path:   peerPath + "/connections/999",
			body:   `{"ipv4MasqAddr": "10.64.0.2"}`,
			status: http.StatusNotFound,
			code:   CodeNotFound,
		},
		{
			name:   "no such peer",
			method: http.MethodPut,
			path: Prefix + "/wireguard-only-peers/5/connections/" + nodes[0].ID().
				String(),
			body:   `{"ipv4MasqAddr": "10.64.0.2"}`,
			status: http.StatusNotFound,
			code:   CodeNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := sendJSON(api, tt.method, tt.path, auth, tt.body)
			p := decodeAs[Problem](t, rec, tt.status)
			require.Equal(t, tt.code, p.Code)

			if tt.location != "" {
				require.Len(t, p.Errors, 1, rec.Body.String())
				require.Equal(t, tt.location, p.Errors[0].Location)
			}
		})
	}

	require.Len(
		t,
		b.State.ListWireGuardOnlyPeers(),
		1,
		"no refused create stored a peer",
	)
}
