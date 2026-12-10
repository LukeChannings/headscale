# WireGuard-only peers

A WireGuard-only peer is an external WireGuard endpoint that runs no Tailscale client, such as a relay of a commercial
VPN provider. Headscale puts it in the network map of the nodes you connect to it, and they talk to it directly over
WireGuard. With exit routes it shows in the exit node picker of every client, as
[Tailscale's Mullvad integration](https://tailscale.com/blog/mullvad-integration) does.

!!! warning "The policy does not reach a WireGuard-only peer"

    Only a node with a connection to a peer sees it, and the peer itself decides which WireGuard keys it answers. A
    VPN provider answers the keys registered to the account, so that list is the access control.

## How it works

- A **peer** has the static facts of the endpoint: its public key, endpoints and allowed IPs. It gets tailnet addresses
  from the node pool and appears in clients as a device of the user you give it. Its ID is past every node's (from
  100000000).
- A **connection** lets one node use one peer, from the masquerade addresses the provider gave that node's key: the
  node uses them as its source address towards the peer.

The peers are managed through the [API](api.md), under `/api/headscale/v0/wireguard-only-peers`. The calls need the
`devices:core` scope, and reads `devices:core:read`. On the server, the unix socket answers without a key:

```shell
curl --unix-socket /var/run/headscale/headscale.sock http://headscale/api/headscale/v0/wireguard-only-peers
```

## Add a peer

```shell
curl --unix-socket /var/run/headscale/headscale.sock \
  --json '{
    "userId": "3",
    "name": "nl-ams-wg-001",
    "publicKey": "<base64 key of the relay>",
    "allowedIps": ["0.0.0.0/0", "::/0"],
    "endpoints": ["193.32.249.66:51820"],
    "exitNodeDnsResolvers": ["10.64.0.1"],
    "location": {
      "country": "Netherlands", "countryCode": "NL",
      "city": "Amsterdam", "cityCode": "ams",
      "latitude": 52.35, "longitude": 4.92
    }
  }' \
  http://headscale/api/headscale/v0/wireguard-only-peers
```

`publicKey` takes WireGuard's base64, as a provider lists its relays, or `nodekey:<hex>`. `exitNodeDnsResolvers` is the
resolver a node uses while the peer is its exit node; a provider's resolver inside the tunnel keeps DNS from leaking.
`location` makes clients group the peer by country and city. `suggestExitNode` lets clients suggest it, and `tags`
gives it tags.

`PUT /wireguard-only-peers/{id}` replaces these fields, for a relay that moved; the addresses, the user and the
connections stay. `DELETE /wireguard-only-peers/{id}` removes the peer with its connections.

## Connect a node

```shell
curl --unix-socket /var/run/headscale/headscale.sock -X PUT \
  --json '{"ipv4MasqAddr": "10.64.1.2", "ipv6MasqAddr": "fc00:bbbb:bbbb:bb01::1:2"}' \
  http://headscale/api/headscale/v0/wireguard-only-peers/100000000/connections/7
```

Give at least one masquerade address. The same call again replaces them; `DELETE` on the path removes the connection.
Every change reaches the connected node at once. A peer lists its connections in `connections`.

The masquerade addresses are per key: a node whose node key changes, by a new login or an expiry, needs its new key
registered with the provider and its connections put again.
