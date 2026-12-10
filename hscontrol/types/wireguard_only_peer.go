package types

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
)

const WireGuardOnlyPeerIDOffset = 100_000_000

var (
	ErrWireGuardOnlyPeerNoName       = errors.New("name cannot be empty")
	ErrWireGuardOnlyPeerNoKey        = errors.New("public key cannot be empty")
	ErrWireGuardOnlyPeerNoAllowedIPs = errors.New("at least one allowed IP must be specified")
	ErrWireGuardOnlyPeerNoEndpoints  = errors.New("at least one endpoint must be specified")
	ErrWireGuardConnectionNoMasqAddr = errors.New("connection must have at least one masquerade address")
)

// WireGuardOnlyPeerExtraConfig holds optional configuration for a WireGuard-only peer.
// This is stored as JSON in the database and allows configuring exit node behavior,
// tags, and location data for proximity-based exit node selection.
type WireGuardOnlyPeerExtraConfig struct {
	ExitNodeDNSResolvers []string          `json:"exitNodeDNSResolvers,omitempty"`
	SuggestExitNode      *bool             `json:"suggestExitNode,omitempty"`
	Tags                 []string          `json:"tags,omitempty"`
	Location             *tailcfg.Location `json:"location,omitempty"`
}

// WireGuardOnlyPeer represents an external WireGuard peer that does not run
// a full Tailscale client. These peers are manually configured and statically defined.
//
// IMPORTANT: WireGuard-only peers BYPASS ACL POLICIES. They are explicitly configured
// by administrators and do not participate in the normal policy evaluation flow.
// Access control is managed through the node_wg_peer_connections table, which defines
// which regular nodes can see this peer and stores per-connection masquerade addresses.
type WireGuardOnlyPeer struct {
	ID NodeID `gorm:"primary_key"`

	// Human-readable name for the peer (must be unique)
	Name string `gorm:"unique;not null"`

	UserID UserID `gorm:"not null"`
	User   User   `gorm:"constraint:OnDelete:CASCADE;"`

	// WireGuard public key of the external peer
	PublicKey key.NodePublic `gorm:"serializer:text;not null"`

	// AllowedIPs that the WireGuard-only peer is allowed to route
	// Typically includes exit routes like 0.0.0.0/0 and ::/0
	AllowedIPs []netip.Prefix `gorm:"serializer:json;not null"`

	// WireGuard endpoints where the peer can be reached
	Endpoints []netip.AddrPort `gorm:"serializer:json;not null"`

	// Auto-allocated tailnet IP addresses for the peer
	// These are allocated using the same algorithm as regular nodes
	IPv4 *netip.Addr `gorm:"column:ipv4;serializer:text"`
	IPv6 *netip.Addr `gorm:"column:ipv6;serializer:text"`

	// Extra configuration stored as JSON (exit node settings, tags, location)
	ExtraConfig *WireGuardOnlyPeerExtraConfig `gorm:"serializer:json"`

	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt *time.Time
}

type WireGuardOnlyPeers []*WireGuardOnlyPeer

// TableName overrides the default table name used by GORM.
// Without this method, GORM would create a table named "wire_guard_only_peers"
// but we instead want "wireguard_only_peers".
func (*WireGuardOnlyPeer) TableName() string {
	return "wireguard_only_peers"
}

func (p *WireGuardOnlyPeer) IPs() []netip.Addr {
	var ret []netip.Addr

	if p.IPv4 != nil {
		ret = append(ret, *p.IPv4)
	}

	if p.IPv6 != nil {
		ret = append(ret, *p.IPv6)
	}

	return ret
}

// Prefixes returns the IP addresses as /32 or /128 prefixes.
func (p *WireGuardOnlyPeer) Prefixes() []netip.Prefix {
	ips := p.IPs()
	addrs := make([]netip.Prefix, 0, len(ips))

	for _, ip := range ips {
		addrs = append(addrs, netip.PrefixFrom(ip, ip.BitLen()))
	}

	return addrs
}

// ToTailcfgNode converts a WireGuardOnlyPeer to a tailcfg.Node for the
// network map of the node on the other end of connection, which carries the
// node's own address towards this peer.
func (p *WireGuardOnlyPeer) ToTailcfgNode(
	connection *WireGuardConnection,
) *tailcfg.Node {
	hostinfo := &tailcfg.Hostinfo{Hostname: p.Name}

	node := &tailcfg.Node{
		ID:       p.ID.NodeID(),
		StableID: tailcfg.StableNodeID(fmt.Sprintf("wg-only-%d", p.ID)),
		Name:     p.Name,

		User: tailcfg.UserID(p.UserID), //nolint:gosec // user IDs fit in int64

		Key: p.PublicKey,

		Addresses:  p.Prefixes(),
		AllowedIPs: p.AllowedIPs,
		Endpoints:  p.Endpoints,

		// Nothing tells whether the peer is up, and clients refuse an
		// offline exit node.
		Online:          new(true),
		IsWireGuardOnly: true,
		IsJailed:        true,

		SelfNodeV4MasqAddrForThisPeer: connection.IPv4MasqAddr,
		SelfNodeV6MasqAddrForThisPeer: connection.IPv6MasqAddr,

		Created: p.CreatedAt.UTC(),
	}

	if extra := p.ExtraConfig; extra != nil {
		node.Tags = extra.Tags

		for _, resolver := range extra.ExitNodeDNSResolvers {
			node.ExitNodeDNSResolvers = append(
				node.ExitNodeDNSResolvers,
				&dnstype.Resolver{Addr: resolver},
			)
		}

		if extra.SuggestExitNode != nil && *extra.SuggestExitNode {
			node.CapMap = tailcfg.NodeCapMap{nodecap.SuggestExitNode: nil}
		}

		hostinfo.Location = extra.Location
	}

	// The Android app crashes on a peer without Hostinfo.
	node.Hostinfo = hostinfo.View()

	return node
}

// Validate checks if the WireGuardOnlyPeer has valid configuration.
func (p *WireGuardOnlyPeer) Validate() error {
	if p.Name == "" {
		return ErrWireGuardOnlyPeerNoName
	}

	if p.PublicKey.IsZero() {
		return ErrWireGuardOnlyPeerNoKey
	}

	if len(p.AllowedIPs) == 0 {
		return ErrWireGuardOnlyPeerNoAllowedIPs
	}

	if len(p.Endpoints) == 0 {
		return ErrWireGuardOnlyPeerNoEndpoints
	}

	return nil
}
