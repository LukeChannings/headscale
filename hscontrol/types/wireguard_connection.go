package types

import (
	"net/netip"
	"time"
)

// WireGuardConnection represents a connection between a regular node and a WireGuard-only peer.
// This join table allows each node to have unique masquerade addresses when communicating with
// the same WireGuard peer.
type WireGuardConnection struct {
	// NodeID is the ID of the regular Tailscale node
	NodeID NodeID `gorm:"primaryKey;not null;column:node_id"`

	// WGPeerID is the ID of the WireGuard-only peer that the ndoe above can access
	WGPeerID NodeID `gorm:"primaryKey;not null;column:wg_peer_id"`

	// IPv4MasqAddr is the masquerade address that our node will use when communicating with this peer
	// This is the source IP the WireGuard peer expects to see
	IPv4MasqAddr *netip.Addr `gorm:"column:ipv4_masq_addr;serializer:text"`

	// IPv6MasqAddr is the IPv6 masquerade address (optional, but at least one masq addr must be set)
	IPv6MasqAddr *netip.Addr `gorm:"column:ipv6_masq_addr;serializer:text"`

	CreatedAt time.Time `gorm:"column:created_at"`
}

// WireGuardConnections is a slice of WireGuardConnection pointers.
type WireGuardConnections []*WireGuardConnection

// TableName overrides the default table name used by GORM.
func (*WireGuardConnection) TableName() string {
	return "node_wg_peer_connections"
}

// Validate checks that the connection has at least one masquerade address set.
func (c *WireGuardConnection) Validate() error {
	if c.IPv4MasqAddr == nil && c.IPv6MasqAddr == nil {
		return ErrWireGuardConnectionNoMasqAddr
	}

	return nil
}

// WireGuardConnectionWithPeer combines a connection with its associated WireGuard-only peer.
// This type is used to atomically fetch both pieces of data from a single NodeStore snapshot,
// eliminating TOCTOU race conditions in hot paths like MapResponse generation.
type WireGuardConnectionWithPeer struct {
	Connection *WireGuardConnection
	Peer       *WireGuardOnlyPeer
}
