package db

import (
	"errors"
	"fmt"

	"github.com/juanfont/headscale/hscontrol/types"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	ErrWireGuardOnlyPeerNoAddress     = errors.New("peer must have at least one IP address allocated")
	ErrWireGuardOnlyPeerNotFound      = errors.New("wireguard-only peer not found")
	ErrWireGuardOnlyPeerAlreadyExists = errors.New("wireguard-only peer with this name already exists")
	ErrWireGuardConnectionNotFound    = errors.New("wireguard connection not found")
)

// CreateWireGuardOnlyPeer stores a new WireGuard-only peer, whose addresses
// the caller has allocated, and sets its ID.
func CreateWireGuardOnlyPeer(tx *gorm.DB, peer *types.WireGuardOnlyPeer) error {
	err := peer.Validate()
	if err != nil {
		return fmt.Errorf("validating wireguard-only peer: %w", err)
	}

	if peer.IPv4 == nil && peer.IPv6 == nil {
		return ErrWireGuardOnlyPeerNoAddress
	}

	err = tx.Omit("User").Create(peer).Error
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return ErrWireGuardOnlyPeerAlreadyExists
	}

	if err != nil {
		return fmt.Errorf("creating wireguard-only peer: %w", err)
	}

	return tx.Preload("User").First(peer, "id = ?", peer.ID).Error
}

// UpdateWireGuardOnlyPeer stores peer over the row of its ID.
func UpdateWireGuardOnlyPeer(tx *gorm.DB, peer *types.WireGuardOnlyPeer) error {
	err := peer.Validate()
	if err != nil {
		return fmt.Errorf("validating wireguard-only peer: %w", err)
	}

	res := tx.Model(&types.WireGuardOnlyPeer{}).Where("id = ?", peer.ID).
		Select("name", "public_key", "allowed_ips", "endpoints", "extra_config", "updated_at").
		Updates(peer)
	if errors.Is(res.Error, gorm.ErrDuplicatedKey) {
		return ErrWireGuardOnlyPeerAlreadyExists
	}

	if res.Error != nil {
		return fmt.Errorf("updating wireguard-only peer: %w", res.Error)
	}

	if res.RowsAffected == 0 {
		return ErrWireGuardOnlyPeerNotFound
	}

	return nil
}

// DeleteWireGuardOnlyPeer removes a WireGuard-only peer and, by the foreign
// key, its connections.
func DeleteWireGuardOnlyPeer(tx *gorm.DB, id types.NodeID) error {
	res := tx.Where("id = ?", id).Delete(&types.WireGuardOnlyPeer{})
	if res.Error != nil {
		return fmt.Errorf("deleting wireguard-only peer: %w", res.Error)
	}

	if res.RowsAffected == 0 {
		return ErrWireGuardOnlyPeerNotFound
	}

	return nil
}

// ListWireGuardOnlyPeers returns every WireGuard-only peer with its user.
func ListWireGuardOnlyPeers(tx *gorm.DB) (types.WireGuardOnlyPeers, error) {
	var peers types.WireGuardOnlyPeers

	err := tx.Preload("User").Order("id").Find(&peers).Error
	if err != nil {
		return nil, fmt.Errorf("listing wireguard-only peers: %w", err)
	}

	return peers, nil
}

// PutWireGuardConnection stores conn, replacing the masquerade addresses of
// an existing connection between the same node and peer.
func PutWireGuardConnection(tx *gorm.DB, conn *types.WireGuardConnection) error {
	err := conn.Validate()
	if err != nil {
		return fmt.Errorf("validating connection: %w", err)
	}

	err = tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "node_id"}, {Name: "wg_peer_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"ipv4_masq_addr", "ipv6_masq_addr"}),
	}).Create(conn).Error
	if err != nil {
		return fmt.Errorf("storing wireguard connection: %w", err)
	}

	return nil
}

// DeleteWireGuardConnection removes the connection between a node and a
// WireGuard-only peer.
func DeleteWireGuardConnection(tx *gorm.DB, nodeID, wgPeerID types.NodeID) error {
	res := tx.Where("node_id = ? AND wg_peer_id = ?", nodeID, wgPeerID).
		Delete(&types.WireGuardConnection{})
	if res.Error != nil {
		return fmt.Errorf("deleting wireguard connection: %w", res.Error)
	}

	if res.RowsAffected == 0 {
		return ErrWireGuardConnectionNotFound
	}

	return nil
}

// ListWireGuardConnections returns every connection.
func ListWireGuardConnections(tx *gorm.DB) (types.WireGuardConnections, error) {
	var conns types.WireGuardConnections

	err := tx.Order("wg_peer_id, node_id").Find(&conns).Error
	if err != nil {
		return nil, fmt.Errorf("listing wireguard connections: %w", err)
	}

	return conns, nil
}
