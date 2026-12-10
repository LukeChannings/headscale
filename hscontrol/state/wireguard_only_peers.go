package state

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// ErrWireGuardConnectionNodeNotFound is a connection to a node that does not
// exist.
var ErrWireGuardConnectionNodeNotFound = errors.New("node not found")

// wireGuardOnlyPeers holds the WireGuard-only peers and their connections
// as the database has them. They are a handful of rows an admin writes, so
// every write reads them all again; a map request reads the copy.
type wireGuardOnlyPeers struct {
	mu   sync.Mutex
	data atomic.Pointer[wireGuardOnlyPeersSnapshot]
}

type wireGuardOnlyPeersSnapshot struct {
	peers  types.WireGuardOnlyPeers
	conns  types.WireGuardConnections
	byID   map[types.NodeID]*types.WireGuardOnlyPeer
	byNode map[types.NodeID][]*types.WireGuardConnectionWithPeer
}

func newWireGuardOnlyPeersSnapshot(
	peers types.WireGuardOnlyPeers,
	conns types.WireGuardConnections,
) *wireGuardOnlyPeersSnapshot {
	snap := &wireGuardOnlyPeersSnapshot{
		peers:  peers,
		conns:  conns,
		byID:   make(map[types.NodeID]*types.WireGuardOnlyPeer, len(peers)),
		byNode: make(map[types.NodeID][]*types.WireGuardConnectionWithPeer),
	}

	for _, p := range peers {
		snap.byID[p.ID] = p
	}

	// conns come ordered by peer, so each node's list is too.
	for _, c := range conns {
		p, ok := snap.byID[c.WGPeerID]
		if !ok {
			continue
		}

		snap.byNode[c.NodeID] = append(
			snap.byNode[c.NodeID],
			&types.WireGuardConnectionWithPeer{
				Connection: c,
				Peer:       p,
			},
		)
	}

	return snap
}

func (s *State) wireGuardOnlyPeersSnapshot() *wireGuardOnlyPeersSnapshot {
	snap := s.wgPeers.data.Load()
	if snap == nil {
		return &wireGuardOnlyPeersSnapshot{}
	}

	return snap
}

// loadWireGuardOnlyPeers reads the WireGuard-only peers and connections
// again, and returns a change for every node whose view of them changed.
// The caller holds wgPeers.mu.
func (s *State) loadWireGuardOnlyPeers() ([]change.Change, error) {
	var (
		peers types.WireGuardOnlyPeers
		conns types.WireGuardConnections
	)

	err := s.db.Read(func(rx *gorm.DB) error {
		var err error

		peers, err = hsdb.ListWireGuardOnlyPeers(rx)
		if err != nil {
			return err
		}

		conns, err = hsdb.ListWireGuardConnections(rx)

		return err
	})
	if err != nil {
		return nil, fmt.Errorf("loading wireguard-only peers: %w", err)
	}

	next := newWireGuardOnlyPeersSnapshot(peers, conns)

	prev := s.wgPeers.data.Swap(next)
	if prev == nil {
		return nil, nil
	}

	var changes []change.Change

	nodes := make(map[types.NodeID]bool)
	for id := range prev.byNode {
		nodes[id] = true
	}

	for id := range next.byNode {
		nodes[id] = true
	}

	for id := range nodes {
		if reflect.DeepEqual(prev.byNode[id], next.byNode[id]) {
			continue
		}

		if _, ok := s.nodeStore.GetNode(id); !ok {
			continue
		}

		changes = append(changes, change.WireGuardOnlyPeersChanged(id))
	}

	return changes, nil
}

// writeWireGuardOnlyPeers runs fn in a database write, then loads the
// WireGuard-only peers again and returns the changes for the nodes that see
// them.
func (s *State) writeWireGuardOnlyPeers(
	fn func(tx *gorm.DB) error,
) ([]change.Change, error) {
	s.wgPeers.mu.Lock()
	defer s.wgPeers.mu.Unlock()

	err := s.db.Write(fn)
	if err != nil {
		return nil, err
	}

	return s.loadWireGuardOnlyPeers()
}

// reloadWireGuardOnlyPeers loads the WireGuard-only peers again after a
// write that may have removed some by a foreign key, such as a user delete.
func (s *State) reloadWireGuardOnlyPeers() []change.Change {
	s.wgPeers.mu.Lock()
	defer s.wgPeers.mu.Unlock()

	changes, err := s.loadWireGuardOnlyPeers()
	if err != nil {
		log.Error().Err(err).Msg("reloading wireguard-only peers")
	}

	return changes
}

// GetWireGuardConnectionsWithPeersForNode returns the WireGuard-only peers
// the node has a connection to, with that connection, ordered by peer ID.
// It is read for every map response.
func (s *State) GetWireGuardConnectionsWithPeersForNode(
	nodeID types.NodeID,
) []*types.WireGuardConnectionWithPeer {
	return s.wireGuardOnlyPeersSnapshot().byNode[nodeID]
}

// ListWireGuardOnlyPeers returns every WireGuard-only peer, by ID.
func (s *State) ListWireGuardOnlyPeers() types.WireGuardOnlyPeers {
	return s.wireGuardOnlyPeersSnapshot().peers
}

// GetWireGuardOnlyPeer returns the WireGuard-only peer with the ID.
func (s *State) GetWireGuardOnlyPeer(id types.NodeID) (*types.WireGuardOnlyPeer, bool) {
	p, ok := s.wireGuardOnlyPeersSnapshot().byID[id]

	return p, ok
}

// ListWireGuardConnections returns the connections of the peer with the ID,
// by node, or of every peer when id is 0. A connection of a deleted node
// leaves with the node, but its copy here may stay until the next write.
func (s *State) ListWireGuardConnections(id types.NodeID) types.WireGuardConnections {
	var out types.WireGuardConnections

	for _, c := range s.wireGuardOnlyPeersSnapshot().conns {
		if id != 0 && c.WGPeerID != id {
			continue
		}

		if _, ok := s.nodeStore.GetNode(c.NodeID); !ok {
			continue
		}

		out = append(out, c)
	}

	return out
}

// CreateWireGuardOnlyPeer gives peer tailnet addresses and stores it. It
// reaches no node until a connection to it is made.
func (s *State) CreateWireGuardOnlyPeer(peer *types.WireGuardOnlyPeer) error {
	err := peer.Validate()
	if err != nil {
		return err
	}

	ipv4, ipv6, err := s.ipAlloc.Next()
	if err != nil {
		return fmt.Errorf("allocating IP addresses: %w", err)
	}

	peer.IPv4, peer.IPv6 = ipv4, ipv6

	_, err = s.writeWireGuardOnlyPeers(func(tx *gorm.DB) error {
		return hsdb.CreateWireGuardOnlyPeer(tx, peer)
	})
	if err != nil {
		s.ipAlloc.FreeIPs(addrs(ipv4, ipv6))

		return err
	}

	log.Info().
		Str("name", peer.Name).
		Uint64("id", peer.ID.Uint64()).
		Strs("ips", addrStrings(peer.IPs())).
		Msg("wireguard-only peer created")

	return nil
}

// UpdateWireGuardOnlyPeer stores the name, key, allowed IPs, endpoints and
// extra config of peer over the peer of its ID; its addresses and user stay.
func (s *State) UpdateWireGuardOnlyPeer(
	peer *types.WireGuardOnlyPeer,
) ([]change.Change, error) {
	return s.writeWireGuardOnlyPeers(func(tx *gorm.DB) error {
		return hsdb.UpdateWireGuardOnlyPeer(tx, peer)
	})
}

// DeleteWireGuardOnlyPeer removes a WireGuard-only peer, its connections and
// its addresses.
func (s *State) DeleteWireGuardOnlyPeer(id types.NodeID) ([]change.Change, error) {
	peer, ok := s.GetWireGuardOnlyPeer(id)
	if !ok {
		return nil, hsdb.ErrWireGuardOnlyPeerNotFound
	}

	changes, err := s.writeWireGuardOnlyPeers(func(tx *gorm.DB) error {
		return hsdb.DeleteWireGuardOnlyPeer(tx, id)
	})
	if err != nil {
		return nil, err
	}

	s.ipAlloc.FreeIPs(peer.IPs())

	return changes, nil
}

// PutWireGuardConnection lets a node use a WireGuard-only peer from the
// masquerade addresses of conn, or changes them.
func (s *State) PutWireGuardConnection(
	conn *types.WireGuardConnection,
) ([]change.Change, error) {
	err := conn.Validate()
	if err != nil {
		return nil, err
	}

	if _, ok := s.nodeStore.GetNode(conn.NodeID); !ok {
		return nil, fmt.Errorf(
			"%w: %d",
			ErrWireGuardConnectionNodeNotFound,
			conn.NodeID,
		)
	}

	if _, ok := s.GetWireGuardOnlyPeer(conn.WGPeerID); !ok {
		return nil, hsdb.ErrWireGuardOnlyPeerNotFound
	}

	return s.writeWireGuardOnlyPeers(func(tx *gorm.DB) error {
		return hsdb.PutWireGuardConnection(tx, conn)
	})
}

// DeleteWireGuardConnection takes a WireGuard-only peer from a node.
func (s *State) DeleteWireGuardConnection(
	nodeID, wgPeerID types.NodeID,
) ([]change.Change, error) {
	return s.writeWireGuardOnlyPeers(func(tx *gorm.DB) error {
		return hsdb.DeleteWireGuardConnection(tx, nodeID, wgPeerID)
	})
}

func addrs(ips ...*netip.Addr) []netip.Addr {
	var out []netip.Addr

	for _, ip := range ips {
		if ip != nil {
			out = append(out, *ip)
		}
	}

	return out
}

func addrStrings(ips []netip.Addr) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}

	return out
}
