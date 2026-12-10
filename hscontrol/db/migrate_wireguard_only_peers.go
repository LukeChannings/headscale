package db

import (
	"fmt"

	"github.com/glebarez/sqlite"
	"github.com/juanfont/headscale/hscontrol/types"
	"gorm.io/gorm"
)

// The DDL of the WireGuard-only peer tables. The SQLite form matches
// schema.sql, which squibble holds the database to.
const (
	wireGuardOnlyPeersDDLSQLite = `CREATE TABLE wireguard_only_peers(
  id integer PRIMARY KEY AUTOINCREMENT,
  name text UNIQUE NOT NULL,
  user_id integer NOT NULL,
  public_key text NOT NULL,
  allowed_ips text NOT NULL,
  endpoints text NOT NULL,
  ipv4 text,
  ipv6 text,
  extra_config text,

  created_at datetime,
  updated_at datetime,
  deleted_at datetime,

  CONSTRAINT fk_wireguard_only_peers_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
)`

	wireGuardConnectionsDDLSQLite = `CREATE TABLE node_wg_peer_connections(
  node_id integer NOT NULL,
  wg_peer_id integer NOT NULL,
  ipv4_masq_addr text,
  ipv6_masq_addr text,
  created_at datetime,

  PRIMARY KEY (node_id, wg_peer_id),
  CONSTRAINT fk_connections_node FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE CASCADE,
  CONSTRAINT fk_connections_wg_peer FOREIGN KEY(wg_peer_id) REFERENCES wireguard_only_peers(id) ON DELETE CASCADE,
  CONSTRAINT check_at_least_one_masq_addr CHECK (ipv4_masq_addr IS NOT NULL OR ipv6_masq_addr IS NOT NULL)
)`

	wireGuardOnlyPeersDDLPostgres = `CREATE TABLE wireguard_only_peers(
  id BIGSERIAL PRIMARY KEY,
  name text UNIQUE NOT NULL,
  user_id bigint NOT NULL,
  public_key text NOT NULL,
  allowed_ips text NOT NULL,
  endpoints text NOT NULL,
  ipv4 text,
  ipv6 text,
  extra_config text,

  created_at timestamp with time zone,
  updated_at timestamp with time zone,
  deleted_at timestamp with time zone,

  CONSTRAINT fk_wireguard_only_peers_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
)`

	wireGuardConnectionsDDLPostgres = `CREATE TABLE node_wg_peer_connections(
  node_id bigint NOT NULL,
  wg_peer_id bigint NOT NULL,
  ipv4_masq_addr text,
  ipv6_masq_addr text,
  created_at timestamp with time zone,

  PRIMARY KEY (node_id, wg_peer_id),
  CONSTRAINT fk_connections_node FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE CASCADE,
  CONSTRAINT fk_connections_wg_peer FOREIGN KEY(wg_peer_id) REFERENCES wireguard_only_peers(id) ON DELETE CASCADE,
  CONSTRAINT check_at_least_one_masq_addr CHECK (ipv4_masq_addr IS NOT NULL OR ipv6_masq_addr IS NOT NULL)
)`
)

// ensureWireGuardOnlyPeerTables creates the WireGuard-only peer and connection
// tables, and starts the peer IDs at [types.WireGuardOnlyPeerIDOffset] so they
// never meet a node's.
func ensureWireGuardOnlyPeerTables(tx *gorm.DB) error {
	if tx.Migrator().HasTable(&types.WireGuardOnlyPeer{}) {
		return nil
	}

	return tx.Transaction(func(tx *gorm.DB) error {
		isSQLite := tx.Name() == sqlite.DriverName

		peers, conns := wireGuardOnlyPeersDDLPostgres, wireGuardConnectionsDDLPostgres
		if isSQLite {
			peers, conns = wireGuardOnlyPeersDDLSQLite, wireGuardConnectionsDDLSQLite
		}

		err := tx.Exec(peers).Error
		if err != nil {
			return fmt.Errorf("creating wireguard_only_peers table: %w", err)
		}

		if isSQLite {
			err = tx.Exec(
				`INSERT INTO sqlite_sequence (name, seq) VALUES ('wireguard_only_peers', ?)`,
				types.WireGuardOnlyPeerIDOffset-1,
			).Error
		} else {
			// ALTER SEQUENCE takes no parameters; the offset is a constant.
			err = tx.Exec(fmt.Sprintf(
				`ALTER SEQUENCE wireguard_only_peers_id_seq RESTART WITH %d`,
				types.WireGuardOnlyPeerIDOffset,
			)).Error
		}

		if err != nil {
			return fmt.Errorf("starting wireguard_only_peers ids at the offset: %w", err)
		}

		err = tx.Exec(conns).Error
		if err != nil {
			return fmt.Errorf("creating node_wg_peer_connections table: %w", err)
		}

		return nil
	})
}
