package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/dertown/network-control-centre/internal/dhcp"
)

// collectDHCP reads one DHCP server and stores its scopes and leases.
func (p *Poller) collectDHCP(ctx context.Context, t *Target) (*dhcp.Inventory, error) {
	prov, err := dhcp.Get(t.Kind)
	if err != nil {
		return nil, err
	}
	creds, err := p.Vault.Get(ctx, t.SecretPath)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	inv, err := prov.Read(cctx, DHCPServer(t), creds)
	if err != nil {
		return nil, err
	}
	if _, ok := prov.(dhcp.Releaser); !ok {
		inv.CanRelease = false
	}
	if _, ok := prov.(dhcp.Reserver); !ok {
		inv.CanReserve = false
	}
	inv.TakenAt = time.Now().UTC()
	if err := SaveDHCP(ctx, p.DB, t.ID, inv); err != nil {
		return nil, err
	}
	p.noteDHCPHosts(ctx, t, inv)
	return inv, nil
}

// DHCPServer converts a stored target for the DHCP providers.
func DHCPServer(t *Target) dhcp.Server {
	return dhcp.Server{ID: t.ID, Name: t.Name, Kind: t.Kind, Address: t.Address, Options: t.Options}
}

// SaveDHCP replaces the stored read of one DHCP server.
func SaveDHCP(ctx context.Context, db *sql.DB, targetID int64, inv *dhcp.Inventory) error {
	b, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO dhcp_inventory (target_id, taken_at, data) VALUES (?,?,?)
		ON CONFLICT(target_id) DO UPDATE SET taken_at = excluded.taken_at, data = excluded.data`,
		targetID, inv.TakenAt.Format(time.RFC3339Nano), string(b))
	return err
}

// DHCPEntry is the latest read of one DHCP server.
type DHCPEntry struct {
	TargetID  int64
	Inventory dhcp.Inventory
}

// LatestDHCP returns the stored read of every enabled DHCP server.
func LatestDHCP(ctx context.Context, db *sql.DB) ([]DHCPEntry, error) {
	rows, err := db.QueryContext(ctx, `SELECT d.target_id, d.data FROM dhcp_inventory d JOIN targets t ON t.id = d.target_id
		WHERE t.enabled = 1 ORDER BY t.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DHCPEntry
	for rows.Next() {
		var e DHCPEntry
		var raw string
		if err := rows.Scan(&e.TargetID, &raw); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(raw), &e.Inventory) == nil {
			out = append(out, e)
		}
	}
	return out, rows.Err()
}

// DHCPFor returns the stored read of one DHCP server, or nil.
func DHCPFor(ctx context.Context, db *sql.DB, targetID int64) (*dhcp.Inventory, error) {
	var raw string
	err := db.QueryRowContext(ctx, `SELECT data FROM dhcp_inventory WHERE target_id = ?`, targetID).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var inv dhcp.Inventory
	if err := json.Unmarshal([]byte(raw), &inv); err != nil {
		return nil, err
	}
	return &inv, nil
}
