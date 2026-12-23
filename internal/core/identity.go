package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/dertown/network-control-centre/internal/identity"
)

// identityReadEvery is how often a directory is read in full. Every poll in between only
// checks the connection, so a large directory isn't listed every 30 seconds.
const identityReadEvery = 10 * time.Minute

// checkIdentity checks an identity connection, and reads its directory when the stored read is
// missing or older than identityReadEvery. It returns the status line.
func (p *Poller) checkIdentity(ctx context.Context, t *Target) (string, error) {
	prov, err := identity.Get(t.Kind)
	if err != nil {
		return "", err
	}
	creds, err := p.Vault.Get(ctx, t.SecretPath)
	if err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	tg := IdentityTarget(t)
	var res *identity.Result
	prev, _ := IdentityFor(ctx, p.DB, t.ID)
	if prev == nil || time.Since(prev.TakenAt) > identityReadEvery {
		res, err = prov.Read(cctx, tg, creds)
	} else {
		res, err = prov.Test(cctx, tg, creds)
	}
	if res != nil && len(res.OptionUpdates) > 0 {
		if merr := p.Targets.MergeOptions(ctx, t.ID, res.OptionUpdates); merr != nil && err == nil {
			err = merr
		}
	}
	if err != nil {
		return "", err
	}
	if res.Directory != nil {
		if err := SaveIdentity(ctx, p.DB, t.ID, res.Directory, res.Info); err != nil {
			return "", err
		}
	}
	return res.Info, nil
}

// IdentityTarget converts a stored target for the identity providers.
func IdentityTarget(t *Target) identity.Target {
	return identity.Target{ID: t.ID, Name: t.Name, Kind: t.Kind, Address: t.Address, Options: t.Options}
}

// storedIdentity is the JSON kept per connection: the directory and the status line.
type storedIdentity struct {
	identity.Directory
	Info string `json:"info"`
}

// SaveIdentity replaces the stored read of one identity connection.
func SaveIdentity(ctx context.Context, db *sql.DB, targetID int64, d *identity.Directory, info string) error {
	b, err := json.Marshal(storedIdentity{Directory: *d, Info: info})
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO identity_inventory (target_id, taken_at, data) VALUES (?,?,?)
		ON CONFLICT(target_id) DO UPDATE SET taken_at = excluded.taken_at, data = excluded.data`,
		targetID, d.TakenAt.Format(time.RFC3339Nano), string(b))
	return err
}

// IdentityFor returns the stored read of one connection, or nil.
func IdentityFor(ctx context.Context, db *sql.DB, targetID int64) (*identity.Directory, error) {
	d, _, err := identityWithInfo(ctx, db, targetID)
	return d, err
}

func identityWithInfo(ctx context.Context, db *sql.DB, targetID int64) (*identity.Directory, string, error) {
	var raw string
	err := db.QueryRowContext(ctx, `SELECT data FROM identity_inventory WHERE target_id = ?`, targetID).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var s storedIdentity
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return nil, "", nil
	}
	return &s.Directory, s.Info, nil
}

// IdentityInfoFor returns the stored read and its status line.
func IdentityInfoFor(ctx context.Context, db *sql.DB, targetID int64) (*identity.Directory, string, error) {
	return identityWithInfo(ctx, db, targetID)
}
