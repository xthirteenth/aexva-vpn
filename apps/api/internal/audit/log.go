package audit

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DB is the subset of the pool and a transaction used to append a row.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Event is a security record. Fields must not contain secrets.
type Event struct {
	ActorType  string
	ActorID    *string
	Action     string
	EntityType string
	EntityID   *string
	Fields     map[string]string
	IP         string
	At         time.Time
}

var allowedFields = map[string]struct{}{
	"reason":      {},
	"client_type": {},
	"scope":       {},
}

// Write appends one audit row. The caller owns the transaction.
func Write(ctx context.Context, db DB, event Event) error {
	for key := range event.Fields {
		if _, ok := allowedFields[key]; !ok {
			return fmt.Errorf("audit field %q is not allowed", key)
		}
	}
	var payload []byte
	if len(event.Fields) > 0 {
		var err error
		payload, err = json.Marshal(event.Fields)
		if err != nil {
			return err
		}
	}
	var ip any
	if event.IP != "" {
		ip = event.IP
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	_, err = db.Exec(ctx, `
		INSERT INTO audit_log (
			id, actor_type, actor_id, action, entity_type, entity_id, after, ip, created_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9
		)`,
		id,
		event.ActorType,
		event.ActorID,
		event.Action,
		event.EntityType,
		event.EntityID,
		payload,
		ip,
		event.At,
	)
	if err != nil {
		return fmt.Errorf("insert audit: %w", err)
	}
	return nil
}

func randomUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// Ensure pgx.Tx satisfies DB at compile time.
var _ DB = pgx.Tx(nil)
