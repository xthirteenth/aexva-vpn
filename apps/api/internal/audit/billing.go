package audit

import (
	"context"
	"encoding/json"
	"fmt"
)

// Change is a billing record written in the caller's transaction.
// CreatedAt is transaction_timestamp() of that transaction.
type Change struct {
	ActorType  string
	ActorID    *string
	Action     string
	EntityType string
	EntityID   *string
	Before     map[string]string
	After      map[string]string
	IP         string
}

var allowedBillingFields = map[string]struct{}{
	"reason":                     {},
	"tariff_code":                {},
	"order_status":               {},
	"currency":                   {},
	"price_minor":                {},
	"duration_unit":              {},
	"duration_count":             {},
	"max_devices":                {},
	"max_concurrent_connections": {},
}

// WriteBilling appends one billing audit row. The caller owns the transaction.
// It does not open a transaction and does not call Write.
func WriteBilling(ctx context.Context, db DB, change Change) error {
	if err := billingFields(change.Before); err != nil {
		return err
	}
	if err := billingFields(change.After); err != nil {
		return err
	}
	before, err := billingPayload(change.Before)
	if err != nil {
		return err
	}
	after, err := billingPayload(change.After)
	if err != nil {
		return err
	}
	var ip any
	if change.IP != "" {
		ip = change.IP
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	_, err = db.Exec(ctx, `
		INSERT INTO audit_log (
			id, actor_type, actor_id, action, entity_type, entity_id,
			before, after, ip, created_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, transaction_timestamp()
		)`,
		id,
		change.ActorType,
		change.ActorID,
		change.Action,
		change.EntityType,
		change.EntityID,
		before,
		after,
		ip,
	)
	if err != nil {
		return fmt.Errorf("insert billing audit: %w", err)
	}
	return nil
}

func billingFields(fields map[string]string) error {
	for key := range fields {
		if _, ok := allowedBillingFields[key]; !ok {
			return fmt.Errorf("audit field %q is not allowed", key)
		}
	}
	return nil
}

func billingPayload(fields map[string]string) (any, error) {
	if len(fields) == 0 {
		return nil, nil
	}
	payload, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	return payload, nil
}
