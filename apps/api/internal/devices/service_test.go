package devices

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/payments"
	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
	"github.com/aexva/vpn/apps/api/internal/subscriptions"
	"github.com/aexva/vpn/apps/api/internal/tariffs"
	"github.com/aexva/vpn/apps/api/internal/users"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRegisterDevice(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	userID := registerUser(t, pool, "first")
	subscribe(t, pool, userID, 2)

	first, err := svc.Register(ctx, RegisterInput{
		UserID: userID, AppInstanceID: "install-a", Platform: "android", Name: "Phone",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.UserID != userID || first.Status != "active" || first.AppInstanceID != "install-a" ||
		first.Platform != "android" || first.Name != "Phone" || first.UnboundAt != nil || first.ID == "" {
		t.Fatalf("%+v", first)
	}

	again, err := svc.Register(ctx, RegisterInput{
		UserID: userID, AppInstanceID: "install-a", Platform: "android", Name: "Renamed",
	})
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != first.ID || again.Name != "Phone" {
		t.Fatalf("duplicate %+v", again)
	}
	if countDevices(t, pool, userID) != 1 {
		t.Fatal(countDevices(t, pool, userID))
	}

	if err := svc.Unbind(ctx, userID, first.ID); err != nil {
		t.Fatal(err)
	}
	rebound, err := svc.Register(ctx, RegisterInput{
		UserID: userID, AppInstanceID: "install-a", Platform: "ios", Name: "Tablet",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rebound.ID != first.ID || rebound.Status != "active" || rebound.Platform != "ios" ||
		rebound.Name != "Tablet" || rebound.UnboundAt != nil {
		t.Fatalf("rebind %+v", rebound)
	}

	second, err := svc.Register(ctx, RegisterInput{
		UserID: userID, AppInstanceID: "install-b", Platform: "android", Name: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.ID == first.ID || second.Name != "" || second.Status != "active" {
		t.Fatalf("second %+v", second)
	}

	_, err = svc.Register(ctx, RegisterInput{
		UserID: userID, AppInstanceID: "install-c", Platform: "android", Name: "Extra",
	})
	if !errors.Is(err, ErrDeviceLimit) {
		t.Fatalf("limit: %v", err)
	}
	if countDevices(t, pool, userID) != 2 {
		t.Fatal(countDevices(t, pool, userID))
	}
	_, err = pool.Exec(ctx, `
		INSERT INTO devices (
		    id, user_id, app_instance_id, platform, name, status, created_at, updated_at
		) VALUES (
		    gen_random_uuid(), $1, 'install-sql', 'android', '', 'active',
		    transaction_timestamp(), transaction_timestamp()
		)
	`, userID)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "devices_active_limit" {
		t.Fatalf("trigger: %v", err)
	}
}

func TestLoweredDeviceLimitKeepsExisting(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	userID := registerUser(t, pool, "lower")
	firstPurchase := subscribe(t, pool, userID, 2)
	var ids []string
	for _, instance := range []string{"wide-a", "wide-b"} {
		item, err := svc.Register(ctx, RegisterInput{
			UserID: userID, AppInstanceID: instance, Platform: "android", Name: instance,
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, item.ID)
	}
	shiftPeriodToPast(t, pool, firstPurchase.SubscriptionID, firstPurchase.ID)
	_, err := svc.Register(ctx, RegisterInput{
		UserID: userID, AppInstanceID: "wide-c", Platform: "android", Name: "Late",
	})
	if !errors.Is(err, ErrSubscriptionInactive) {
		t.Fatalf("outside period: %v", err)
	}
	subscribe(t, pool, userID, 1)
	var limit int
	if err := pool.QueryRow(ctx, `SELECT max_devices FROM subscriptions WHERE user_id = $1`, userID).Scan(&limit); err != nil {
		t.Fatal(err)
	}
	if limit != 1 {
		t.Fatalf("snapshot %d", limit)
	}
	kept, err := svc.List(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 2 || kept[0].ID != ids[0] || kept[1].ID != ids[1] || kept[0].Status != "active" || kept[1].Status != "active" {
		t.Fatalf("kept %+v", kept)
	}
	_, err = svc.Register(ctx, RegisterInput{
		UserID: userID, AppInstanceID: "wide-d", Platform: "android", Name: "More",
	})
	if !errors.Is(err, ErrDeviceLimit) {
		t.Fatalf("new registration: %v", err)
	}
	kept, err = svc.List(ctx, userID)
	if err != nil || len(kept) != 2 {
		t.Fatalf("after refusal %v %+v", err, kept)
	}
}

func TestRegisterRequiresLiveSubscription(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	idle := registerUser(t, pool, "idle")
	_, err := svc.Register(ctx, RegisterInput{
		UserID: idle, AppInstanceID: "idle-phone", Platform: "android", Name: "Idle",
	})
	if !errors.Is(err, ErrSubscriptionInactive) {
		t.Fatalf("no subscription: %v", err)
	}

	expired := registerUser(t, pool, "expired")
	purchase := subscribe(t, pool, expired, 1)
	if _, err := pool.Exec(ctx, `
		UPDATE subscriptions
		   SET status = 'expired', updated_at = transaction_timestamp()
		 WHERE id = $1
	`, purchase.SubscriptionID); err != nil {
		t.Fatal(err)
	}
	_, err = svc.Register(ctx, RegisterInput{
		UserID: expired, AppInstanceID: "expired-phone", Platform: "android", Name: "Old",
	})
	if !errors.Is(err, ErrSubscriptionInactive) {
		t.Fatalf("expired: %v", err)
	}

	blocked := registerUser(t, pool, "blocked")
	subscribe(t, pool, blocked, 1)
	if _, err := pool.Exec(ctx, `UPDATE users SET status = 'blocked' WHERE id = $1`, blocked); err != nil {
		t.Fatal(err)
	}
	_, err = svc.Register(ctx, RegisterInput{
		UserID: blocked, AppInstanceID: "blocked-phone", Platform: "android", Name: "Blocked",
	})
	if !errors.Is(err, ErrAccountUnavailable) {
		t.Fatalf("blocked: %v", err)
	}
}

func TestRegisterDoesNotTransferForeignInstance(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	owner := registerUser(t, pool, "owner")
	other := registerUser(t, pool, "other")
	subscribe(t, pool, owner, 2)
	subscribe(t, pool, other, 2)
	original, err := svc.Register(ctx, RegisterInput{
		UserID: owner, AppInstanceID: "shared-install", Platform: "android", Name: "Owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	created, err := svc.Register(ctx, RegisterInput{
		UserID: other, AppInstanceID: "shared-install", Platform: "android", Name: "Other",
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == original.ID || created.UserID != other || created.Name != "Other" {
		t.Fatalf("created %+v original %+v", created, original)
	}
	still, err := svc.List(ctx, owner)
	if err != nil || len(still) != 1 || still[0].ID != original.ID || still[0].UserID != owner || still[0].Name != "Owner" {
		t.Fatalf("owner list %v %+v", err, still)
	}
}

func TestListOwnsOnlyCallerDevices(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	owner := registerUser(t, pool, "list")
	other := registerUser(t, pool, "list-other")
	subscribe(t, pool, owner, 3)
	subscribe(t, pool, other, 1)
	var want []string
	for _, instance := range []string{"list-a", "list-b"} {
		item, err := svc.Register(ctx, RegisterInput{
			UserID: owner, AppInstanceID: instance, Platform: "android", Name: instance,
		})
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, item.ID)
	}
	if _, err := svc.Register(ctx, RegisterInput{
		UserID: other, AppInstanceID: "list-foreign", Platform: "android", Name: "Foreign",
	}); err != nil {
		t.Fatal(err)
	}
	first, err := svc.List(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.List(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 2 || first[0].ID != want[0] || first[1].ID != want[1] {
		t.Fatalf("order %+v", first)
	}
	if first[0].ID != second[0].ID || first[1].ID != second[1].ID || first[0].CreatedAt.After(first[1].CreatedAt) {
		t.Fatalf("unstable %+v %+v", first, second)
	}
	for _, item := range first {
		if item.UserID != owner {
			t.Fatalf("foreign device %+v", item)
		}
	}
}

func TestUnbindRevokesOnlyDeviceSessions(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	userID := registerUser(t, pool, "unbind")
	subscribe(t, pool, userID, 2)
	own, err := svc.Register(ctx, RegisterInput{
		UserID: userID, AppInstanceID: "unbind-own", Platform: "android", Name: "Own",
	})
	if err != nil {
		t.Fatal(err)
	}
	otherUser := registerUser(t, pool, "unbind-other")
	subscribe(t, pool, otherUser, 1)
	foreign, err := svc.Register(ctx, RegisterInput{
		UserID: otherUser, AppInstanceID: "unbind-foreign", Platform: "android", Name: "Foreign",
	})
	if err != nil {
		t.Fatal(err)
	}
	otherOwn, err := svc.Register(ctx, RegisterInput{
		UserID: userID, AppInstanceID: "unbind-kept", Platform: "android", Name: "Kept",
	})
	if err != nil {
		t.Fatal(err)
	}
	deviceSession := insertSession(t, pool, userID, &own.ID, "app")
	webSession := insertSession(t, pool, userID, nil, "web")
	otherDevice := insertSession(t, pool, userID, &otherOwn.ID, "app")

	if err := svc.Unbind(ctx, userID, foreign.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign unbind: %v", err)
	}
	if statusOf(t, pool, foreign.ID) != "active" {
		t.Fatal(statusOf(t, pool, foreign.ID))
	}
	if err := svc.Unbind(ctx, userID, own.ID); err != nil {
		t.Fatal(err)
	}
	if statusOf(t, pool, own.ID) != "unbound" {
		t.Fatal(statusOf(t, pool, own.ID))
	}
	if !sessionRevoked(t, pool, deviceSession) || sessionRevoked(t, pool, webSession) || sessionRevoked(t, pool, otherDevice) {
		t.Fatalf("revoked device %v web %v other %v",
			sessionRevoked(t, pool, deviceSession), sessionRevoked(t, pool, webSession), sessionRevoked(t, pool, otherDevice))
	}
	if err := svc.Unbind(ctx, userID, own.ID); err != nil {
		t.Fatalf("repeat: %v", err)
	}
	if statusOf(t, pool, own.ID) != "unbound" || sessionRevoked(t, pool, webSession) {
		t.Fatal("repeat changed another session")
	}
	_, err = svc.Register(ctx, RegisterInput{
		UserID: userID, AppInstanceID: "after-unbind", Platform: "android", Name: "Next",
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentRegisterFillsOneSlot(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	userID := registerUser(t, pool, "race")
	subscribe(t, pool, userID, 1)
	start := make(chan struct{})
	var group sync.WaitGroup
	errs := make(chan error, 2)
	for _, instance := range []string{"race-a", "race-b"} {
		group.Add(1)
		go func(instance string) {
			defer group.Done()
			<-start
			_, err := svc.Register(context.Background(), RegisterInput{
				UserID: userID, AppInstanceID: instance, Platform: "android", Name: instance,
			})
			errs <- err
		}(instance)
	}
	close(start)
	group.Wait()
	close(errs)
	var succeeded, limited int
	for err := range errs {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrDeviceLimit):
			limited++
		default:
			t.Fatalf("race: %v", err)
		}
	}
	if succeeded != 1 || limited != 1 || countDevices(t, pool, userID) != 1 {
		t.Fatalf("succeeded %d limited %d rows %d", succeeded, limited, countDevices(t, pool, userID))
	}
}

func TestDirectActivationRequiresCurrentSubscription(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	bare := registerUser(t, pool, "bare")
	expectConstraint(t, insertActiveDevice(pool, bare, "bare-phone"), "devices_subscription_required")
	if countDevices(t, pool, bare) != 0 {
		t.Fatal(countDevices(t, pool, bare))
	}

	owner := registerUser(t, pool, "ended")
	purchase := subscribe(t, pool, owner, 2)
	live, err := svc.Register(ctx, RegisterInput{
		UserID: owner, AppInstanceID: "ended-live", Platform: "android", Name: "Live",
	})
	if err != nil {
		t.Fatal(err)
	}
	insertUnboundDevice(t, pool, owner, "ended-old")
	if _, err := pool.Exec(ctx, `
		UPDATE subscriptions
		   SET status = 'expired', updated_at = transaction_timestamp()
		 WHERE id = $1
	`, purchase.SubscriptionID); err != nil {
		t.Fatal(err)
	}
	expectConstraint(t, insertActiveDevice(pool, owner, "ended-new"), "devices_subscription_required")
	_, err = pool.Exec(ctx, `
		UPDATE devices
		   SET status = 'active', unbound_at = NULL, updated_at = transaction_timestamp()
		 WHERE user_id = $1 AND app_instance_id = 'ended-old'
	`, owner)
	expectConstraint(t, err, "devices_subscription_required")
	var still string
	if err := pool.QueryRow(ctx, `
		SELECT status FROM devices WHERE user_id = $1 AND app_instance_id = 'ended-old'
	`, owner).Scan(&still); err != nil {
		t.Fatal(err)
	}
	if still != "unbound" {
		t.Fatalf("rebind status %s", still)
	}
	if err := svc.Unbind(ctx, owner, live.ID); err != nil {
		t.Fatalf("unbind after expiry: %v", err)
	}
	if statusOf(t, pool, live.ID) != "unbound" {
		t.Fatal(statusOf(t, pool, live.ID))
	}

	blocked := registerUser(t, pool, "blocked-sql")
	subscribe(t, pool, blocked, 1)
	if _, err := pool.Exec(ctx, `UPDATE users SET status = 'blocked' WHERE id = $1`, blocked); err != nil {
		t.Fatal(err)
	}
	expectConstraint(t, insertActiveDevice(pool, blocked, "blocked-sql"), "devices_user_blocked")
	if countDevices(t, pool, blocked) != 0 {
		t.Fatal(countDevices(t, pool, blocked))
	}
}

func TestConcurrentRebindRespectsDeviceLimit(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	userID := registerUser(t, pool, "rebind-race")
	subscribe(t, pool, userID, 1)
	insertUnboundDevice(t, pool, userID, "rebind-a")
	insertUnboundDevice(t, pool, userID, "rebind-b")

	succeeded, limited := raceRegisters(t, svc, userID, "rebind-a", "rebind-b")
	if succeeded != 1 || limited != 1 || countActive(t, pool, userID) != 1 {
		t.Fatalf("rebind succeeded %d limited %d active %d", succeeded, limited, countActive(t, pool, userID))
	}

	other := registerUser(t, pool, "mixed-race")
	subscribe(t, pool, other, 1)
	insertUnboundDevice(t, pool, other, "mixed-old")
	succeeded, limited = raceRegisters(t, svc, other, "mixed-old", "mixed-new")
	if succeeded != 1 || limited != 1 || countActive(t, pool, other) != 1 {
		t.Fatalf("mixed succeeded %d limited %d active %d", succeeded, limited, countActive(t, pool, other))
	}
}

func TestUnbindLeavesNoLiveDeviceSession(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	userID := registerUser(t, pool, "session-race")
	subscribe(t, pool, userID, 1)
	device, err := svc.Register(ctx, RegisterInput{
		UserID: userID, AppInstanceID: "session-phone", Platform: "android", Name: "Phone",
	})
	if err != nil {
		t.Fatal(err)
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT id FROM devices WHERE id = $1 FOR UPDATE`, device.ID); err != nil {
		t.Fatal(err)
	}
	early := insertSessionTx(t, tx, userID, device.ID)
	done := make(chan error, 1)
	go func() {
		done <- svc.Unbind(context.Background(), userID, device.ID)
	}()
	waitForUngrantedLock(t, pool, "devices")
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !sessionRevoked(t, pool, early) || statusOf(t, pool, device.ID) != "unbound" {
		t.Fatal("session survived unbind")
	}
	expectConstraint(t, insertSessionErr(pool, userID, device.ID), "user_sessions_device_active")
	if liveSessions(t, pool, device.ID) != 0 {
		t.Fatal(liveSessions(t, pool, device.ID))
	}

	secondUser := registerUser(t, pool, "session-hold")
	subscribe(t, pool, secondUser, 1)
	second, err := svc.Register(ctx, RegisterInput{
		UserID: secondUser, AppInstanceID: "session-hold", Platform: "android", Name: "Hold",
	})
	if err != nil {
		t.Fatal(err)
	}
	hold, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Release()
	holdTx, err := hold.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holdTx.Rollback(ctx)
	if _, err := holdTx.Exec(ctx, `SELECT id FROM devices WHERE id = $1 FOR UPDATE`, second.ID); err != nil {
		t.Fatal(err)
	}
	insertDone := make(chan error, 1)
	go func() {
		insertDone <- insertSessionErr(pool, secondUser, second.ID)
	}()
	waitForUngrantedLock(t, pool, "user_sessions")
	if _, err := holdTx.Exec(ctx, `
		UPDATE devices
		   SET status = 'unbound',
		       unbound_at = transaction_timestamp(),
		       updated_at = transaction_timestamp()
		 WHERE id = $1
	`, second.ID); err != nil {
		t.Fatal(err)
	}
	if err := holdTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	expectConstraint(t, <-insertDone, "user_sessions_device_active")
	if liveSessions(t, pool, second.ID) != 0 || statusOf(t, pool, second.ID) != "unbound" {
		t.Fatal("late session attached")
	}
}

func TestRegisterWaitsForUserBlock(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	userID := registerUser(t, pool, "block-race")
	subscribe(t, pool, userID, 1)
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := svc.Register(context.Background(), RegisterInput{
			UserID: userID, AppInstanceID: "block-race-phone", Platform: "android", Name: "Race",
		})
		done <- err
	}()
	waitForUngrantedLock(t, pool, "users")
	if _, err := tx.Exec(ctx, `
		UPDATE users
		   SET status = 'blocked', updated_at = transaction_timestamp()
		 WHERE id = $1
	`, userID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrAccountUnavailable) {
		t.Fatalf("register: %v", err)
	}
	if countDevices(t, pool, userID) != 0 {
		t.Fatal(countDevices(t, pool, userID))
	}
}

func TestSessionKeepsDeviceOwnerAndRevocation(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	owner := registerUser(t, pool, "session-owner")
	other := registerUser(t, pool, "session-other")
	subscribe(t, pool, owner, 2)
	subscribe(t, pool, other, 1)
	own, err := svc.Register(ctx, RegisterInput{
		UserID: owner, AppInstanceID: "owned-phone", Platform: "android", Name: "Own",
	})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := svc.Register(ctx, RegisterInput{
		UserID: other, AppInstanceID: "foreign-phone", Platform: "android", Name: "Foreign",
	})
	if err != nil {
		t.Fatal(err)
	}
	expectConstraint(t, insertSessionErr(pool, owner, foreign.ID), "user_sessions_device_active")
	if liveSessions(t, pool, foreign.ID) != 0 {
		t.Fatal("foreign device accepted a session")
	}

	live := insertSession(t, pool, owner, &own.ID, "app")
	if _, err := pool.Exec(ctx, `
		UPDATE user_sessions
		   SET last_used_at = transaction_timestamp()
		 WHERE id = $1
	`, live); err != nil {
		t.Fatalf("live update: %v", err)
	}
	insertUnboundDevice(t, pool, owner, "parked-phone")
	var parked string
	if err := pool.QueryRow(ctx, `
		SELECT id::text FROM devices WHERE user_id = $1 AND app_instance_id = 'parked-phone'
	`, owner).Scan(&parked); err != nil {
		t.Fatal(err)
	}
	expectConstraint(t, insertSessionErr(pool, owner, parked), "user_sessions_device_active")

	if err := svc.Unbind(ctx, owner, own.ID); err != nil {
		t.Fatal(err)
	}
	if !sessionRevoked(t, pool, live) {
		t.Fatal("unbind left a live session")
	}
	_, err = pool.Exec(ctx, `
		UPDATE user_sessions
		   SET revoked_at = NULL,
		       last_used_at = transaction_timestamp()
		 WHERE id = $1
	`, live)
	expectConstraint(t, err, "user_sessions_revoked")
	if !sessionRevoked(t, pool, live) {
		t.Fatal("revoked session was restored")
	}
	_, err = pool.Exec(ctx, `UPDATE user_sessions SET device_id = NULL WHERE id = $1`, live)
	expectConstraint(t, err, "user_sessions_revoked")
	var bound string
	if err := pool.QueryRow(ctx, `SELECT device_id::text FROM user_sessions WHERE id = $1`, live).Scan(&bound); err != nil {
		t.Fatal(err)
	}
	if bound != own.ID || !sessionRevoked(t, pool, live) {
		t.Fatal("revoked session was detached")
	}

	auth := users.NewService(users.NewStore(pool), slog.New(slog.DiscardHandler), users.Options{})
	email := strings.ReplaceAll(t.Name(), "/", "_") + "-refresh-" + fmt.Sprint(time.Now().UnixNano()) + "@example.com"
	issued, err := auth.Register(ctx, email, "correct-horse", "app", "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	subscribe(t, pool, issued.UserID, 1)
	phone, err := svc.Register(ctx, RegisterInput{
		UserID: issued.UserID, AppInstanceID: "refresh-phone", Platform: "android", Name: "Refresh",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE user_sessions SET device_id = $1 WHERE id = $2`, phone.ID, issued.SessionID); err != nil {
		t.Fatal(err)
	}
	if err := svc.Unbind(ctx, issued.UserID, phone.ID); err != nil {
		t.Fatal(err)
	}
	_, err = auth.Refresh(ctx, users.RefreshInput{RefreshToken: issued.RefreshToken, IP: "203.0.113.10"})
	var apiErr *httpapi.Error
	if !errors.As(err, &apiErr) || apiErr.Code != "unauthenticated" {
		t.Fatalf("refresh: %v", err)
	}
	if !sessionRevoked(t, pool, issued.SessionID) {
		t.Fatal("refresh restored the session")
	}
}

func TestSessionUpdateLosesToUnbind(t *testing.T) {
	pool := requirePool(t)
	svc := NewService(pool)
	ctx := context.Background()
	userID := registerUser(t, pool, "update-race")
	subscribe(t, pool, userID, 1)
	device, err := svc.Register(ctx, RegisterInput{
		UserID: userID, AppInstanceID: "update-phone", Platform: "android", Name: "Phone",
	})
	if err != nil {
		t.Fatal(err)
	}
	sessionID := insertSession(t, pool, userID, &device.ID, "app")
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT id FROM devices WHERE id = $1 FOR UPDATE`, device.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE devices
		   SET status = 'unbound',
		       unbound_at = transaction_timestamp(),
		       updated_at = transaction_timestamp()
		 WHERE id = $1
	`, device.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := pool.Exec(context.Background(), `
			UPDATE user_sessions
			   SET revoked_at = NULL,
			       last_used_at = transaction_timestamp()
			 WHERE id = $1
		`, sessionID)
		done <- err
	}()
	waitForUngrantedLock(t, pool, "user_sessions")
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	expectConstraint(t, <-done, "user_sessions_revoked")
	if !sessionRevoked(t, pool, sessionID) || statusOf(t, pool, device.ID) != "unbound" {
		t.Fatal("session stayed live")
	}
	if err := svc.Unbind(ctx, userID, device.ID); err != nil {
		t.Fatalf("repeat unbind: %v", err)
	}
}

func registerUser(t *testing.T, pool *pgxpool.Pool, name string) string {
	t.Helper()
	auth := users.NewService(users.NewStore(pool), slog.New(slog.DiscardHandler), users.Options{})
	email := strings.ReplaceAll(t.Name(), "/", "_") + "-" + name + "-" + fmt.Sprint(time.Now().UnixNano()) + "@example.com"
	issued, err := auth.Register(context.Background(), email, "correct-horse", "app", "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	return issued.UserID
}

func subscribe(t *testing.T, pool *pgxpool.Pool, userID string, maxDevices int) subscriptions.Purchase {
	t.Helper()
	ctx := context.Background()
	code := fmt.Sprintf("dev-%d-%d", maxDevices, time.Now().UnixNano())
	tariff, err := tariffs.NewService(pool).Create(ctx, tariffs.CreateInput{
		Code: code, Name: code, Currency: "RUB", DurationUnit: "month", PriceMinor: 1000,
		DurationCount: 1, MaxDevices: maxDevices, MaxConcurrentConnections: 2, IsPublic: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := payments.NewService(pool, users.NewStore(pool), tariffs.NewService(pool), subscriptions.NewService(pool))
	order, err := svc.CreateOrder(ctx, payments.CreateInput{
		UserID: userID, TariffID: tariff.ID, IdempotencyKey: code, Provider: "desk",
	})
	if err != nil {
		t.Fatal(err)
	}
	purchase, err := svc.Confirm(ctx, payments.ConfirmInput{
		OrderID: order.ID, Provider: order.Provider, ProviderPaymentID: "pay-" + code,
		ProviderStatus: "succeeded", PriceMinor: order.PriceMinor, Currency: order.Currency,
		TariffCode: order.TariffCode,
	})
	if err != nil {
		t.Fatal(err)
	}
	return purchase
}

func insertSession(t *testing.T, pool *pgxpool.Pool, userID string, deviceID *string, clientType string) string {
	t.Helper()
	var id string
	err := pool.QueryRow(context.Background(), `
		INSERT INTO user_sessions (
		    id, user_id, client_type, access_token_hash, refresh_token_hash,
		    access_expires_at, refresh_expires_at, csrf_secret_hash,
		    created_at, last_used_at, device_id
		) VALUES (
		    gen_random_uuid(), $1, $2,
		    decode(replace(gen_random_uuid()::text, '-', ''), 'hex'),
		    decode(replace(gen_random_uuid()::text, '-', ''), 'hex'),
		    transaction_timestamp() + interval '15 minutes',
		    transaction_timestamp() + interval '30 days',
		    decode(replace(gen_random_uuid()::text, '-', ''), 'hex'),
		    transaction_timestamp(), transaction_timestamp(), $3
		)
		RETURNING id::text
	`, userID, clientType, deviceID).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func insertActiveDevice(pool *pgxpool.Pool, userID, instance string) error {
	_, err := pool.Exec(context.Background(), `
		INSERT INTO devices (
		    id, user_id, app_instance_id, platform, name, status, created_at, updated_at
		) VALUES (
		    gen_random_uuid(), $1, $2, 'android', '', 'active',
		    transaction_timestamp(), transaction_timestamp()
		)
	`, userID, instance)
	return err
}

func insertUnboundDevice(t *testing.T, pool *pgxpool.Pool, userID, instance string) {
	t.Helper()
	_, err := pool.Exec(context.Background(), `
		INSERT INTO devices (
		    id, user_id, app_instance_id, platform, name, status, created_at, updated_at, unbound_at
		) VALUES (
		    gen_random_uuid(), $1, $2, 'android', '', 'unbound',
		    transaction_timestamp(), transaction_timestamp(), transaction_timestamp()
		)
	`, userID, instance)
	if err != nil {
		t.Fatal(err)
	}
}

func raceRegisters(t *testing.T, svc *Service, userID, first, second string) (int, int) {
	t.Helper()
	start := make(chan struct{})
	var group sync.WaitGroup
	errs := make(chan error, 2)
	for _, instance := range []string{first, second} {
		group.Add(1)
		go func(instance string) {
			defer group.Done()
			<-start
			_, err := svc.Register(context.Background(), RegisterInput{
				UserID: userID, AppInstanceID: instance, Platform: "android", Name: instance,
			})
			errs <- err
		}(instance)
	}
	close(start)
	group.Wait()
	close(errs)
	var succeeded, limited int
	for err := range errs {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrDeviceLimit):
			limited++
		default:
			t.Fatalf("race: %v", err)
		}
	}
	return succeeded, limited
}

func insertSessionTx(t *testing.T, tx pgx.Tx, userID, deviceID string) string {
	t.Helper()
	var id string
	err := tx.QueryRow(context.Background(), `
		INSERT INTO user_sessions (
		    id, user_id, client_type, access_token_hash, refresh_token_hash,
		    access_expires_at, refresh_expires_at, csrf_secret_hash,
		    created_at, last_used_at, device_id
		) VALUES (
		    gen_random_uuid(), $1, 'app',
		    decode(replace(gen_random_uuid()::text, '-', ''), 'hex'),
		    decode(replace(gen_random_uuid()::text, '-', ''), 'hex'),
		    transaction_timestamp() + interval '15 minutes',
		    transaction_timestamp() + interval '30 days',
		    decode(replace(gen_random_uuid()::text, '-', ''), 'hex'),
		    transaction_timestamp(), transaction_timestamp(), $2
		)
		RETURNING id::text
	`, userID, deviceID).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func insertSessionErr(pool *pgxpool.Pool, userID, deviceID string) error {
	_, err := pool.Exec(context.Background(), `
		INSERT INTO user_sessions (
		    id, user_id, client_type, access_token_hash, refresh_token_hash,
		    access_expires_at, refresh_expires_at, csrf_secret_hash,
		    created_at, last_used_at, device_id
		) VALUES (
		    gen_random_uuid(), $1, 'app',
		    decode(replace(gen_random_uuid()::text, '-', ''), 'hex'),
		    decode(replace(gen_random_uuid()::text, '-', ''), 'hex'),
		    transaction_timestamp() + interval '15 minutes',
		    transaction_timestamp() + interval '30 days',
		    decode(replace(gen_random_uuid()::text, '-', ''), 'hex'),
		    transaction_timestamp(), transaction_timestamp(), $2
		)
	`, userID, deviceID)
	return err
}

func countActive(t *testing.T, pool *pgxpool.Pool, userID string) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(context.Background(), `
		SELECT count(*) FROM devices WHERE user_id = $1 AND status = 'active'
	`, userID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func liveSessions(t *testing.T, pool *pgxpool.Pool, deviceID string) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(context.Background(), `
		SELECT count(*) FROM user_sessions WHERE device_id = $1 AND revoked_at IS NULL
	`, deviceID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func waitForUngrantedLock(t *testing.T, pool *pgxpool.Pool, table string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var waiting int
		err := pool.QueryRow(context.Background(), `
			SELECT count(*)
			  FROM pg_locks l
			  JOIN pg_stat_activity a ON a.pid = l.pid
			 WHERE NOT l.granted
			   AND a.datname = current_database()
			   AND a.query ILIKE '%' || $1 || '%'
		`, table).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no waiter for %s", table)
}

func expectConstraint(t *testing.T, err error, name string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != name {
		t.Fatalf("%s: %v", name, err)
	}
}

func countDevices(t *testing.T, pool *pgxpool.Pool, userID string) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM devices WHERE user_id = $1`, userID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func statusOf(t *testing.T, pool *pgxpool.Pool, deviceID string) string {
	t.Helper()
	var status string
	if err := pool.QueryRow(context.Background(), `SELECT status FROM devices WHERE id = $1`, deviceID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	return status
}

func sessionRevoked(t *testing.T, pool *pgxpool.Pool, sessionID string) bool {
	t.Helper()
	var revoked bool
	if err := pool.QueryRow(context.Background(), `SELECT revoked_at IS NOT NULL FROM user_sessions WHERE id = $1`, sessionID).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	return revoked
}

func shiftPeriodToPast(t *testing.T, pool *pgxpool.Pool, subscriptionID, purchaseID string) {
	t.Helper()
	ctx := context.Background()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `ALTER TABLE subscription_purchases ENABLE TRIGGER subscription_purchases_immutable_bud`)
		_, _ = pool.Exec(context.Background(), `ALTER TABLE subscriptions ENABLE TRIGGER subscriptions_align_au`)
	})
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `ALTER TABLE subscription_purchases DISABLE TRIGGER subscription_purchases_immutable_bud`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE subscriptions DISABLE TRIGGER subscriptions_align_au`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `
		WITH bounds AS (
		    SELECT statement_timestamp() - interval '2 hours' AS period_start,
		           statement_timestamp() - interval '1 second' AS period_end
		)
		UPDATE subscription_purchases p
		   SET period_start = b.period_start,
		       period_end = b.period_end
		  FROM bounds b
		 WHERE p.id = $1
	`, purchaseID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE subscriptions s
		   SET period_start = p.period_start,
		       period_end = p.period_end
		  FROM subscription_purchases p
		 WHERE s.id = $1
		   AND p.id = $2
	`, subscriptionID, purchaseID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE subscription_purchases ENABLE TRIGGER subscription_purchases_immutable_bud`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE subscriptions ENABLE TRIGGER subscriptions_align_au`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
