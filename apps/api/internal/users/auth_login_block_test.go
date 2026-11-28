package users

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/platform/testdb"
)

func TestLoginWaitsForBlock(t *testing.T) {
	requireAuthTestDatabase(t)
	h := newHarness(t, Options{})
	const email = "login-waits@example.com"
	created := registerApp(t, h, email)
	before := sessionCount(t, created.UserID)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	loginReady := make(chan struct{})
	releaseLogin := make(chan struct{})
	unblockLogin := closeOnce(releaseLogin)
	defer unblockLogin()
	blockReady := make(chan struct{})
	releaseBlock := make(chan struct{})
	unblockBlock := closeOnce(releaseBlock)
	defer unblockBlock()

	h.svc.beforeLoginLock = func() {
		close(loginReady)
		select {
		case <-releaseLogin:
		case <-ctx.Done():
		}
	}
	h.svc.afterUserLock = func() {
		close(blockReady)
		select {
		case <-releaseBlock:
		case <-ctx.Done():
		}
	}

	loginDone := make(chan loginResult, 1)
	go func() {
		issued, err := h.svc.Login(ctx, email, "correct-horse", clientApp, "203.0.113.21")
		loginDone <- loginResult{issued: issued, err: err}
	}()
	select {
	case <-loginReady:
	case <-ctx.Done():
		t.Fatal("login did not reach the password check")
	}

	blockDone := make(chan error, 1)
	go func() {
		blockDone <- h.svc.Block(ctx, created.UserID)
	}()
	select {
	case <-blockReady:
	case <-ctx.Done():
		t.Fatal("block did not lock the user")
	}

	unblockLogin()
	waitForUserRowLock(t, ctx)
	unblockBlock()

	logged := <-loginDone
	if logged.err != errInvalid || logged.issued.AccessToken != "" {
		t.Fatalf("login created a session after block: %v %+v", logged.err, logged.issued)
	}
	if err := <-blockDone; err != nil {
		t.Fatalf("block: %v", err)
	}
	h.svc.beforeLoginLock = nil
	h.svc.afterUserLock = nil
	if sessionCount(t, created.UserID) != before {
		t.Fatalf("session count changed from %d", before)
	}
	assertSessionStaysDead(t, h, created.AccessToken, created.RefreshToken)
}

func TestLoginLockPrecedesBlock(t *testing.T) {
	requireAuthTestDatabase(t)
	h := newHarness(t, Options{})
	const email = "login-first@example.com"
	earlier := registerApp(t, h, email)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	loginReady := make(chan struct{})
	releaseLogin := make(chan struct{})
	unblockLogin := closeOnce(releaseLogin)
	defer unblockLogin()

	h.svc.afterLoginLock = func() {
		close(loginReady)
		select {
		case <-releaseLogin:
		case <-ctx.Done():
		}
	}

	loginDone := make(chan loginResult, 1)
	go func() {
		issued, err := h.svc.Login(ctx, email, "correct-horse", clientApp, "203.0.113.22")
		loginDone <- loginResult{issued: issued, err: err}
	}()
	select {
	case <-loginReady:
	case <-ctx.Done():
		t.Fatal("login did not lock the user")
	}

	blockDone := make(chan error, 1)
	go func() {
		blockDone <- h.svc.Block(ctx, earlier.UserID)
	}()
	waitForUserRowLock(t, ctx)
	unblockLogin()

	logged := <-loginDone
	if logged.err != nil || logged.issued.AccessToken == "" {
		t.Fatalf("login under the user lock: %v", logged.err)
	}
	if err := <-blockDone; err != nil {
		t.Fatalf("block: %v", err)
	}
	h.svc.afterLoginLock = nil

	assertSessionStaysDead(t, h, earlier.AccessToken, earlier.RefreshToken)
	assertSessionStaysDead(t, h, logged.issued.AccessToken, logged.issued.RefreshToken)
	if err := h.svc.Activate(t.Context(), earlier.UserID); err != nil {
		t.Fatal(err)
	}
	assertSessionStaysDead(t, h, earlier.AccessToken, earlier.RefreshToken)
	assertSessionStaysDead(t, h, logged.issued.AccessToken, logged.issued.RefreshToken)

	fresh := loginApp(t, h, email)
	if fresh.AccessToken == "" || fresh.AccessToken == earlier.AccessToken || fresh.AccessToken == logged.issued.AccessToken {
		t.Fatal("activation did not allow a distinct login")
	}
	if _, err := h.svc.Me(t.Context(), fresh.AccessToken); err != nil {
		t.Fatalf("new login after activation: %v", err)
	}
}

func requireAuthTestDatabase(t *testing.T) {
	t.Helper()
	if testPool == nil {
		t.Skip("DATABASE_URL is not set")
	}
	var name string
	if err := testPool.QueryRow(context.Background(), `SELECT current_database()`).Scan(&name); err != nil {
		fmt.Fprintf(os.Stderr, "refusing tests: current_database: %v\n", err)
		os.Exit(1)
	}
	if name != testdb.Users {
		fmt.Fprintf(os.Stderr, "refusing tests: current_database() = %q\n", name)
		os.Exit(1)
	}
	t.Logf("current_database=%s", name)
}

func waitForUserRowLock(t *testing.T, ctx context.Context) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		err := testPool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM pg_locks waiting
				JOIN pg_stat_activity waiter ON waiter.pid = waiting.pid
				JOIN pg_locks blocking
					ON blocking.locktype = waiting.locktype
					AND blocking.transactionid = waiting.transactionid
					AND blocking.granted
					AND NOT waiting.granted
					AND blocking.pid <> waiting.pid
				JOIN pg_stat_activity holder ON holder.pid = blocking.pid
				WHERE waiting.locktype = 'transactionid'
					AND waiter.datname = current_database()
					AND holder.datname = current_database()
					AND waiter.wait_event_type = 'Lock'
					AND holder.state = 'idle in transaction'
					AND waiter.query LIKE '%FROM users%'
					AND waiter.query LIKE '%FOR UPDATE%'
					AND holder.query LIKE '%FROM users%'
					AND holder.query LIKE '%FOR UPDATE%'
			)`).Scan(&waiting)
		if err != nil {
			t.Fatalf("lock observation: %v\n%s", err, lockDiagnostics())
		}
		if waiting {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("user row lock wait was not observed\n%s", lockDiagnostics())
}

func lockDiagnostics() string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var activity, locks string
	_ = testPool.QueryRow(ctx, `
		SELECT coalesce(string_agg(format(
			'pid=%s state=%s wait=%s/%s q=%s',
			pid, state, wait_event_type, wait_event,
			left(regexp_replace(query, '\s+', ' ', 'g'), 160)
		), ' || '), '')
		FROM pg_stat_activity
		WHERE datname = current_database() AND pid <> pg_backend_pid()`).Scan(&activity)
	_ = testPool.QueryRow(ctx, `
		SELECT coalesce(string_agg(format(
			'%s %s granted=%s pid=%s xid=%s',
			l.locktype, l.mode, l.granted, l.pid, l.transactionid
		), ' | '), '')
		FROM pg_locks l
		JOIN pg_stat_activity a ON a.pid = l.pid
		WHERE a.datname = current_database()
			AND l.locktype IN ('transactionid', 'tuple')`).Scan(&locks)
	return "activity: " + activity + "\nlocks: " + locks
}

func assertSessionStaysDead(t *testing.T, h *harness, access, refresh string) {
	t.Helper()
	row := sessionByAccess(t, access)
	if row.RevokedAt == nil {
		t.Fatal("session is not revoked")
	}
	if _, err := h.svc.Me(t.Context(), access); err == nil {
		t.Fatal("revoked access works")
	}
	if _, err := h.svc.Refresh(t.Context(), RefreshInput{RefreshToken: refresh}); err == nil {
		t.Fatal("revoked refresh works")
	}
}

func closeOnce(ch chan struct{}) func() {
	var once sync.Once
	return func() {
		once.Do(func() { close(ch) })
	}
}

type loginResult struct {
	issued Issued
	err    error
}
