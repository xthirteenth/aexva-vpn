package users

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/audit"
	"github.com/aexva/vpn/apps/api/internal/platform/crypto"
)

func TestRefreshAndBlockDoNotDeadlock(t *testing.T) {
	h := newHarness(t, Options{})
	created := registerApp(t, h, "deadlock@example.com")

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	refreshLocked := make(chan struct{})
	releaseRefresh := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseRefresh) }) }
	defer release()
	userLocked := make(chan struct{})

	h.svc.afterSessionLock = func() {
		close(refreshLocked)
		select {
		case <-releaseRefresh:
		case <-ctx.Done():
		}
	}
	h.svc.afterUserLock = func() {
		close(userLocked)
	}

	type refreshResult struct {
		issued Issued
		err    error
	}
	refreshDone := make(chan refreshResult, 1)
	go func() {
		issued, err := h.svc.Refresh(ctx, RefreshInput{RefreshToken: created.RefreshToken})
		refreshDone <- refreshResult{issued: issued, err: err}
	}()
	select {
	case <-refreshLocked:
	case <-ctx.Done():
		t.Fatal("refresh did not lock the session")
	}

	blockDone := make(chan error, 1)
	go func() {
		blockDone <- h.svc.Block(ctx, created.UserID)
	}()
	select {
	case <-userLocked:
	case <-ctx.Done():
		t.Fatal("block did not lock the user")
	}

	waiting := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		// PostgreSQL records a row-lock wait as an ungranted ShareLock on the
		// holder's transaction id. The held tuple itself is not listed for the holder.
		if err := testPool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM pg_locks waiting
				JOIN pg_locks blocking
					ON blocking.locktype = waiting.locktype
					AND blocking.transactionid = waiting.transactionid
					AND blocking.granted
					AND NOT waiting.granted
					AND blocking.pid <> waiting.pid
				JOIN pg_stat_activity waiter ON waiter.pid = waiting.pid
				JOIN pg_stat_activity holder ON holder.pid = blocking.pid
				WHERE waiting.locktype = 'transactionid'
					AND waiter.query LIKE '%user_sessions%'
					AND holder.query LIKE '%FOR UPDATE OF s%'
					AND holder.state = 'idle in transaction'
			)`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	release()
	if !waiting {
		t.Fatal("block did not wait on the session lock")
	}

	refreshed := <-refreshDone
	if refreshed.err != nil {
		t.Fatalf("refresh: %v", refreshed.err)
	}
	if err := <-blockDone; err != nil {
		t.Fatalf("block: %v", err)
	}
	h.svc.afterSessionLock = nil
	h.svc.afterUserLock = nil

	if _, err := h.svc.Me(t.Context(), created.AccessToken); err == nil {
		t.Fatal("original access still works")
	}
	if _, err := h.svc.Me(t.Context(), refreshed.issued.AccessToken); err == nil {
		t.Fatal("access issued during the race still works")
	}
	if _, err := h.svc.Refresh(t.Context(), RefreshInput{RefreshToken: created.RefreshToken}); err == nil {
		t.Fatal("original refresh still works")
	}
	if _, err := h.svc.Refresh(t.Context(), RefreshInput{RefreshToken: refreshed.issued.RefreshToken}); err == nil {
		t.Fatal("refresh issued during the race still works")
	}
}

func TestMeClearsOnlyExpiredReplayColumns(t *testing.T) {
	h := newHarness(t, Options{ReuseGrace: 10 * time.Second})
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	h.svc.now = func() time.Time { return now }
	created := registerApp(t, h, "cleanup@example.com")
	rotated := refreshApp(t, h, created.RefreshToken)

	before := sessionByAccess(t, rotated.AccessToken)
	if before.ReplayNonce == nil || before.ReplaySecret == nil || before.ReplayKEK == nil || before.PreviousCSRF == nil {
		t.Fatal("rotation did not store a replay envelope")
	}
	if me := h.request(t, http.MethodGet, "/v1/me", nil, rotated.AccessToken, nil); me.Code != http.StatusOK {
		t.Fatalf("me inside the window %d %s", me.Code, me.Body.String())
	}
	inside := sessionByAccess(t, rotated.AccessToken)
	assertSameSession(t, before, inside)

	now = now.Add(11 * time.Second)
	if me := h.request(t, http.MethodGet, "/v1/me", nil, rotated.AccessToken, nil); me.Code != http.StatusOK {
		t.Fatalf("me after the window %d %s", me.Code, me.Body.String())
	}
	after := sessionByAccess(t, rotated.AccessToken)
	assertSameExceptReplay(t, inside, after)
	if after.ReplayNonce != nil || after.ReplaySecret != nil || after.ReplayKEK != nil || after.PreviousCSRF != nil {
		t.Fatal("expired envelope was not cleared")
	}
}

func TestCookieReplayKeepsCSRFAndOrigin(t *testing.T) {
	h := newHarness(t, Options{AllowedOrigins: map[string]struct{}{"https://aexva.test": {}}})
	rec := h.request(t, http.MethodPost, "/v1/auth/register", map[string]string{
		"email": "cookie-replay@example.com", "password": "correct-horse", "client_type": "web",
	}, "", nil)
	var created tokenBody
	decode(t, rec, &created)
	originalCookie := cookieValue(t, rec)

	rotatedRec := h.refreshCookie(t, originalCookie, "https://aexva.test", created.CSRFToken)
	if rotatedRec.Code != http.StatusOK {
		t.Fatalf("rotate %d %s", rotatedRec.Code, rotatedRec.Body.String())
	}
	var rotated tokenBody
	decode(t, rotatedRec, &rotated)
	rotatedCookie := cookieValue(t, rotatedRec)
	before := sessionByAccess(t, rotated.AccessToken)

	noCSRF := h.refreshCookie(t, originalCookie, "https://aexva.test", "")
	if code, _ := errorOf(t, noCSRF); noCSRF.Code != http.StatusForbidden || code != "csrf_invalid" {
		t.Fatalf("cookie only %d %s", noCSRF.Code, noCSRF.Body.String())
	}
	foreign := h.refreshCookie(t, originalCookie, "https://evil.example", created.CSRFToken)
	if code, _ := errorOf(t, foreign); foreign.Code != http.StatusForbidden || code != "origin_not_allowed" {
		t.Fatalf("foreign origin %d %s", foreign.Code, foreign.Body.String())
	}
	missing := h.refreshCookie(t, originalCookie, "", created.CSRFToken)
	if code, _ := errorOf(t, missing); missing.Code != http.StatusForbidden || code != "origin_not_allowed" {
		t.Fatalf("missing origin %d %s", missing.Code, missing.Body.String())
	}
	if auditHas(t, "refresh_reused") {
		t.Fatal("rejected cookie replay revoked the session")
	}
	rejected := sessionByAccess(t, rotated.AccessToken)
	assertSameSession(t, before, rejected)

	recovered := h.refreshCookie(t, originalCookie, "https://aexva.test", created.CSRFToken)
	if recovered.Code != http.StatusOK {
		t.Fatalf("old csrf replay %d %s", recovered.Code, recovered.Body.String())
	}
	var oldCSRF tokenBody
	decode(t, recovered, &oldCSRF)
	if oldCSRF.AccessToken != rotated.AccessToken || oldCSRF.CSRFToken != rotated.CSRFToken {
		t.Fatal("old csrf replay returned a different result")
	}
	if cookieValue(t, recovered) != rotatedCookie {
		t.Fatal("old csrf replay rotated the cookie again")
	}

	current := h.refreshCookie(t, originalCookie, "https://aexva.test", rotated.CSRFToken)
	if current.Code != http.StatusOK {
		t.Fatalf("current csrf replay %d %s", current.Code, current.Body.String())
	}
	var currentCSRF tokenBody
	decode(t, current, &currentCSRF)
	if currentCSRF.AccessToken != rotated.AccessToken || currentCSRF.CSRFToken != rotated.CSRFToken {
		t.Fatal("current csrf replay returned a different result")
	}
	after := sessionByAccess(t, rotated.AccessToken)
	assertSameSession(t, before, after)
}

func TestParallelCookieReplayReturnsOneResult(t *testing.T) {
	h := newHarness(t, Options{AllowedOrigins: map[string]struct{}{"https://aexva.test": {}}})
	rec := h.request(t, http.MethodPost, "/v1/auth/register", map[string]string{
		"email": "cookie-parallel@example.com", "password": "correct-horse", "client_type": "web",
	}, "", nil)
	var created tokenBody
	decode(t, rec, &created)
	originalCookie := cookieValue(t, rec)
	rotatedRec := h.refreshCookie(t, originalCookie, "https://aexva.test", created.CSRFToken)
	var rotated tokenBody
	decode(t, rotatedRec, &rotated)

	type outcome struct {
		raw  []byte
		code int
	}
	results := make(chan outcome, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	for range 2 {
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/v1/auth/refresh", nil)
			req.RemoteAddr = "203.0.113.10:4242"
			req.AddCookie(&http.Cookie{Name: refreshCookie, Value: originalCookie})
			req.Header.Set("Origin", "https://aexva.test")
			req.Header.Set(csrfHeader, created.CSRFToken)
			rec := httptest.NewRecorder()
			h.handler.ServeHTTP(rec, req)
			results <- outcome{raw: rec.Body.Bytes(), code: rec.Code}
		}()
	}
	wg.Wait()
	close(results)
	var first tokenBody
	count := 0
	for result := range results {
		if result.code != http.StatusOK {
			t.Fatalf("parallel cookie replay %d %s", result.code, result.raw)
		}
		var body tokenBody
		if err := json.Unmarshal(result.raw, &body); err != nil {
			t.Fatal(err)
		}
		if count == 0 {
			first = body
		} else if body.AccessToken != first.AccessToken || body.CSRFToken != first.CSRFToken {
			t.Fatal("parallel cookie replays returned different results")
		}
		count++
	}
	if first.AccessToken != rotated.AccessToken || first.CSRFToken != rotated.CSRFToken {
		t.Fatal("parallel cookie replay minted a new pair")
	}
}

func TestBearerReplayDoesNotNeedOriginOrCSRF(t *testing.T) {
	h := newHarness(t, Options{})
	created := registerApp(t, h, "bearer-replay@example.com")
	rotated := refreshApp(t, h, created.RefreshToken)

	raw, err := json.Marshal(map[string]string{"refresh_token": created.RefreshToken})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/refresh", bytes.NewReader(raw))
	req.RemoteAddr = "203.0.113.10:4242"
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set(csrfHeader, "not-a-csrf-token")
	req.AddCookie(&http.Cookie{Name: refreshCookie, Value: "ambient-cookie"})
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("body replay %d %s", rec.Code, rec.Body.String())
	}
	var replayed tokenBody
	decode(t, rec, &replayed)
	if replayed.AccessToken != rotated.AccessToken || replayed.RefreshToken != rotated.RefreshToken {
		t.Fatal("body replay returned a different pair")
	}
	if replayed.CSRFToken != "" {
		t.Fatal("app replay included csrf")
	}
}

func TestReuseAfterGraceDeletesEnvelope(t *testing.T) {
	h := newHarness(t, Options{ReuseGrace: 10 * time.Second})
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	h.svc.now = func() time.Time { return now }
	created := registerApp(t, h, "grace-edge@example.com")
	rotated := refreshApp(t, h, created.RefreshToken)

	now = now.Add(10 * time.Second)
	edge := refreshApp(t, h, created.RefreshToken)
	if edge.AccessToken != rotated.AccessToken || edge.RefreshToken != rotated.RefreshToken {
		t.Fatal("the grace boundary started a new rotation")
	}

	now = now.Add(time.Microsecond)
	after := refreshRaw(t, h, created.RefreshToken)
	code, _ := errorOf(t, after)
	if after.Code != http.StatusUnauthorized || code != "unauthenticated" {
		t.Fatalf("after grace %d %s", after.Code, after.Body.String())
	}
	row := sessionByAccess(t, rotated.AccessToken)
	if row.RevokedAt == nil {
		t.Fatal("reuse after grace left the session active")
	}
	if row.ReplayNonce != nil || row.ReplaySecret != nil || row.ReplayKEK != nil || row.PreviousCSRF != nil {
		t.Fatal("reuse after grace left the envelope")
	}
	if !auditHas(t, "refresh_reused") {
		t.Fatal("missing refresh_reused")
	}
}

func TestRefreshEncryptionFailureDoesNotRotate(t *testing.T) {
	h := newHarness(t, Options{})
	created := registerApp(t, h, "seal-fail@example.com")
	before := sessionByAccess(t, created.AccessToken)
	h.svc.opt.Keys = crypto.Root{}

	rec := refreshRaw(t, h, created.RefreshToken)
	code, _ := errorOf(t, rec)
	if rec.Code != http.StatusInternalServerError || code != "internal" {
		t.Fatalf("seal failure %d %s", rec.Code, rec.Body.String())
	}
	after := sessionByAccess(t, created.AccessToken)
	assertSameSession(t, before, after)
	if after.PreviousRefresh != nil {
		t.Fatal("failed encryption stored a previous refresh")
	}
	if _, err := h.svc.Me(t.Context(), created.AccessToken); err != nil {
		t.Fatalf("failed encryption revoked the session: %v", err)
	}
}

func TestBlockAuditFailureRollsBack(t *testing.T) {
	h := newHarness(t, Options{})
	created := registerApp(t, h, "audit-rollback@example.com")
	before := sessionByAccess(t, created.AccessToken)
	h.svc.writeAudit = func(context.Context, audit.DB, audit.Event) error {
		return errors.New("audit failed")
	}
	if err := h.svc.Block(t.Context(), created.UserID); err == nil {
		t.Fatal("block committed without an audit row")
	}
	after := sessionByAccess(t, created.AccessToken)
	assertSameSession(t, before, after)
	if after.UserStatus != "active" || after.RevokedAt != nil {
		t.Fatalf("rolled back block changed the user or session: %+v", after)
	}
	if auditHas(t, "user_blocked") {
		t.Fatal("failed block left user_blocked")
	}
	if _, err := h.svc.Me(t.Context(), created.AccessToken); err != nil {
		t.Fatalf("session died after the rollback: %v", err)
	}
}

func TestActivationDoesNotRestoreSessions(t *testing.T) {
	h := newHarness(t, Options{})
	created := registerApp(t, h, "activate@example.com")
	rotated := refreshApp(t, h, created.RefreshToken)
	if err := h.svc.Block(t.Context(), created.UserID); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.Activate(t.Context(), created.UserID); err != nil {
		t.Fatal(err)
	}
	row := sessionByAccess(t, rotated.AccessToken)
	if row.UserStatus != "active" {
		t.Fatalf("status %s", row.UserStatus)
	}
	if row.RevokedAt == nil {
		t.Fatal("activation cleared revoked_at")
	}
	if row.ReplayNonce != nil || row.ReplaySecret != nil || row.ReplayKEK != nil || row.PreviousCSRF != nil {
		t.Fatal("activation restored the envelope")
	}
	if _, err := h.svc.Me(t.Context(), rotated.AccessToken); err == nil {
		t.Fatal("old access works after activation")
	}
	if _, err := h.svc.Refresh(t.Context(), RefreshInput{RefreshToken: rotated.RefreshToken}); err == nil {
		t.Fatal("old refresh works after activation")
	}
	if _, err := h.svc.Refresh(t.Context(), RefreshInput{RefreshToken: created.RefreshToken}); err == nil {
		t.Fatal("previous refresh works after activation")
	}
	fresh := loginApp(t, h, "activate@example.com")
	if fresh.AccessToken == "" || fresh.AccessToken == rotated.AccessToken {
		t.Fatal("activation did not allow a new login")
	}
	if _, err := h.svc.Me(t.Context(), rotated.AccessToken); err == nil {
		t.Fatal("new login revived the old access token")
	}
}

type sessionRow struct {
	UserID          string
	ClientType      string
	UserStatus      string
	UserUpdatedAt   time.Time
	AccessHash      []byte
	RefreshHash     []byte
	PreviousRefresh []byte
	RotatedAt       *time.Time
	AccessExpires   time.Time
	RefreshExpires  time.Time
	CSRFHash        []byte
	PreviousCSRF    []byte
	ReplayNonce     []byte
	ReplaySecret    []byte
	ReplayKEK       *int16
	RevokedAt       *time.Time
	CreatedAt       time.Time
	LastUsedAt      time.Time
}

func sessionByAccess(t *testing.T, access string) sessionRow {
	t.Helper()
	var row sessionRow
	err := testPool.QueryRow(t.Context(), `
		SELECT u.id, s.client_type, u.status, u.updated_at,
			s.access_token_hash, s.refresh_token_hash, s.previous_refresh_token_hash,
			s.refresh_rotated_at, s.access_expires_at, s.refresh_expires_at,
			s.csrf_secret_hash, s.previous_csrf_secret_hash,
			s.replay_nonce, s.replay_secret, s.replay_kek_version,
			s.revoked_at, s.created_at, s.last_used_at
		FROM user_sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.access_token_hash = $1`, hashToken(access)).Scan(
		&row.UserID, &row.ClientType, &row.UserStatus, &row.UserUpdatedAt,
		&row.AccessHash, &row.RefreshHash, &row.PreviousRefresh,
		&row.RotatedAt, &row.AccessExpires, &row.RefreshExpires,
		&row.CSRFHash, &row.PreviousCSRF,
		&row.ReplayNonce, &row.ReplaySecret, &row.ReplayKEK,
		&row.RevokedAt, &row.CreatedAt, &row.LastUsedAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func assertSameSession(t *testing.T, before, after sessionRow) {
	t.Helper()
	assertSameExceptReplay(t, before, after)
	if !bytes.Equal(before.PreviousCSRF, after.PreviousCSRF) ||
		!bytes.Equal(before.ReplayNonce, after.ReplayNonce) ||
		!bytes.Equal(before.ReplaySecret, after.ReplaySecret) ||
		!sameKEK(before.ReplayKEK, after.ReplayKEK) {
		t.Fatalf("replay columns changed\nbefore %+v\nafter %+v", before, after)
	}
}

func assertSameExceptReplay(t *testing.T, before, after sessionRow) {
	t.Helper()
	same := before.UserID == after.UserID &&
		before.ClientType == after.ClientType &&
		before.UserStatus == after.UserStatus &&
		before.UserUpdatedAt.Equal(after.UserUpdatedAt) &&
		bytes.Equal(before.AccessHash, after.AccessHash) &&
		bytes.Equal(before.RefreshHash, after.RefreshHash) &&
		bytes.Equal(before.PreviousRefresh, after.PreviousRefresh) &&
		sameTime(before.RotatedAt, after.RotatedAt) &&
		before.AccessExpires.Equal(after.AccessExpires) &&
		before.RefreshExpires.Equal(after.RefreshExpires) &&
		bytes.Equal(before.CSRFHash, after.CSRFHash) &&
		sameTime(before.RevokedAt, after.RevokedAt) &&
		before.CreatedAt.Equal(after.CreatedAt) &&
		before.LastUsedAt.Equal(after.LastUsedAt)
	if !same {
		t.Fatalf("session fields changed\nbefore %+v\nafter %+v", before, after)
	}
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

func sameKEK(a, b *int16) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
