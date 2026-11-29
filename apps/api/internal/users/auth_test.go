package users

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/platform/crypto"
	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
	"github.com/aexva/vpn/apps/api/internal/platform/migrate"
	"github.com/aexva/vpn/apps/api/internal/platform/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

var testPool *pgxpool.Pool

func TestMain(m *testing.M) {
	if os.Getenv("DATABASE_URL") == "" {
		os.Exit(m.Run())
	}
	ctx := context.Background()
	dsn, lease, err := testdb.Recreate(ctx, os.Getenv("DATABASE_URL"), testdb.Users)
	if err != nil {
		fmt.Fprintf(os.Stderr, "auth database: %v\n", err)
		os.Exit(1)
	}
	if err := migrate.Run(ctx, dsn, migrationsDir(), []string{"up"}); err != nil {
		lease.Unlock()
		fmt.Fprintf(os.Stderr, "auth migrate: %v\n", err)
		os.Exit(1)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		lease.Unlock()
		fmt.Fprintf(os.Stderr, "auth pool: %v\n", err)
		os.Exit(1)
	}
	testPool = pool
	code := m.Run()
	pool.Close()
	lease.Unlock()
	os.Exit(code)
}

func TestRegisterLoginAndDuplicateEmail(t *testing.T) {
	h := newHarness(t, Options{})
	first := h.request(t, http.MethodPost, "/v1/auth/register", map[string]string{
		"email": "User@Example.com", "password": "correct-horse", "client_type": "app",
	}, "", nil)
	if first.Code != http.StatusCreated {
		t.Fatalf("register %d %s", first.Code, first.Body.String())
	}
	var created tokenBody
	decode(t, first, &created)
	if created.RefreshToken == "" || created.AccessToken == "" {
		t.Fatal("app response is missing tokens")
	}
	if created.CSRFToken != "" {
		t.Fatal("app response includes csrf")
	}

	me := h.request(t, http.MethodGet, "/v1/me", nil, created.AccessToken, nil)
	if me.Code != http.StatusOK {
		t.Fatalf("me %d %s", me.Code, me.Body.String())
	}
	var profile map[string]string
	decode(t, me, &profile)
	if profile["email"] != "user@example.com" {
		t.Fatalf("email %q", profile["email"])
	}

	second := h.request(t, http.MethodPost, "/v1/auth/register", map[string]string{
		"email": "user@example.com", "password": "another-horse", "client_type": "app",
	}, "", nil)
	code, _ := errorOf(t, second)
	if second.Code != http.StatusConflict || code != "email_taken" {
		t.Fatalf("duplicate %d %s", second.Code, second.Body.String())
	}
}

func TestWrongPasswordBlockedAndUnknownLookTheSame(t *testing.T) {
	h := newHarness(t, Options{})
	h.request(t, http.MethodPost, "/v1/auth/register", map[string]string{
		"email": "person@example.com", "password": "correct-horse", "client_type": "app",
	}, "", nil)
	var created tokenBody
	// The register response was discarded. Log in to learn the user id from a fresh login.
	ok := h.request(t, http.MethodPost, "/v1/auth/login", map[string]string{
		"email": "person@example.com", "password": "correct-horse", "client_type": "app",
	}, "", nil)
	decode(t, ok, &created)

	wrong := h.request(t, http.MethodPost, "/v1/auth/login", map[string]string{
		"email": "person@example.com", "password": "wrong-horse-1", "client_type": "app",
	}, "", nil)
	unknown := h.request(t, http.MethodPost, "/v1/auth/login", map[string]string{
		"email": "missing@example.com", "password": "wrong-horse-1", "client_type": "app",
	}, "", nil)
	if wrong.Body.String() != unknown.Body.String() || wrong.Code != http.StatusUnauthorized {
		t.Fatalf("bodies differ or status changed\nwrong %d %s\nunknown %d %s", wrong.Code, wrong.Body, unknown.Code, unknown.Body)
	}
	code, message := errorOf(t, wrong)
	if code != "invalid_credentials" || message == "" {
		t.Fatalf("code %s message %s", code, message)
	}

	if err := h.svc.Block(t.Context(), created.UserID); err != nil {
		t.Fatal(err)
	}
	before := sessionCount(t, created.UserID)
	blocked := h.request(t, http.MethodPost, "/v1/auth/login", map[string]string{
		"email": "person@example.com", "password": "correct-horse", "client_type": "app",
	}, "", nil)
	if blocked.Code != wrong.Code || blocked.Body.String() != wrong.Body.String() {
		t.Fatalf("blocked response differs %d %s", blocked.Code, blocked.Body.String())
	}
	if sessionCount(t, created.UserID) != before {
		t.Fatal("blocked login created a session")
	}
	if !auditHas(t, "user_blocked") || !auditHas(t, "login_failed") {
		t.Fatal("missing audit rows")
	}
}

func TestExpiredSession(t *testing.T) {
	h := newHarness(t, Options{AccessTTL: time.Minute, RefreshTTL: time.Hour})
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	h.svc.now = func() time.Time { return now }
	rec := h.request(t, http.MethodPost, "/v1/auth/register", map[string]string{
		"email": "expire@example.com", "password": "correct-horse", "client_type": "app",
	}, "", nil)
	var created tokenBody
	decode(t, rec, &created)

	now = now.Add(2 * time.Minute)
	me := h.request(t, http.MethodGet, "/v1/me", nil, created.AccessToken, nil)
	code, _ := errorOf(t, me)
	if me.Code != http.StatusUnauthorized || code != "session_expired" {
		t.Fatalf("me %d %s", me.Code, me.Body.String())
	}
	refreshed := h.request(t, http.MethodPost, "/v1/auth/refresh", map[string]string{
		"refresh_token": created.RefreshToken,
	}, "", nil)
	if refreshed.Code != http.StatusOK {
		t.Fatalf("refresh %d %s", refreshed.Code, refreshed.Body.String())
	}
}

func TestAuthenticateAccess(t *testing.T) {
	h := newHarness(t, Options{AccessTTL: time.Minute, ReuseGrace: 10 * time.Second})
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	h.svc.now = func() time.Time { return now }
	created := registerApp(t, h, "access@example.com")
	rotated := refreshApp(t, h, created.RefreshToken)
	before := sessionByAccess(t, rotated.AccessToken)
	if len(before.ReplayNonce) == 0 || before.RotatedAt == nil {
		t.Fatal("refresh did not store a replay envelope")
	}

	now = now.Add(30 * time.Second)
	userID, err := h.svc.AuthenticateAccess(t.Context(), rotated.AccessToken)
	if err != nil || userID != created.UserID {
		t.Fatalf("valid access %s %v", userID, err)
	}
	assertSameSession(t, before, sessionByAccess(t, rotated.AccessToken))
	if _, err := h.svc.Me(t.Context(), rotated.AccessToken); err != nil {
		t.Fatal(err)
	}
	if len(sessionByAccess(t, rotated.AccessToken).ReplayNonce) != 0 {
		t.Fatal("Me no longer clears an expired replay envelope")
	}

	_, err = h.svc.AuthenticateAccess(t.Context(), "")
	requireAccessError(t, err, "unauthenticated", http.StatusUnauthorized)
	_, err = h.svc.AuthenticateAccess(t.Context(), "missing-access-token")
	requireAccessError(t, err, "unauthenticated", http.StatusUnauthorized)

	if err := h.svc.Logout(t.Context(), rotated.AccessToken, "", "", "", false, "203.0.113.10"); err != nil {
		t.Fatal(err)
	}
	_, err = h.svc.AuthenticateAccess(t.Context(), rotated.AccessToken)
	requireAccessError(t, err, "unauthenticated", http.StatusUnauthorized)

	now = time.Date(2026, 11, 28, 13, 0, 0, 0, time.UTC)
	expired := registerApp(t, h, "access-expired@example.com")
	now = now.Add(2 * time.Minute)
	_, err = h.svc.AuthenticateAccess(t.Context(), expired.AccessToken)
	requireAccessError(t, err, "session_expired", http.StatusUnauthorized)

	now = time.Date(2026, 11, 28, 14, 0, 0, 0, time.UTC)
	blocked := registerApp(t, h, "access-blocked@example.com")
	if _, err := testPool.Exec(t.Context(), `UPDATE users SET status = 'blocked' WHERE id = $1`, blocked.UserID); err != nil {
		t.Fatal(err)
	}
	_, err = h.svc.AuthenticateAccess(t.Context(), blocked.AccessToken)
	requireAccessError(t, err, "invalid_credentials", http.StatusUnauthorized)
}

func requireAccessError(t *testing.T, err error, code string, status int) {
	t.Helper()
	var api *httpapi.Error
	if !errors.As(err, &api) || api.Code != code || api.Status != status {
		t.Fatalf("want %s/%d, got %v", code, status, err)
	}
}

func TestRevokeOneAndAllSessions(t *testing.T) {
	h := newHarness(t, Options{})
	first := registerApp(t, h, "revoke@example.com")
	second := loginApp(t, h, "revoke@example.com")

	out := h.request(t, http.MethodPost, "/v1/auth/logout", nil, first.AccessToken, nil)
	if out.Code != http.StatusNoContent {
		t.Fatalf("logout %d %s", out.Code, out.Body.String())
	}
	if code, _ := errorOf(t, h.request(t, http.MethodGet, "/v1/me", nil, first.AccessToken, nil)); code != "unauthenticated" {
		t.Fatal("revoked access still works")
	}
	if me := h.request(t, http.MethodGet, "/v1/me", nil, second.AccessToken, nil); me.Code != http.StatusOK {
		t.Fatalf("other session %d %s", me.Code, me.Body.String())
	}
	if !auditHas(t, "session_revoked") {
		t.Fatal("missing session_revoked")
	}

	all := h.request(t, http.MethodPost, "/v1/auth/logout-all", nil, second.AccessToken, nil)
	if all.Code != http.StatusNoContent {
		t.Fatalf("logout-all %d %s", all.Code, all.Body.String())
	}
	if me := h.request(t, http.MethodGet, "/v1/me", nil, second.AccessToken, nil); me.Code != http.StatusUnauthorized {
		t.Fatalf("session survived logout-all %d", me.Code)
	}
}

func TestRefreshReuseInsideAndAfterGrace(t *testing.T) {
	h := newHarness(t, Options{ReuseGrace: 10 * time.Second})
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	h.svc.now = func() time.Time { return now }
	created := registerApp(t, h, "reuse@example.com")
	rotated := refreshApp(t, h, created.RefreshToken)
	replayed := refreshApp(t, h, created.RefreshToken)
	if replayed.AccessToken != rotated.AccessToken || replayed.RefreshToken != rotated.RefreshToken {
		t.Fatal("replay returned a different pair")
	}
	if !replayed.AccessExpiresAt.Equal(rotated.AccessExpiresAt) {
		t.Fatal("replay changed the access expiry")
	}
	if _, err := h.svc.Me(t.Context(), rotated.AccessToken); err != nil {
		t.Fatalf("replay revoked the session: %v", err)
	}
	if auditHas(t, "refresh_reused") {
		t.Fatal("grace replay wrote refresh_reused")
	}

	now = now.Add(11 * time.Second)
	after := refreshRaw(t, h, created.RefreshToken)
	code, _ := errorOf(t, after)
	if after.Code != http.StatusUnauthorized || code != "unauthenticated" {
		t.Fatalf("after grace %d %s", after.Code, after.Body.String())
	}
	if !auditHas(t, "refresh_reused") {
		t.Fatal("missing refresh_reused")
	}
	dead := refreshRaw(t, h, rotated.RefreshToken)
	if dead.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session still refreshes %d", dead.Code)
	}
}

func TestParallelRefreshDoesNotRevoke(t *testing.T) {
	h := newHarness(t, Options{ReuseGrace: 10 * time.Second})
	created := registerApp(t, h, "parallel@example.com")

	type outcome struct {
		issued Issued
		err    error
	}
	results := make(chan outcome, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	for range 2 {
		go func() {
			defer wg.Done()
			issued, err := h.svc.Refresh(t.Context(), RefreshInput{RefreshToken: created.RefreshToken})
			results <- outcome{issued: issued, err: err}
		}()
	}
	wg.Wait()
	close(results)

	var first Issued
	count := 0
	for result := range results {
		if result.err != nil {
			t.Fatalf("parallel refresh: %v", result.err)
		}
		if count == 0 {
			first = result.issued
		} else if result.issued.AccessToken != first.AccessToken || result.issued.RefreshToken != first.RefreshToken {
			t.Fatal("parallel requests received different pairs")
		}
		count++
	}
	if count != 2 || first.AccessToken == "" {
		t.Fatalf("completed %d", count)
	}
	if _, err := h.svc.Me(t.Context(), first.AccessToken); err != nil {
		t.Fatalf("session was revoked: %v", err)
	}
	if auditHas(t, "refresh_reused") {
		t.Fatal("parallel rotation wrote refresh_reused")
	}
}

func TestWebOriginCSRFAndBearer(t *testing.T) {
	h := newHarness(t, Options{AllowedOrigins: map[string]struct{}{"https://aexva.test": {}}})
	rec := h.request(t, http.MethodPost, "/v1/auth/register", map[string]string{
		"email": "web@example.com", "password": "correct-horse", "client_type": "web",
	}, "", nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register %d %s", rec.Code, rec.Body.String())
	}
	var created tokenBody
	decode(t, rec, &created)
	if created.RefreshToken != "" || created.CSRFToken == "" {
		t.Fatalf("web token shape %+v", created)
	}
	cookie := cookieValue(t, rec)
	if cookie == "" {
		t.Fatal("missing refresh cookie")
	}

	noOrigin := h.refreshCookie(t, cookie, "", "")
	if code, _ := errorOf(t, noOrigin); noOrigin.Code != http.StatusForbidden || code != "origin_not_allowed" {
		t.Fatalf("origin %d %s", noOrigin.Code, noOrigin.Body.String())
	}
	badCSRF := h.refreshCookie(t, cookie, "https://aexva.test", "not-the-token")
	if code, _ := errorOf(t, badCSRF); badCSRF.Code != http.StatusForbidden || code != "csrf_invalid" {
		t.Fatalf("csrf %d %s", badCSRF.Code, badCSRF.Body.String())
	}
	if me := h.request(t, http.MethodGet, "/v1/me", nil, created.AccessToken, nil); me.Code != http.StatusOK {
		t.Fatal("failed web checks revoked the session")
	}

	ok := h.refreshCookie(t, cookie, "https://aexva.test", created.CSRFToken)
	if ok.Code != http.StatusOK {
		t.Fatalf("refresh %d %s", ok.Code, ok.Body.String())
	}
	var rotated tokenBody
	decode(t, ok, &rotated)
	if rotated.CSRFToken == "" || rotated.CSRFToken == created.CSRFToken {
		t.Fatal("csrf was not rotated")
	}
	rotatedCookie := cookieValue(t, ok)
	if rotatedCookie == "" || rotatedCookie == cookie {
		t.Fatal("refresh cookie was not rotated")
	}
	logout := h.logoutCookie(t, rotatedCookie, "https://aexva.test", rotated.CSRFToken)
	if logout.Code != http.StatusNoContent {
		t.Fatalf("cookie logout %d %s", logout.Code, logout.Body.String())
	}
	if me := h.request(t, http.MethodGet, "/v1/me", nil, rotated.AccessToken, nil); me.Code != http.StatusUnauthorized {
		t.Fatal("cookie logout left the session active")
	}

	app := registerApp(t, h, "mobile@example.com")
	refreshed := h.request(t, http.MethodPost, "/v1/auth/refresh", map[string]string{
		"refresh_token": app.RefreshToken,
	}, "", nil)
	if refreshed.Code != http.StatusOK {
		t.Fatalf("app refresh %d %s", refreshed.Code, refreshed.Body.String())
	}
	var appSession tokenBody
	decode(t, refreshed, &appSession)
	bearerLogout := h.request(t, http.MethodPost, "/v1/auth/logout", nil, appSession.AccessToken, nil)
	if bearerLogout.Code != http.StatusNoContent {
		t.Fatalf("bearer logout %d %s", bearerLogout.Code, bearerLogout.Body.String())
	}
}

func TestRateLimitNormalizesEmailWithoutLockingAnotherAddress(t *testing.T) {
	h := newHarness(t, Options{PairLimit: 2, IPLimit: 10, LimitWindow: time.Minute})
	ctx := t.Context()
	for range 2 {
		_, err := h.svc.Login(ctx, "Victim@Example.com", "wrong-horse-1", clientApp, "203.0.113.8")
		if err != errInvalid {
			t.Fatalf("attempt %v", err)
		}
	}
	if _, err := h.svc.Login(ctx, "VICTIM@example.com", "wrong-horse-1", clientApp, "203.0.113.8"); err != errRateLimit {
		t.Fatalf("normalized email was not limited: %v", err)
	}
	if _, err := h.svc.Login(ctx, "victim@example.com", "wrong-horse-1", clientApp, "203.0.113.9"); err != errInvalid {
		t.Fatalf("other address was limited: %v", err)
	}
	if _, err := h.svc.Login(ctx, "other@example.com", "wrong-horse-1", clientApp, "203.0.113.8"); err != errInvalid {
		t.Fatalf("other account was limited: %v", err)
	}

	h.request(t, http.MethodPost, "/v1/auth/register", map[string]string{
		"email": "victim@example.com", "password": "correct-horse", "client_type": "app",
	}, "", map[string]string{"remote": "203.0.113.9"})
	// Registration above uses the default test address. Log in from the second address.
	issued, err := h.svc.Login(ctx, "victim@example.com", "correct-horse", clientApp, "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	if issued.AccessToken == "" {
		t.Fatal("victim could not log in from another address")
	}
}

func TestSecretsStayOutOfLogsAndAudit(t *testing.T) {
	h := newHarness(t, Options{})
	const password = "super-secret-password"
	rec := h.request(t, http.MethodPost, "/v1/auth/register", map[string]string{
		"email": "secret@example.com", "password": password, "client_type": "app",
	}, "", nil)
	var created tokenBody
	decode(t, rec, &created)
	text := h.logs.String() + auditText(t)
	for _, secret := range []string{password, created.AccessToken, created.RefreshToken, created.CSRFToken} {
		if secret != "" && bytes.Contains([]byte(text), []byte(secret)) {
			t.Fatalf("secret leaked into logs or audit")
		}
	}
}

type harness struct {
	svc     *Service
	logs    *bytes.Buffer
	handler http.Handler
}

func newHarness(t *testing.T, opt Options) *harness {
	t.Helper()
	if testPool == nil {
		t.Skip("DATABASE_URL is not set")
	}
	// Billing history rejects TRUNCATE, including CASCADE from users.
	// Auth tests only clear their own empty tables.
	if _, err := testPool.Exec(t.Context(), `DELETE FROM user_sessions`); err != nil {
		t.Fatal(err)
	}
	if _, err := testPool.Exec(t.Context(), `DELETE FROM users`); err != nil {
		t.Fatal(err)
	}
	if _, err := testPool.Exec(t.Context(), `TRUNCATE audit_log`); err != nil {
		t.Fatal(err)
	}
	if opt.AllowedOrigins == nil {
		opt.AllowedOrigins = map[string]struct{}{"https://aexva.test": {}}
	}
	if opt.Keys.CurrentVersion() == 0 {
		keys, err := crypto.NewRoot(bytes.Repeat([]byte{3}, 32), 1, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		opt.Keys = keys
	}
	logs := &bytes.Buffer{}
	svc := NewService(NewStore(testPool), slog.New(slog.NewJSONHandler(logs, nil)), opt)
	mux := http.NewServeMux()
	NewHandler(svc, false).Mount(mux)
	return &harness{svc: svc, logs: logs, handler: mux}
}

func (h *harness) request(t *testing.T, method, path string, body any, token string, extra map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	req.RemoteAddr = "203.0.113.10:4242"
	if remote := extra["remote"]; remote != "" {
		req.RemoteAddr = remote
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for key, value := range extra {
		if key == "remote" {
			continue
		}
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func (h *harness) logoutCookie(t *testing.T, cookie, origin, csrf string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/logout", nil)
	req.RemoteAddr = "203.0.113.10:4242"
	req.AddCookie(&http.Cookie{Name: refreshCookie, Value: cookie})
	req.Header.Set("Origin", origin)
	req.Header.Set(csrfHeader, csrf)
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func (h *harness) refreshCookie(t *testing.T, cookie, origin, csrf string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/refresh", nil)
	req.RemoteAddr = "203.0.113.10:4242"
	req.AddCookie(&http.Cookie{Name: refreshCookie, Value: cookie})
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if csrf != "" {
		req.Header.Set(csrfHeader, csrf)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func registerApp(t *testing.T, h *harness, email string) tokenBody {
	t.Helper()
	rec := h.request(t, http.MethodPost, "/v1/auth/register", map[string]string{
		"email": email, "password": "correct-horse", "client_type": "app",
	}, "", nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register %s %d %s", email, rec.Code, rec.Body.String())
	}
	var body tokenBody
	decode(t, rec, &body)
	return body
}

func loginApp(t *testing.T, h *harness, email string) tokenBody {
	t.Helper()
	rec := h.request(t, http.MethodPost, "/v1/auth/login", map[string]string{
		"email": email, "password": "correct-horse", "client_type": "app",
	}, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %d %s", rec.Code, rec.Body.String())
	}
	var body tokenBody
	decode(t, rec, &body)
	return body
}

func refreshApp(t *testing.T, h *harness, token string) tokenBody {
	t.Helper()
	rec := refreshRaw(t, h, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh %d %s", rec.Code, rec.Body.String())
	}
	var body tokenBody
	decode(t, rec, &body)
	return body
}

func refreshRaw(t *testing.T, h *harness, token string) *httptest.ResponseRecorder {
	t.Helper()
	return h.request(t, http.MethodPost, "/v1/auth/refresh", map[string]string{
		"refresh_token": token,
	}, "", nil)
}

func decode(t *testing.T, rec *httptest.ResponseRecorder, dst any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), dst); err != nil {
		t.Fatalf("json %s: %v", rec.Body.String(), err)
	}
}

func errorOf(t *testing.T, rec *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	decode(t, rec, &body)
	return body.Error.Code, body.Error.Message
}

func cookieValue(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name != refreshCookie {
			continue
		}
		if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != cookiePath {
			t.Fatalf("cookie flags %+v", cookie)
		}
		return cookie.Value
	}
	return ""
}

func sessionCount(t *testing.T, userID string) int {
	t.Helper()
	var count int
	if err := testPool.QueryRow(t.Context(), `SELECT count(*) FROM user_sessions WHERE user_id = $1`, userID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func auditHas(t *testing.T, action string) bool {
	t.Helper()
	var exists bool
	if err := testPool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM audit_log WHERE action = $1)`, action).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	return exists
}

func auditText(t *testing.T) string {
	t.Helper()
	var text string
	if err := testPool.QueryRow(t.Context(), `
		SELECT coalesce(string_agg(action || ' ' || coalesce(after::text, ''), ' '), '')
		FROM audit_log`).Scan(&text); err != nil {
		t.Fatal(err)
	}
	return text
}

func migrationsDir() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "migrations"
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "migrations"))
}
