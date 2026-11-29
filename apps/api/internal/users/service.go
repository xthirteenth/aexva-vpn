package users

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/aexva/vpn/apps/api/internal/audit"
	"github.com/aexva/vpn/apps/api/internal/platform/crypto"
	"github.com/jackc/pgx/v5"
)

const (
	clientWeb = "web"
	clientApp = "app"
)

type Options struct {
	AccessTTL      time.Duration
	RefreshTTL     time.Duration
	ReuseGrace     time.Duration
	PairLimit      int
	IPLimit        int
	LimitWindow    time.Duration
	AllowedOrigins map[string]struct{}
	CookieSecure   bool
	Keys           crypto.Root
}

type Issued struct {
	UserID         string
	Email          string
	SessionID      string
	ClientType     string
	AccessToken    string
	RefreshToken   string
	CSRFToken      string
	AccessExpires  time.Time
	RefreshExpires time.Time
}

type Service struct {
	store            *Store
	log              *slog.Logger
	limiter          *Limiter
	now              func() time.Time
	opt              Options
	afterSessionLock func()
	afterUserLock    func()
	beforeLoginLock  func()
	afterLoginLock   func()
	writeAudit       func(context.Context, audit.DB, audit.Event) error
}

func NewService(store *Store, logger *slog.Logger, opt Options) *Service {
	if opt.AccessTTL == 0 {
		opt.AccessTTL = 15 * time.Minute
	}
	if opt.RefreshTTL == 0 {
		opt.RefreshTTL = 30 * 24 * time.Hour
	}
	if opt.ReuseGrace == 0 {
		opt.ReuseGrace = 10 * time.Second
	}
	if opt.PairLimit == 0 {
		opt.PairLimit = 5
	}
	if opt.IPLimit == 0 {
		opt.IPLimit = 30
	}
	if opt.LimitWindow == 0 {
		opt.LimitWindow = 15 * time.Minute
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Service{
		store:      store,
		log:        logger,
		limiter:    NewLimiter(opt.PairLimit, opt.IPLimit, opt.LimitWindow),
		now:        time.Now,
		opt:        opt,
		writeAudit: audit.Write,
	}
}

func (s *Service) Register(ctx context.Context, email, password, clientType, ip string) (Issued, error) {
	return s.signIn(ctx, email, password, clientType, ip, true)
}

func (s *Service) Login(ctx context.Context, email, password, clientType, ip string) (Issued, error) {
	return s.signIn(ctx, email, password, clientType, ip, false)
}

func (s *Service) signIn(ctx context.Context, rawEmail, password, clientType, ip string, create bool) (Issued, error) {
	email, err := normalizeEmail(rawEmail)
	if err != nil {
		return Issued{}, err
	}
	if err := validatePassword(password); err != nil {
		return Issued{}, err
	}
	if clientType != clientWeb && clientType != clientApp {
		return Issued{}, errValidation
	}
	now := s.now().UTC()
	if !s.limiter.Allowed(now, ip, email) {
		s.log.Info("auth", "action", "rate_limited")
		return Issued{}, errRateLimit
	}

	tx, err := s.store.Begin(ctx)
	if err != nil {
		return Issued{}, err
	}
	defer tx.Rollback(ctx)

	if create {
		hash, err := HashPassword(password)
		if err != nil {
			return Issued{}, err
		}
		id, err := newID()
		if err != nil {
			return Issued{}, err
		}
		if err := s.store.CreateUser(ctx, tx, User{ID: id, Email: email, PasswordHash: hash}, now); err != nil {
			if err == errEmailTaken {
				s.limiter.Fail(now, ip, email)
			}
			return Issued{}, err
		}
		issued, err := s.issue(ctx, tx, id, email, clientType, ip, now, "login_succeeded")
		if err != nil {
			return Issued{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Issued{}, err
		}
		s.log.Info("auth", "action", "register", "user_id", id)
		return issued, nil
	}

	user, err := s.store.UserByEmail(ctx, tx, email)
	if err != nil {
		return Issued{}, err
	}
	if user == nil {
		burnPasswordTime(password)
		s.limiter.Fail(now, ip, email)
		if err := s.audit(ctx, tx, audit.Event{
			ActorType: "anonymous", Action: "login_failed", EntityType: "user",
			Fields: map[string]string{"reason": "unknown_user"}, IP: ip, At: now,
		}); err != nil {
			return Issued{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Issued{}, err
		}
		s.log.Info("auth", "action", "login_failed")
		return Issued{}, errInvalid
	}
	ok, err := VerifyPassword(user.PasswordHash, password)
	if err != nil {
		return Issued{}, err
	}
	if !ok {
		s.limiter.Fail(now, ip, email)
		if err := s.audit(ctx, tx, audit.Event{
			ActorType: "user", ActorID: &user.ID, Action: "login_failed", EntityType: "user", EntityID: &user.ID,
			Fields: map[string]string{"reason": "bad_password"}, IP: ip, At: now,
		}); err != nil {
			return Issued{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Issued{}, err
		}
		s.log.Info("auth", "action", "login_failed", "user_id", user.ID)
		return Issued{}, errInvalid
	}
	if s.beforeLoginLock != nil {
		s.beforeLoginLock()
	}
	status, err := s.store.LockUser(ctx, tx, user.ID)
	if err != nil {
		return Issued{}, err
	}
	if s.afterLoginLock != nil {
		s.afterLoginLock()
	}
	if status == "blocked" {
		s.limiter.Fail(now, ip, email)
		if err := s.audit(ctx, tx, audit.Event{
			ActorType: "user", ActorID: &user.ID, Action: "user_blocked", EntityType: "user", EntityID: &user.ID,
			IP: ip, At: now,
		}); err != nil {
			return Issued{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Issued{}, err
		}
		s.log.Info("auth", "action", "user_blocked", "user_id", user.ID)
		return Issued{}, errInvalid
	}
	if status != "active" {
		return Issued{}, errInvalid
	}
	issued, err := s.issue(ctx, tx, user.ID, user.Email, clientType, ip, now, "login_succeeded")
	if err != nil {
		return Issued{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Issued{}, err
	}
	s.log.Info("auth", "action", "login_succeeded", "user_id", user.ID)
	return issued, nil
}

func (s *Service) issue(ctx context.Context, tx pgx.Tx, userID, email, clientType, ip string, now time.Time, action string) (Issued, error) {
	access, accessHash, err := newToken()
	if err != nil {
		return Issued{}, err
	}
	refresh, refreshHash, err := newToken()
	if err != nil {
		return Issued{}, err
	}
	csrf, csrfHash, err := newToken()
	if err != nil {
		return Issued{}, err
	}
	sessionID, err := newID()
	if err != nil {
		return Issued{}, err
	}
	session := Session{
		ID:             sessionID,
		UserID:         userID,
		ClientType:     clientType,
		AccessHash:     accessHash,
		RefreshHash:    refreshHash,
		CSRFHash:       csrfHash,
		AccessExpires:  now.Add(s.opt.AccessTTL),
		RefreshExpires: now.Add(s.opt.RefreshTTL),
	}
	if err := s.store.CreateSession(ctx, tx, session, now); err != nil {
		return Issued{}, err
	}
	if err := s.audit(ctx, tx, audit.Event{
		ActorType: "user", ActorID: &userID, Action: action, EntityType: "session", EntityID: &sessionID,
		Fields: map[string]string{"client_type": clientType}, IP: ip, At: now,
	}); err != nil {
		return Issued{}, err
	}
	return Issued{
		UserID: userID, Email: email, SessionID: sessionID, ClientType: clientType,
		AccessToken: access, RefreshToken: refresh, CSRFToken: csrf,
		AccessExpires: session.AccessExpires, RefreshExpires: session.RefreshExpires,
	}, nil
}

type RefreshInput struct {
	RefreshToken string
	CSRFToken    string
	Origin       string
	FromCookie   bool
	IP           string
}

func (s *Service) Refresh(ctx context.Context, in RefreshInput) (Issued, error) {
	now := s.now().UTC().Truncate(time.Microsecond)
	presented := hashToken(in.RefreshToken)
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return Issued{}, err
	}
	defer tx.Rollback(ctx)

	session, err := s.store.LockByRefresh(ctx, tx, presented)
	if err != nil {
		return Issued{}, err
	}
	if session != nil && s.afterSessionLock != nil {
		s.afterSessionLock()
	}
	if session == nil || session.RevokedAt != nil {
		return Issued{}, errUnauth
	}
	if !now.Before(session.RefreshExpires) {
		return Issued{}, errExpired
	}
	if session.UserStatus == "blocked" {
		return Issued{}, errInvalid
	}

	if hashEqual(session.RefreshHash, presented) {
		if in.FromCookie {
			if err := s.webChecks(in.Origin, in.CSRFToken, session.CSRFHash); err != nil {
				return Issued{}, err
			}
		}
		issued, err := s.rotate(ctx, tx, session, now)
		if err != nil {
			return Issued{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Issued{}, err
		}
		s.log.Info("auth", "action", "refresh", "user_id", session.UserID)
		return issued, nil
	}

	if hashEqual(session.PreviousRefresh, presented) {
		if session.RefreshRotatedAt != nil && !now.After(session.RefreshRotatedAt.Add(s.opt.ReuseGrace)) {
			if err := s.authorizeReplay(in, session); err != nil {
				return Issued{}, err
			}
			issued, err := s.openReplay(session)
			if err != nil {
				return Issued{}, err
			}
			s.log.Info("auth", "action", "refresh_replay", "user_id", session.UserID)
			return issued, nil
		}
		if err := s.store.Revoke(ctx, tx, session.ID, now); err != nil {
			return Issued{}, err
		}
		if err := s.audit(ctx, tx, audit.Event{
			ActorType: "user", ActorID: &session.UserID, Action: "refresh_reused",
			EntityType: "session", EntityID: &session.ID, IP: in.IP, At: now,
		}); err != nil {
			return Issued{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Issued{}, err
		}
		s.log.Info("auth", "action", "refresh_reused", "user_id", session.UserID)
		return Issued{}, errUnauth
	}
	return Issued{}, errUnauth
}

func (s *Service) rotate(ctx context.Context, tx pgx.Tx, session *Session, now time.Time) (Issued, error) {
	access, accessHash, err := newToken()
	if err != nil {
		return Issued{}, err
	}
	refresh, refreshHash, err := newToken()
	if err != nil {
		return Issued{}, err
	}
	csrf, csrfHash, err := newToken()
	if err != nil {
		return Issued{}, err
	}
	updated := *session
	updated.AccessHash = accessHash
	updated.RefreshHash = refreshHash
	updated.CSRFHash = csrfHash
	updated.AccessExpires = now.Add(s.opt.AccessTTL)
	updated.RefreshExpires = now.Add(s.opt.RefreshTTL)
	nonce, secret, version, err := s.sealReplay(session.ID, replayPayload{
		Access:         access,
		Refresh:        refresh,
		CSRF:           csrf,
		AccessExpires:  updated.AccessExpires,
		RefreshExpires: updated.RefreshExpires,
	})
	if err != nil {
		return Issued{}, err
	}
	updated.ReplayNonce = nonce
	updated.ReplaySecret = secret
	updated.ReplayKEK = version
	if err := s.store.Rotate(ctx, tx, updated, now); err != nil {
		return Issued{}, err
	}
	return Issued{
		UserID: session.UserID, SessionID: session.ID, ClientType: session.ClientType,
		AccessToken: access, RefreshToken: refresh, CSRFToken: csrf,
		AccessExpires: updated.AccessExpires, RefreshExpires: updated.RefreshExpires,
	}, nil
}

func (s *Service) webChecks(origin, csrf string, want []byte) error {
	if _, ok := s.opt.AllowedOrigins[origin]; !ok {
		return errOrigin
	}
	if !hashEqual(hashToken(csrf), want) {
		return errCSRF
	}
	return nil
}

// AuthenticateAccess checks an access token and returns the session user id.
// It does not read the profile and does not clear the refresh replay envelope.
func (s *Service) AuthenticateAccess(ctx context.Context, accessToken string) (string, error) {
	session, err := s.authenticate(ctx, accessToken)
	if err != nil {
		return "", err
	}
	return session.UserID, nil
}

func (s *Service) Me(ctx context.Context, accessToken string) (Issued, error) {
	session, err := s.authenticate(ctx, accessToken)
	if err != nil {
		return Issued{}, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	if err := s.store.ClearExpiredReplay(ctx, session.ID, now, s.opt.ReuseGrace); err != nil {
		return Issued{}, err
	}
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return Issued{}, err
	}
	defer tx.Rollback(ctx)
	user, err := s.userByID(ctx, tx, session.UserID)
	if err != nil {
		return Issued{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Issued{}, err
	}
	return Issued{UserID: user.ID, Email: user.Email, SessionID: session.ID, ClientType: session.ClientType}, nil
}

func (s *Service) Logout(ctx context.Context, accessToken, refreshToken, csrf, origin string, fromCookie bool, ip string) error {
	now := s.now().UTC()
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var session *Session
	if !fromCookie {
		session, err = s.authenticate(ctx, accessToken)
		if err != nil {
			return err
		}
	} else {
		session, err = s.store.LockByRefresh(ctx, tx, hashToken(refreshToken))
		if err != nil {
			return err
		}
		if session == nil || session.RevokedAt != nil {
			return errUnauth
		}
		if err := s.webChecks(origin, csrf, session.CSRFHash); err != nil {
			return err
		}
		if !now.Before(session.RefreshExpires) {
			return errExpired
		}
	}
	if err := s.store.Revoke(ctx, tx, session.ID, now); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, audit.Event{
		ActorType: "user", ActorID: &session.UserID, Action: "session_revoked",
		EntityType: "session", EntityID: &session.ID,
		Fields: map[string]string{"scope": "current"}, IP: ip, At: now,
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.log.Info("auth", "action", "session_revoked", "user_id", session.UserID)
	return nil
}

func (s *Service) LogoutAll(ctx context.Context, accessToken, ip string) error {
	session, err := s.authenticate(ctx, accessToken)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := s.store.RevokeAll(ctx, tx, session.UserID, now); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, audit.Event{
		ActorType: "user", ActorID: &session.UserID, Action: "session_revoked",
		EntityType: "user", EntityID: &session.UserID,
		Fields: map[string]string{"scope": "all"}, IP: ip, At: now,
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.log.Info("auth", "action", "session_revoked_all", "user_id", session.UserID)
	return nil
}

func (s *Service) authenticate(ctx context.Context, accessToken string) (*Session, error) {
	if accessToken == "" {
		return nil, errUnauth
	}
	session, err := s.store.SessionByAccess(ctx, hashToken(accessToken))
	if err != nil {
		return nil, err
	}
	if session == nil || session.RevokedAt != nil {
		return nil, errUnauth
	}
	if !s.now().UTC().Before(session.AccessExpires) {
		return nil, errExpired
	}
	if session.UserStatus == "blocked" {
		return nil, errInvalid
	}
	return session, nil
}

func (s *Service) userByID(ctx context.Context, tx pgx.Tx, userID string) (User, error) {
	row := tx.QueryRow(ctx, `SELECT id, email, password_hash, status FROM users WHERE id = $1`, userID)
	var user User
	if err := row.Scan(&user.ID, &user.Email, &user.PasswordHash, &user.Status); err != nil {
		return User{}, err
	}
	user.PasswordHash = ""
	return user, nil
}

// Block marks the user blocked and revokes every live session in one transaction.
// The user row is locked before session rows. A failed audit rolls the transaction back.
func (s *Service) Block(ctx context.Context, userID string) error {
	now := s.now().UTC()
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := s.store.LockUser(ctx, tx, userID); err != nil {
		return err
	}
	if s.afterUserLock != nil {
		s.afterUserLock()
	}
	if err := s.store.SetUserStatus(ctx, tx, userID, "blocked", now); err != nil {
		return err
	}
	if err := s.store.RevokeAll(ctx, tx, userID, now); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, audit.Event{
		ActorType: "system", Action: "user_blocked", EntityType: "user", EntityID: &userID, At: now,
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.log.Info("auth", "action", "user_blocked", "user_id", userID)
	return nil
}

// Activate returns the user to active. It does not restore revoked sessions or replay envelopes.
func (s *Service) Activate(ctx context.Context, userID string) error {
	now := s.now().UTC()
	tx, err := s.store.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := s.store.LockUser(ctx, tx, userID); err != nil {
		return err
	}
	if err := s.store.SetUserStatus(ctx, tx, userID, "active", now); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, audit.Event{
		ActorType: "system", Action: "user_activated", EntityType: "user", EntityID: &userID, At: now,
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.log.Info("auth", "action", "user_activated", "user_id", userID)
	return nil
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, event audit.Event) error {
	write := s.writeAudit
	if write == nil {
		write = audit.Write
	}
	return write(ctx, tx, event)
}

func validatePassword(password string) error {
	if len(password) < 8 || len(password) > 128 {
		return errValidation
	}
	return nil
}

var (
	dummyOnce sync.Once
	dummyHash string
)

func burnPasswordTime(password string) {
	dummyOnce.Do(func() {
		var err error
		dummyHash, err = HashPassword("not-a-real-password")
		if err != nil {
			dummyHash = ""
		}
	})
	if dummyHash == "" {
		return
	}
	_, _ = VerifyPassword(dummyHash, password)
}
