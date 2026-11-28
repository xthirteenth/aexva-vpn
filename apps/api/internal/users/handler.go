package users

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
)

const (
	refreshCookie = "aexva_refresh"
	cookiePath    = "/v1/auth"
	csrfHeader    = "X-CSRF-Token"
)

type Handler struct {
	svc        *Service
	secure     bool
	refreshTTL time.Duration
}

func NewHandler(svc *Service, secure bool) *Handler {
	ttl := svc.opt.RefreshTTL
	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}
	return &Handler{svc: svc, secure: secure, refreshTTL: ttl}
}

func (h *Handler) Mount(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/auth/register", h.register)
	mux.HandleFunc("POST /v1/auth/login", h.login)
	mux.HandleFunc("POST /v1/auth/logout", h.logout)
	mux.HandleFunc("POST /v1/auth/logout-all", h.logoutAll)
	mux.HandleFunc("POST /v1/auth/refresh", h.refresh)
	mux.HandleFunc("GET /v1/me", h.me)
}

type credentials struct {
	Email      string `json:"email"`
	Password   string `json:"password"`
	ClientType string `json:"client_type"`
}

type tokenBody struct {
	UserID          string    `json:"user_id"`
	Email           string    `json:"email,omitempty"`
	AccessToken     string    `json:"access_token"`
	AccessExpiresAt time.Time `json:"access_expires_at"`
	RefreshToken    string    `json:"refresh_token,omitempty"`
	CSRFToken       string    `json:"csrf_token,omitempty"`
}

func (h *Handler) register(w http.ResponseWriter, r *http.Request) {
	body, err := readCredentials(r)
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	issued, err := h.svc.Register(r.Context(), body.Email, body.Password, body.ClientType, clientIP(r))
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	h.writeSession(w, http.StatusCreated, issued)
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	body, err := readCredentials(r)
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	issued, err := h.svc.Login(r.Context(), body.Email, body.Password, body.ClientType, clientIP(r))
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	h.writeSession(w, http.StatusOK, issued)
}

func (h *Handler) refresh(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := readJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
		httpapi.Write(w, err)
		return
	}
	in := RefreshInput{
		RefreshToken: body.RefreshToken,
		CSRFToken:    r.Header.Get(csrfHeader),
		Origin:       r.Header.Get("Origin"),
		IP:           clientIP(r),
	}
	if in.RefreshToken == "" {
		cookie, err := r.Cookie(refreshCookie)
		if err != nil || cookie.Value == "" {
			httpapi.Write(w, errUnauth)
			return
		}
		in.RefreshToken = cookie.Value
		in.FromCookie = true
	}
	issued, err := h.svc.Refresh(r.Context(), in)
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	h.writeSession(w, http.StatusOK, issued)
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	access := bearer(r)
	if access != "" {
		if err := h.svc.Logout(r.Context(), access, "", "", "", false, clientIP(r)); err != nil {
			httpapi.Write(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	cookie, err := r.Cookie(refreshCookie)
	if err != nil || cookie.Value == "" {
		httpapi.Write(w, errUnauth)
		return
	}
	if err := h.svc.Logout(r.Context(), "", cookie.Value, r.Header.Get(csrfHeader), r.Header.Get("Origin"), true, clientIP(r)); err != nil {
		httpapi.Write(w, err)
		return
	}
	h.clearCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) logoutAll(w http.ResponseWriter, r *http.Request) {
	if err := h.svc.LogoutAll(r.Context(), bearer(r), clientIP(r)); err != nil {
		httpapi.Write(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) me(w http.ResponseWriter, r *http.Request) {
	issued, err := h.svc.Me(r.Context(), bearer(r))
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"id":    issued.UserID,
		"email": issued.Email,
	})
}

func (h *Handler) writeSession(w http.ResponseWriter, status int, issued Issued) {
	body := tokenBody{
		UserID:          issued.UserID,
		Email:           issued.Email,
		AccessToken:     issued.AccessToken,
		AccessExpiresAt: issued.AccessExpires,
	}
	if issued.ClientType == clientApp {
		body.RefreshToken = issued.RefreshToken
	} else {
		body.CSRFToken = issued.CSRFToken
		http.SetCookie(w, h.cookie(issued.RefreshToken, int(h.refreshTTL.Seconds())))
	}
	writeJSON(w, status, body)
}

func (h *Handler) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, h.cookie("", -1))
}

func (h *Handler) cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     refreshCookie,
		Value:    value,
		Path:     cookiePath,
		HttpOnly: true,
		Secure:   h.secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	}
}

func readCredentials(r *http.Request) (credentials, error) {
	var body credentials
	if err := readJSON(r, &body); err != nil {
		return credentials{}, errValidation
	}
	return body, nil
}

func readJSON(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<16)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return io.EOF
		}
		return errValidation
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func bearer(r *http.Request) string {
	value := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(value) <= len(prefix) || !strings.EqualFold(value[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(value[len(prefix):])
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	if net.ParseIP(host) == nil {
		return ""
	}
	return host
}
