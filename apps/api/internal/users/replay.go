package users

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/aexva/vpn/apps/api/internal/platform/crypto"
)

type replayPayload struct {
	Access         string    `json:"access"`
	Refresh        string    `json:"refresh"`
	CSRF           string    `json:"csrf"`
	AccessExpires  time.Time `json:"access_expires"`
	RefreshExpires time.Time `json:"refresh_expires"`
}

func (s *Service) sealReplay(sessionID string, payload replayPayload) ([]byte, []byte, int, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, 0, err
	}
	nonce, secret, version, err := s.opt.Keys.Seal(crypto.PurposeSessionReplay, replayAAD(sessionID), raw)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("seal replay")
	}
	return nonce, secret, version, nil
}

func (s *Service) openReplay(session *Session) (Issued, error) {
	if len(session.ReplaySecret) == 0 || session.ReplayKEK == 0 {
		return Issued{}, fmt.Errorf("replay envelope is missing")
	}
	raw, err := s.opt.Keys.Open(crypto.PurposeSessionReplay, session.ReplayKEK, session.ReplayNonce, session.ReplaySecret, replayAAD(session.ID))
	if err != nil {
		return Issued{}, fmt.Errorf("open replay")
	}
	var payload replayPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return Issued{}, fmt.Errorf("open replay")
	}
	if !sameInstant(payload.AccessExpires, session.AccessExpires) || !sameInstant(payload.RefreshExpires, session.RefreshExpires) {
		return Issued{}, fmt.Errorf("open replay")
	}
	return Issued{
		UserID: session.UserID, SessionID: session.ID, ClientType: session.ClientType,
		AccessToken: payload.Access, RefreshToken: payload.Refresh, CSRFToken: payload.CSRF,
		AccessExpires: session.AccessExpires, RefreshExpires: session.RefreshExpires,
	}, nil
}

func (s *Service) authorizeReplay(in RefreshInput, session *Session) error {
	if !in.FromCookie {
		return nil
	}
	if _, ok := s.opt.AllowedOrigins[in.Origin]; !ok {
		return errOrigin
	}
	presented := hashToken(in.CSRFToken)
	if hashEqual(presented, session.PreviousCSRF) || hashEqual(presented, session.CSRFHash) {
		return nil
	}
	return errCSRF
}

func replayAAD(sessionID string) []byte {
	return []byte("session:" + sessionID)
}

func sameInstant(a, b time.Time) bool {
	return a.UTC().Truncate(time.Microsecond).Equal(b.UTC().Truncate(time.Microsecond))
}
