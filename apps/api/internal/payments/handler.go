package payments

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
)

// Handler serves one payment order to its owner.
type Handler struct {
	svc    *Service
	access func(context.Context, string) (string, error)
}

func NewHandler(svc *Service, access func(context.Context, string) (string, error)) *Handler {
	return &Handler{svc: svc, access: access}
}

func (h *Handler) Mount(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/payment-orders/{orderID}", h.get)
}

type orderResponse struct {
	ID                       string    `json:"id"`
	TariffID                 string    `json:"tariff_id"`
	TariffCode               string    `json:"tariff_code"`
	Provider                 string    `json:"provider"`
	PriceMinor               int64     `json:"price_minor"`
	Currency                 string    `json:"currency"`
	DurationUnit             string    `json:"duration_unit"`
	DurationCount            int       `json:"duration_count"`
	MaxDevices               int       `json:"max_devices"`
	MaxConcurrentConnections int       `json:"max_concurrent_connections"`
	Status                   string    `json:"status"`
	CreatedAt                time.Time `json:"created_at"`
	UpdatedAt                time.Time `json:"updated_at"`
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	userID, err := h.access(r.Context(), bearerToken(r))
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	order, err := h.svc.GetOrder(r.Context(), r.PathValue("orderID"), userID)
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	writeJSON(w, http.StatusOK, orderJSON(order))
}

func orderJSON(order Order) orderResponse {
	return orderResponse{
		ID:                       order.ID,
		TariffID:                 order.TariffID,
		TariffCode:               order.TariffCode,
		Provider:                 order.Provider,
		PriceMinor:               order.PriceMinor,
		Currency:                 order.Currency,
		DurationUnit:             order.DurationUnit,
		DurationCount:            order.DurationCount,
		MaxDevices:               order.MaxDevices,
		MaxConcurrentConnections: order.MaxConcurrentConnections,
		Status:                   order.Status,
		CreatedAt:                order.CreatedAt,
		UpdatedAt:                order.UpdatedAt,
	}
}

func bearerToken(r *http.Request) string {
	value := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(value) <= len(prefix) || !strings.EqualFold(value[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(value[len(prefix):])
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
