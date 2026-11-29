package subscriptions

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
)

// Handler serves the caller's subscription and purchase history.
type Handler struct {
	svc    *Service
	access func(context.Context, string) (string, error)
}

func NewHandler(svc *Service, access func(context.Context, string) (string, error)) *Handler {
	return &Handler{svc: svc, access: access}
}

func (h *Handler) Mount(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/subscription/purchases", h.purchases)
	mux.HandleFunc("GET /v1/subscription", h.current)
}

type subscriptionNone struct {
	Status string `json:"status"`
}

type subscriptionResponse struct {
	Status                   string    `json:"status"`
	ID                       string    `json:"id"`
	TariffCode               string    `json:"tariff_code"`
	PriceMinor               int64     `json:"price_minor"`
	Currency                 string    `json:"currency"`
	DurationUnit             string    `json:"duration_unit"`
	DurationCount            int       `json:"duration_count"`
	MaxDevices               int       `json:"max_devices"`
	MaxConcurrentConnections int       `json:"max_concurrent_connections"`
	PeriodStart              time.Time `json:"period_start"`
	PeriodEnd                time.Time `json:"period_end"`
}

type purchaseResponse struct {
	ID                       string    `json:"id"`
	SubscriptionID           string    `json:"subscription_id"`
	PaymentOrderID           string    `json:"payment_order_id"`
	TariffID                 string    `json:"tariff_id"`
	TariffCode               string    `json:"tariff_code"`
	PriceMinor               int64     `json:"price_minor"`
	Currency                 string    `json:"currency"`
	DurationUnit             string    `json:"duration_unit"`
	DurationCount            int       `json:"duration_count"`
	MaxDevices               int       `json:"max_devices"`
	MaxConcurrentConnections int       `json:"max_concurrent_connections"`
	PeriodStart              time.Time `json:"period_start"`
	PeriodEnd                time.Time `json:"period_end"`
}

func (h *Handler) current(w http.ResponseWriter, r *http.Request) {
	userID, err := h.userID(r)
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	view, err := h.svc.Current(r.Context(), userID)
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	if view.Status == "none" {
		writeJSON(w, http.StatusOK, subscriptionNone{Status: "none"})
		return
	}
	writeJSON(w, http.StatusOK, subscriptionJSON(view))
}

func (h *Handler) purchases(w http.ResponseWriter, r *http.Request) {
	userID, err := h.userID(r)
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	items, err := h.svc.Purchases(r.Context(), userID)
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	out := make([]purchaseResponse, 0, len(items))
	for _, item := range items {
		out = append(out, purchaseJSON(item))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) userID(r *http.Request) (string, error) {
	return h.access(r.Context(), bearerToken(r))
}

func subscriptionJSON(view CurrentView) subscriptionResponse {
	return subscriptionResponse{
		Status:                   view.Status,
		ID:                       view.ID,
		TariffCode:               view.TariffCode,
		PriceMinor:               view.PriceMinor,
		Currency:                 view.Currency,
		DurationUnit:             view.DurationUnit,
		DurationCount:            view.DurationCount,
		MaxDevices:               view.MaxDevices,
		MaxConcurrentConnections: view.MaxConcurrentConnections,
		PeriodStart:              view.PeriodStart,
		PeriodEnd:                view.PeriodEnd,
	}
}

func purchaseJSON(item Purchase) purchaseResponse {
	return purchaseResponse{
		ID:                       item.ID,
		SubscriptionID:           item.SubscriptionID,
		PaymentOrderID:           item.PaymentOrderID,
		TariffID:                 item.TariffID,
		TariffCode:               item.TariffCode,
		PriceMinor:               item.PriceMinor,
		Currency:                 item.Currency,
		DurationUnit:             item.DurationUnit,
		DurationCount:            item.DurationCount,
		MaxDevices:               item.MaxDevices,
		MaxConcurrentConnections: item.MaxConcurrentConnections,
		PeriodStart:              item.PeriodStart,
		PeriodEnd:                item.PeriodEnd,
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
