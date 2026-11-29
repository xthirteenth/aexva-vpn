package tariffs

import (
	"encoding/json"
	"net/http"

	"github.com/aexva/vpn/apps/api/internal/platform/httpapi"
)

// Handler serves the public tariff catalog.
type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

func (h *Handler) Mount(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/tariffs", h.list)
	mux.HandleFunc("GET /v1/tariffs/{tariffID}", h.get)
}

type tariffResponse struct {
	ID                       string `json:"id"`
	Code                     string `json:"code"`
	Name                     string `json:"name"`
	PriceMinor               int64  `json:"price_minor"`
	Currency                 string `json:"currency"`
	DurationUnit             string `json:"duration_unit"`
	DurationCount            int    `json:"duration_count"`
	MaxDevices               int    `json:"max_devices"`
	MaxConcurrentConnections int    `json:"max_concurrent_connections"`
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.ListPublic(r.Context())
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	out := make([]tariffResponse, 0, len(items))
	for _, item := range items {
		out = append(out, tariffJSON(item))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	item, err := h.svc.GetPublic(r.Context(), r.PathValue("tariffID"))
	if err != nil {
		httpapi.Write(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tariffJSON(item))
}

func tariffJSON(item Tariff) tariffResponse {
	return tariffResponse{
		ID:                       item.ID,
		Code:                     item.Code,
		Name:                     item.Name,
		PriceMinor:               item.PriceMinor,
		Currency:                 item.Currency,
		DurationUnit:             item.DurationUnit,
		DurationCount:            item.DurationCount,
		MaxDevices:               item.MaxDevices,
		MaxConcurrentConnections: item.MaxConcurrentConnections,
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
