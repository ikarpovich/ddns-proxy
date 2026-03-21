package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/ikarpovich/ddns-proxy/internal/auth"
	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
	"github.com/ikarpovich/ddns-proxy/internal/ipresolver"
	"github.com/ikarpovich/ddns-proxy/internal/provider"
)

type Handler struct {
	cfg      *appconfig.Config
	resolver *ipresolver.Resolver
	updater  *provider.Updater
}

type updateRequest struct {
	IP string `json:"ip"`
}

type response struct {
	Status  string `json:"status"`
	Message string `json:"message"`
	Client  string `json:"client,omitempty"`
}

func New(cfg *appconfig.Config, resolver *ipresolver.Resolver, updater *provider.Updater) *Handler {
	return &Handler{cfg: cfg, resolver: resolver, updater: updater}
}

func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", h.Healthz)
	mux.HandleFunc("GET /readyz", h.Readyz)
	mux.HandleFunc("POST /update", h.Update)
}

func (h *Handler) Healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, response{Status: "ok", Message: "alive"})
}

func (h *Handler) Readyz(w http.ResponseWriter, _ *http.Request) {
	if h.cfg == nil || h.resolver == nil || h.updater == nil {
		writeJSON(w, http.StatusServiceUnavailable, response{Status: "error", Message: "not ready"})
		return
	}
	writeJSON(w, http.StatusOK, response{Status: "ok", Message: "ready"})
}

func (h *Handler) Update(w http.ResponseWriter, r *http.Request) {
	token, err := bearerToken(r.Header.Get("Authorization"))
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, response{Status: "error", Message: "invalid bearer token"})
		return
	}
	client, ok := h.findClientByToken(token)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, response{Status: "error", Message: "unauthorized"})
		return
	}

	var req updateRequest
	if r.Body != nil {
		defer func() { _ = r.Body.Close() }()
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, http.ErrBodyReadAfterClose) {
			writeJSON(w, http.StatusBadRequest, response{Status: "error", Message: "invalid json body"})
			return
		}
	}

	ip, err := h.resolver.Resolve(r, req.IP)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, response{Status: "error", Message: "invalid ip"})
		return
	}
	if err := h.updater.Update(client, ip); err != nil {
		writeJSON(w, http.StatusInternalServerError, response{Status: "error", Message: err.Error(), Client: client.Name})
		return
	}

	writeJSON(w, http.StatusOK, response{Status: "ok", Message: "record updated", Client: client.Name})
}

func (h *Handler) findClientByToken(token string) (appconfig.ClientConfig, bool) {
	for _, cl := range h.cfg.Clients {
		if auth.MatchToken(token, cl.Token, cl.TokenHash) {
			return cl, true
		}
	}
	return appconfig.ClientConfig{}, false
}

func bearerToken(v string) (string, error) {
	parts := strings.SplitN(v, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
		return "", errors.New("invalid auth header")
	}
	return strings.TrimSpace(parts[1]), nil
}

func writeJSON(w http.ResponseWriter, code int, body response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}
