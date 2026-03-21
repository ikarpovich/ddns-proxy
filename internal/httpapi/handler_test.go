package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
	"github.com/ikarpovich/ddns-proxy/internal/ipresolver"
	"github.com/ikarpovich/ddns-proxy/internal/provider"
)

func testConfig() *appconfig.Config {
	return &appconfig.Config{
		Clients: []appconfig.ClientConfig{{
			Name:     "node1",
			Token:    "secret",
			Provider: "cloudflare",
			Record:   appconfig.RecordConfig{Domain: "example.com"},
			Credentials: map[string]string{
				"secret": "api-token",
			},
		}},
	}
}

func TestUpdateUnauthorized(t *testing.T) {
	cfg := testConfig()
	resolver, _ := ipresolver.New(nil)
	h := New(cfg, resolver, provider.NewUpdater())

	r := httptest.NewRequest(http.MethodPost, "/update", bytes.NewBufferString(`{"ip":"1.1.1.1"}`))
	w := httptest.NewRecorder()
	h.Update(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unexpected code: %d", w.Code)
	}
}

func TestUpdateBadIP(t *testing.T) {
	cfg := testConfig()
	resolver, _ := ipresolver.New(nil)
	h := New(cfg, resolver, provider.NewUpdater())

	r := httptest.NewRequest(http.MethodPost, "/update", bytes.NewBufferString(`{"ip":"not-an-ip"}`))
	r.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	h.Update(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unexpected code: %d", w.Code)
	}
}

func TestWriteJSON(t *testing.T) {
	w := httptest.NewRecorder()
	writeJSON(w, http.StatusCreated, response{Status: "ok", Message: "m"})
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("content-type: %s", got)
	}
	var body response
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
}

func TestHealthzRoute(t *testing.T) {
	cfg := testConfig()
	resolver, _ := ipresolver.New(nil)
	h := New(cfg, resolver, provider.NewUpdater())
	mux := http.NewServeMux()
	h.Register(mux)

	r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("unexpected code: %d", w.Code)
	}
	var body response
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if body.Status != "ok" || body.Message != "alive" {
		t.Fatalf("unexpected body: %+v", body)
	}
}

func TestReadyzRoute(t *testing.T) {
	cfg := testConfig()
	resolver, _ := ipresolver.New(nil)
	h := New(cfg, resolver, provider.NewUpdater())
	mux := http.NewServeMux()
	h.Register(mux)

	r := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("unexpected code: %d", w.Code)
	}
}

func TestReadyzNotReady(t *testing.T) {
	h := New(nil, nil, nil)
	mux := http.NewServeMux()
	h.Register(mux)

	r := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unexpected code: %d", w.Code)
	}
}
