package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func testVercelClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "node1",
		Provider: "vercel",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"token": "vercel-token",
			"ttl":   "60",
		},
	}
}

func TestVercelCreateRecord(t *testing.T) {
	p := newTestVercelProvider(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v4/domains/example.com/records":
			assertVercelAuth(t, r)
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost && r.URL.Path == "/v2/domains/example.com/records":
			assertVercelAuth(t, r)
			assertVercelBody(t, r, "home", "A", "1.1.1.1", 60)
			_, _ = w.Write([]byte(`{"uid":"rec_1","updated":1}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	})

	if err := p.Update(context.Background(), testVercelClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestVercelUpdateRecord(t *testing.T) {
	p := newTestVercelProvider(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v4/domains/example.com/records":
			assertVercelAuth(t, r)
			_, _ = w.Write([]byte(`[{"id":"rec_1","name":"home","recordType":"A","type":"record","value":"2.2.2.2","ttl":60}]`))
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/domains/records/rec_1":
			assertVercelAuth(t, r)
			assertVercelBody(t, r, "home", "A", "1.1.1.1", 60)
			_, _ = w.Write([]byte(`{"id":"rec_1","updated":1}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	})

	if err := p.Update(context.Background(), testVercelClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestVercelNoOpSameIP(t *testing.T) {
	calls := 0
	p := newTestVercelProvider(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method == http.MethodGet && r.URL.Path == "/v4/domains/example.com/records" {
			_, _ = w.Write([]byte(`[{"id":"rec_1","name":"home","recordType":"A","type":"record","value":"1.1.1.1","ttl":60}]`))
			return
		}
		t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
	})

	if err := p.Update(context.Background(), testVercelClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected 1 request, got %d", calls)
	}
}

func TestVercelMissingToken(t *testing.T) {
	p := newTestVercelProvider(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("unexpected request")
	})
	client := testVercelClient()
	client.Credentials = map[string]string{}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func TestVercelListFailure(t *testing.T) {
	p := newTestVercelProvider(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v4/domains/example.com/records" {
			assertVercelAuth(t, r)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`boom`))
			return
		}
		t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
	})
	if err := p.Update(context.Background(), testVercelClient(), netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func TestVercelIPv6Create(t *testing.T) {
	p := newTestVercelProvider(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v4/domains/example.com/records":
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost && r.URL.Path == "/v2/domains/example.com/records":
			assertVercelBody(t, r, "home", "AAAA", "2001:db8::1", 60)
			_, _ = w.Write([]byte(`{"uid":"rec_2","updated":1}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	})
	if err := p.Update(context.Background(), testVercelClient(), netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func newTestVercelProvider(t *testing.T, handler http.HandlerFunc) *vercelProvider {
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return &vercelProvider{httpClient: ts.Client(), baseURL: ts.URL}
}

func assertVercelAuth(t *testing.T, r *http.Request) {
	t.Helper()
	if got := r.Header.Get("Authorization"); got != "Bearer vercel-token" {
		t.Fatalf("unexpected auth header: %q", got)
	}
}

func assertVercelBody(t *testing.T, r *http.Request, wantName, wantType, wantValue string, wantTTL int) {
	t.Helper()
	var body struct {
		Name  string `json:"name"`
		Type  string `json:"type"`
		Value string `json:"value"`
		TTL   int    `json:"ttl"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Name != wantName || body.Type != wantType || body.Value != wantValue || body.TTL != wantTTL {
		t.Fatalf("unexpected body: %+v", body)
	}
}
