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

func TestGoDaddyUpdateCreatesARecord(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Fatalf("method: got %s", r.Method)
		}
		if r.URL.Path != "/v1/domains/example.com/records/A/home" {
			t.Fatalf("path: got %s", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "sso-key key123:secret123" {
			t.Fatalf("auth: got %q", got)
		}
		var payload []godaddyRecord
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(payload) != 1 || payload[0].Data != "1.2.3.4" || payload[0].TTL != 600 || payload[0].Type != "A" || payload[0].Name != "home" {
			t.Fatalf("payload: %+v", payload)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	p := newGoDaddyProvider()
	p.baseURL = ts.URL
	p.httpClient = ts.Client()

	client := appconfig.ClientConfig{
		Name:     "node1",
		Provider: "godaddy",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"id":     "key123",
			"secret": "secret123",
		},
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.2.3.4")); err != nil {
		t.Fatalf("update: %v", err)
	}
}

func TestGoDaddyUpdateUsesAAAAAndCustomTTL(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Fatalf("method: got %s", r.Method)
		}
		if r.URL.Path != "/v1/domains/example.com/records/AAAA/@" {
			t.Fatalf("path: got %s", r.URL.Path)
		}
		var payload []godaddyRecord
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(payload) != 1 || payload[0].Data != "2001:db8::1" || payload[0].TTL != 1200 || payload[0].Type != "AAAA" || payload[0].Name != "@" {
			t.Fatalf("payload: %+v", payload)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	p := newGoDaddyProvider()
	p.baseURL = ts.URL
	p.httpClient = ts.Client()

	client := appconfig.ClientConfig{
		Name:     "node2",
		Provider: "godaddy",
		Record: appconfig.RecordConfig{
			Domain: "example.com",
		},
		Credentials: map[string]string{
			"key":    "key123",
			"secret": "secret123",
			"ttl":    "1200",
		},
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatalf("update: %v", err)
	}
}

func TestGoDaddyUpdateRejectsMissingCredentials(t *testing.T) {
	p := newGoDaddyProvider()
	client := appconfig.ClientConfig{
		Name:     "node3",
		Provider: "godaddy",
		Record: appconfig.RecordConfig{
			Domain: "example.com",
		},
		Credentials: map[string]string{},
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.2.3.4")); err == nil {
		t.Fatal("expected error")
	}
}

func TestGoDaddyUpdateSurfacesHttpError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"bad request"}`))
	}))
	defer ts.Close()

	p := newGoDaddyProvider()
	p.baseURL = ts.URL
	p.httpClient = ts.Client()

	client := appconfig.ClientConfig{
		Name:     "node4",
		Provider: "godaddy",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"id":     "key123",
			"secret": "secret123",
		},
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.2.3.4")); err == nil {
		t.Fatal("expected error")
	}
}
