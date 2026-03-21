package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func testGcoreClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:        "gcore-node",
		Provider:    "gcore",
		Record:      appconfig.RecordConfig{Domain: "example.com", SubDomain: "home"},
		Credentials: map[string]string{"secret": "apikey-123"},
	}
}

func TestGcoreCreateRecord(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/dns/v2/zones":
			if got := r.Header.Get("Authorization"); got != "APIKey apikey-123" {
				t.Fatalf("auth header: %q", got)
			}
			_, _ = w.Write([]byte(`{"zones":[{"id":1,"name":"example.com"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/dns/v2/zones/example.com/rrsets":
			_, _ = w.Write([]byte(`{"rrsets":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/dns/v2/zones/example.com/home.example.com/A":
			_, _ = w.Write([]byte(`{}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newGcoreProvider()
	p.baseURL = ts.URL + "/dns/v2"
	if err := p.Update(context.Background(), testGcoreClient(), netip.MustParseAddr("1.2.3.4")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestGcoreUpdateRecord(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/dns/v2/zones":
			_, _ = w.Write([]byte(`{"zones":[{"id":1,"name":"example.com"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/dns/v2/zones/example.com/rrsets":
			_, _ = w.Write([]byte(`{"rrsets":[{"name":"home.example.com","type":"A","resource_records":[{"content":["1.2.3.4"],"enabled":true}]}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/dns/v2/zones/example.com/home.example.com/A":
			_, _ = w.Write([]byte(`{}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newGcoreProvider()
	p.baseURL = ts.URL + "/dns/v2"
	if err := p.Update(context.Background(), testGcoreClient(), netip.MustParseAddr("5.6.7.8")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestGcoreNoOpSameIP(t *testing.T) {
	called := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/dns/v2/zones":
			_, _ = w.Write([]byte(`{"zones":[{"id":1,"name":"example.com"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/dns/v2/zones/example.com/rrsets":
			_, _ = w.Write([]byte(`{"rrsets":[{"name":"home.example.com","type":"A","resource_records":[{"content":["1.2.3.4"],"enabled":true}]}]}`))
		default:
			called = true
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newGcoreProvider()
	p.baseURL = ts.URL + "/dns/v2"
	if err := p.Update(context.Background(), testGcoreClient(), netip.MustParseAddr("1.2.3.4")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if called {
		t.Fatal("expected no write request")
	}
}

func TestGcoreMissingSecret(t *testing.T) {
	p := newGcoreProvider()
	client := testGcoreClient()
	client.Credentials = map[string]string{}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.2.3.4")); err == nil {
		t.Fatal("expected error")
	}
}

func TestGcoreZoneMissing(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/dns/v2/zones" {
			_, _ = w.Write([]byte(`{"zones":[]}`))
			return
		}
		t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
	}))
	defer ts.Close()

	p := newGcoreProvider()
	p.baseURL = ts.URL + "/dns/v2"
	if err := p.Update(context.Background(), testGcoreClient(), netip.MustParseAddr("1.2.3.4")); err == nil {
		t.Fatal("expected error")
	}
}

func TestGcoreIPv6Create(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/dns/v2/zones":
			_, _ = w.Write([]byte(`{"zones":[{"id":1,"name":"example.com"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/dns/v2/zones/example.com/rrsets":
			_, _ = w.Write([]byte(`{"rrsets":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/dns/v2/zones/example.com/home.example.com/AAAA":
			_, _ = w.Write([]byte(`{}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newGcoreProvider()
	p.baseURL = ts.URL + "/dns/v2"
	if err := p.Update(context.Background(), testGcoreClient(), netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestGcoreRequestStatusError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`bad gateway`))
	}))
	defer ts.Close()

	p := newGcoreProvider()
	p.baseURL = ts.URL + "/dns/v2"
	if err := p.request(context.Background(), "secret", http.MethodGet, ts.URL+"/dns/v2/zones", nil, &struct{}{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestGcoreDebugString(t *testing.T) {
	if got := fmt.Sprint(testGcoreClient().Record.Domain); got != "example.com" {
		t.Fatal(got)
	}
}
