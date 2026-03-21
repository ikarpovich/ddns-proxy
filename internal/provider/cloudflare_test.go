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

func testCloudflareClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "test-client",
		Provider: "cloudflare",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "home",
		},
		Credentials: map[string]string{"token": "api-token"},
	}
}

func TestCloudflareUpdateCreateRecord(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z1"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/dns_records":
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/dns_records":
			_, _ = w.Write([]byte(`{"success":true}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newCloudflareProvider()
	p.baseURL = ts.URL
	client := testCloudflareClient()

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestCloudflareUpdateExistingRecord(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z1"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/dns_records":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"r1"}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/zones/z1/dns_records/r1":
			_, _ = w.Write([]byte(`{"success":true}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newCloudflareProvider()
	p.baseURL = ts.URL
	client := testCloudflareClient()

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestCloudflareUpdateFailsWithoutToken(t *testing.T) {
	p := newCloudflareProvider()
	client := testCloudflareClient()
	client.Credentials = map[string]string{}

	err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1"))
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestCloudflareZoneNotFound(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/zones" {
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
			return
		}
		t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
	}))
	defer ts.Close()

	p := newCloudflareProvider()
	p.baseURL = ts.URL
	client := testCloudflareClient()

	err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1"))
	if err == nil {
		t.Fatal("expected error")
	}
	if got := err.Error(); got == "" || got == fmt.Sprintf("%v", nil) {
		t.Fatal("expected non-empty error")
	}
}
