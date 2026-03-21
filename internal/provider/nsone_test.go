package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func testNSOneClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "node1",
		Provider: "nsone",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"secret": "nsone-key",
			"ttl":    "120",
		},
	}
}

func TestNSOneCreateRecord(t *testing.T) {
	p := newTestNSOneProvider(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/zones/example.com":
			assertNSOneAuth(t, r)
			_, _ = w.Write([]byte(`{"name":"example.com","id":"zone-1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/zones/example.com/home.example.com/A":
			assertNSOneAuth(t, r)
			_, _ = w.Write([]byte(`{"answers":[]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/v1/zones/example.com/home.example.com/A":
			assertNSOneAuth(t, r)
			_, _ = w.Write([]byte(`{"id":"record-1","answers":[{"answer":["1.1.1.1"]}]}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	})

	if err := p.Update(context.Background(), testNSOneClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestNSOneUpdateRecord(t *testing.T) {
	p := newTestNSOneProvider(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/zones/example.com":
			assertNSOneAuth(t, r)
			_, _ = w.Write([]byte(`{"name":"example.com","id":"zone-1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/zones/example.com/home.example.com/A":
			assertNSOneAuth(t, r)
			_, _ = w.Write([]byte(`{"answers":[{"answer":["2.2.2.2"]}],"id":"record-1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/zones/example.com/home.example.com/A":
			assertNSOneAuth(t, r)
			_, _ = w.Write([]byte(`{"id":"record-1","answers":[{"answer":["1.1.1.1"]}]}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	})

	if err := p.Update(context.Background(), testNSOneClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestNSOneNoOpSameIP(t *testing.T) {
	calls := 0
	p := newTestNSOneProvider(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/zones/example.com":
			_, _ = w.Write([]byte(`{"name":"example.com","id":"zone-1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/zones/example.com/home.example.com/A":
			_, _ = w.Write([]byte(`{"answers":[{"answer":["1.1.1.1"]}],"id":"record-1"}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	})

	if err := p.Update(context.Background(), testNSOneClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected 2 requests, got %d", calls)
	}
}

func TestNSOneMissingCredentials(t *testing.T) {
	p := newTestNSOneProvider(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("unexpected request")
	})
	client := testNSOneClient()
	client.Credentials = map[string]string{}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func TestNSOneZoneNotFound(t *testing.T) {
	p := newTestNSOneProvider(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/zones/example.com" {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		t.Fatal("unexpected request")
	})
	if err := p.Update(context.Background(), testNSOneClient(), netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func TestNSOneIPv6Create(t *testing.T) {
	p := newTestNSOneProvider(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/zones/example.com":
			_, _ = w.Write([]byte(`{"name":"example.com","id":"zone-1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/zones/example.com/home.example.com/AAAA":
			_, _ = w.Write([]byte(`{"answers":[]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/v1/zones/example.com/home.example.com/AAAA":
			_, _ = w.Write([]byte(`{"id":"record-2","answers":[{"answer":["2001:db8::1"]}]}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	})
	client := testNSOneClient()
	if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func newTestNSOneProvider(t *testing.T, handler http.HandlerFunc) *nsoneProvider {
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return &nsoneProvider{httpClient: ts.Client(), baseURL: ts.URL + "/v1/zones"}
}

func assertNSOneAuth(t *testing.T, r *http.Request) {
	t.Helper()
	if got := r.Header.Get("X-NSONE-Key"); got != "nsone-key" {
		t.Fatalf("unexpected auth header: %q", got)
	}
}
