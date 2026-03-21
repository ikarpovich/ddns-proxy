package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func testSpaceshipClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "test-client",
		Provider: "spaceship",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "@",
		},
		Credentials: map[string]string{
			"key":    "api-key",
			"secret": "api-secret",
			"ttl":    "3600",
		},
	}
}

func TestSpaceshipUpdateCreatesRecord(t *testing.T) {
	var putBody spaceshipRecordsRequest

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/dns/records/example.com":
			if got := r.URL.Query().Get("take"); got != "500" {
				t.Fatalf("unexpected take: %s", got)
			}
			if got := r.URL.Query().Get("skip"); got != "0" {
				t.Fatalf("unexpected skip: %s", got)
			}
			_, _ = w.Write([]byte(`{"items":[],"total":0}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/dns/records/example.com":
			if got := r.Header.Get("X-API-Key"); got != "api-key" {
				t.Fatalf("unexpected api key: %s", got)
			}
			if got := r.Header.Get("X-API-Secret"); got != "api-secret" {
				t.Fatalf("unexpected api secret: %s", got)
			}
			if err := json.NewDecoder(r.Body).Decode(&putBody); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			_, _ = w.Write([]byte(`{}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newSpaceshipProvider()
	p.baseURL = ts.URL + "/api/v1"

	if err := p.Update(context.Background(), testSpaceshipClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if putBody.Force != true {
		t.Fatal("expected force=true")
	}
	if len(putBody.Items) != 1 {
		t.Fatalf("expected 1 item, got %d", len(putBody.Items))
	}
	item := putBody.Items[0]
	if item.Type != "A" || item.Name != "@" || item.Address != "1.1.1.1" || item.TTL != 3600 {
		t.Fatalf("unexpected item: %+v", item)
	}
}

func TestSpaceshipUpdateUpdatesRecord(t *testing.T) {
	var putBody spaceshipRecordsRequest

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/dns/records/example.com":
			_, _ = w.Write([]byte(`{"items":[{"type":"AAAA","name":"@","address":"2001:db8::1","ttl":600}],"total":1}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/dns/records/example.com":
			if err := json.NewDecoder(r.Body).Decode(&putBody); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newSpaceshipProvider()
	p.baseURL = ts.URL + "/api/v1"

	client := testSpaceshipClient()
	client.Credentials["ttl"] = "600"

	if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::2")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if len(putBody.Items) != 1 {
		t.Fatalf("expected 1 item, got %d", len(putBody.Items))
	}
	item := putBody.Items[0]
	if item.Type != "AAAA" || item.Name != "@" || item.Address != "2001:db8::2" || item.TTL != 600 {
		t.Fatalf("unexpected item: %+v", item)
	}
}

func TestSpaceshipUpdateNoopOnSameRecord(t *testing.T) {
	seenPut := false

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/dns/records/example.com":
			_, _ = w.Write([]byte(`{"items":[{"type":"A","name":"@","address":"1.1.1.1","ttl":3600}],"total":1}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/dns/records/example.com":
			seenPut = true
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newSpaceshipProvider()
	p.baseURL = ts.URL + "/api/v1"

	if err := p.Update(context.Background(), testSpaceshipClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if seenPut {
		t.Fatal("expected no write request for identical record")
	}
}

func TestSpaceshipMalformedListResponse(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"items":[`))
			return
		}
		t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
	}))
	defer ts.Close()

	p := newSpaceshipProvider()
	p.baseURL = ts.URL + "/api/v1"

	err := p.Update(context.Background(), testSpaceshipClient(), netip.MustParseAddr("1.1.1.1"))
	if err == nil || !strings.Contains(err.Error(), "decode response") {
		t.Fatalf("expected decode error, got %v", err)
	}
}

func TestSpaceshipAuthError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"unauthorized"}`))
			return
		}
		t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
	}))
	defer ts.Close()

	p := newSpaceshipProvider()
	p.baseURL = ts.URL + "/api/v1"

	err := p.Update(context.Background(), testSpaceshipClient(), netip.MustParseAddr("1.1.1.1"))
	if err == nil || !strings.Contains(err.Error(), "http status 401") {
		t.Fatalf("expected unauthorized error, got %v", err)
	}
}

func TestSpaceshipValidatesRequiredFields(t *testing.T) {
	p := newSpaceshipProvider()

	client := testSpaceshipClient()
	client.Record.Domain = ""
	err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1"))
	if err == nil || !strings.Contains(err.Error(), "record.domain is required") {
		t.Fatalf("expected domain validation error, got %v", err)
	}

	client = testSpaceshipClient()
	client.Credentials = map[string]string{"key": "api-key"}
	err = p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1"))
	if err == nil || !strings.Contains(err.Error(), "credentials.key and credentials.secret are required") {
		t.Fatalf("expected credentials validation error, got %v", err)
	}
}
