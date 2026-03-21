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

func testRainyunClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "ry",
		Provider: "rainyun",
		Record: appconfig.RecordConfig{
			Domain:    "domain-id",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"id":     "domain-id",
			"secret": "api-key",
		},
	}
}

func rainyunJSON(code int, message string, data any) string {
	byt, _ := json.Marshal(struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    any    `json:"data"`
	}{Code: code, Message: message, Data: data})
	return string(byt)
}

func TestRainyunCreateRecord(t *testing.T) {
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/product/domain/domain-id/dns/":
			_, _ = w.Write([]byte(rainyunJSON(200, "", map[string]any{"Records": []any{}})))
		case r.Method == http.MethodPost && r.URL.Path == "/product/domain/domain-id/dns":
			_, _ = w.Write([]byte(rainyunJSON(200, "", map[string]any{})))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newRainyunProvider()
	p.baseURL = ts.URL

	if err := p.Update(context.Background(), testRainyunClient(), netip.MustParseAddr("1.2.3.4")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected 2 calls, got %d", calls)
	}
}

func TestRainyunUpdateNoOp(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/product/domain/domain-id/dns/" {
			_, _ = w.Write([]byte(rainyunJSON(200, "", map[string]any{
				"Records": []any{map[string]any{"record_id": 10, "host": "home", "type": "A", "value": "1.2.3.4", "line": "DEFAULT", "ttl": 600, "level": 10}},
			})))
			return
		}
		t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
	}))
	defer ts.Close()

	p := newRainyunProvider()
	p.baseURL = ts.URL
	if err := p.Update(context.Background(), testRainyunClient(), netip.MustParseAddr("1.2.3.4")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestRainyunUpdateModify(t *testing.T) {
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/product/domain/domain-id/dns/":
			_, _ = w.Write([]byte(rainyunJSON(200, "", map[string]any{
				"Records": []any{map[string]any{"record_id": 10, "host": "home", "type": "A", "value": "5.6.7.8", "line": "DEFAULT", "ttl": 600, "level": 10}},
			})))
		case r.Method == http.MethodPatch && r.URL.Path == "/product/domain/domain-id/dns":
			_, _ = w.Write([]byte(rainyunJSON(200, "", map[string]any{})))
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newRainyunProvider()
	p.baseURL = ts.URL
	if err := p.Update(context.Background(), testRainyunClient(), netip.MustParseAddr("1.2.3.4")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected 2 calls, got %d", calls)
	}
}

func TestRainyunMissingCreds(t *testing.T) {
	p := newRainyunProvider()
	client := testRainyunClient()
	client.Credentials = map[string]string{}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.2.3.4")); err == nil {
		t.Fatal("expected error")
	}
}

func TestRainyunApiFailure(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(rainyunJSON(500, "boom", map[string]any{})))
	}))
	defer ts.Close()

	p := newRainyunProvider()
	p.baseURL = ts.URL
	if err := p.Update(context.Background(), testRainyunClient(), netip.MustParseAddr("1.2.3.4")); err == nil {
		t.Fatal("expected error")
	}
}
