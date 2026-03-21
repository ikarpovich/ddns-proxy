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

func TestPorkbunCreateRecord(t *testing.T) {
	var sawRetrieve, sawCreate bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/json/v3/dns/retrieveByNameType/example.com/A/home":
			sawRetrieve = true
			_ = json.NewEncoder(w).Encode(porkbunResponse{Status: "SUCCESS", Records: nil})
		case r.Method == http.MethodPost && r.URL.Path == "/api/json/v3/dns/create/example.com":
			sawCreate = true
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode create body: %v", err)
			}
			if body["apikey"] != "public-key" || body["secretapikey"] != "secret-key" {
				t.Fatalf("unexpected credentials: %#v", body)
			}
			if body["name"] != "home" || body["type"] != "A" || body["content"] != "1.1.1.1" || body["ttl"] != "720" {
				t.Fatalf("unexpected create body: %#v", body)
			}
			_ = json.NewEncoder(w).Encode(porkbunResponse{Status: "SUCCESS", ID: "r1"})
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newTestPorkbunProvider(ts)
	client := porkbunTestClient()
	client.Credentials["ttl"] = "720"

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !sawRetrieve || !sawCreate {
		t.Fatalf("expected retrieve and create calls, sawRetrieve=%v sawCreate=%v", sawRetrieve, sawCreate)
	}
}

func TestPorkbunUpdateRecord(t *testing.T) {
	var sawUpdate bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/json/v3/dns/retrieveByNameType/example.com/AAAA/home":
			_ = json.NewEncoder(w).Encode(porkbunResponse{Status: "SUCCESS", Records: []porkbunRecord{{ID: "r2", Name: "home.example.com", Type: "AAAA", Content: "2001:db8::1"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/json/v3/dns/editByNameType/example.com/AAAA/home":
			sawUpdate = true
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode update body: %v", err)
			}
			if body["content"] != "2001:db8::2" || body["ttl"] != "600" {
				t.Fatalf("unexpected update body: %#v", body)
			}
			_ = json.NewEncoder(w).Encode(porkbunResponse{Status: "SUCCESS"})
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newTestPorkbunProvider(ts)
	client := porkbunTestClient()

	if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::2")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !sawUpdate {
		t.Fatal("expected update call")
	}
}

func TestPorkbunNoopWhenUnchanged(t *testing.T) {
	var calls int

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/json/v3/dns/retrieveByNameType/example.com/A":
			_ = json.NewEncoder(w).Encode(porkbunResponse{Status: "SUCCESS", Records: []porkbunRecord{{ID: "r1", Name: "example.com", Type: "A", Content: "1.1.1.1"}}})
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newTestPorkbunProvider(ts)
	client := porkbunTestClient()
	client.Record.SubDomain = ""

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected one request, got %d", calls)
	}
}

func TestPorkbunMissingCredentials(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	defer ts.Close()

	p := newTestPorkbunProvider(ts)
	client := porkbunTestClient()
	client.Credentials = map[string]string{}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func TestPorkbunProviderErrors(t *testing.T) {
	t.Run("retrieve failure", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/json/v3/dns/retrieveByNameType/example.com/A/home" {
				_ = json.NewEncoder(w).Encode(porkbunResponse{Status: "ERROR", Message: "denied"})
				return
			}
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}))
		defer ts.Close()

		p := newTestPorkbunProvider(ts)
		if err := p.Update(context.Background(), porkbunTestClient(), netip.MustParseAddr("1.1.1.1")); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("create failure", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/json/v3/dns/retrieveByNameType/example.com/A/home":
				_ = json.NewEncoder(w).Encode(porkbunResponse{Status: "SUCCESS"})
			case "/api/json/v3/dns/create/example.com":
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte("upstream error"))
			default:
				t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
			}
		}))
		defer ts.Close()

		p := newTestPorkbunProvider(ts)
		if err := p.Update(context.Background(), porkbunTestClient(), netip.MustParseAddr("1.1.1.1")); err == nil {
			t.Fatal("expected error")
		}
	})
}

func porkbunTestClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "test-client",
		Provider: "porkbun",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"apikey":       "public-key",
			"secretapikey": "secret-key",
		},
	}
}

func newTestPorkbunProvider(ts *httptest.Server) *porkbunProvider {
	p := newPorkbunProvider()
	p.baseURL = ts.URL + "/api/json/v3"
	p.httpClient = ts.Client()
	return p
}
