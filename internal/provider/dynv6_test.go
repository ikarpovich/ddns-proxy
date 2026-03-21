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

func testDynv6Client() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "test-client",
		Provider: "dynv6",
		Record: appconfig.RecordConfig{
			Domain:    "example.dynv6.net",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"token": "dynv6-token",
		},
	}
}

func TestDynv6CreateRecord(t *testing.T) {
	var calls []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/zones":
			_ = json.NewEncoder(w).Encode([]dynv6Zone{{ID: 1, Name: "example.dynv6.net"}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/zones/1/records":
			_ = json.NewEncoder(w).Encode([]dynv6Record{})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/zones/1/records":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if body["name"] != "home" || body["type"] != "A" || body["data"] != "1.1.1.1" {
				t.Fatalf("unexpected create payload: %#v", body)
			}
			w.WriteHeader(http.StatusCreated)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newDynv6Provider()
	p.baseURL = ts.URL
	if err := p.Update(context.Background(), testDynv6Client(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestDynv6UpdateExistingRecord(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/zones":
			_ = json.NewEncoder(w).Encode([]dynv6Zone{{ID: 1, Name: "example.dynv6.net"}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/zones/1/records":
			_ = json.NewEncoder(w).Encode([]dynv6Record{{ID: 9, Name: "home", Type: "AAAA", Data: "2001:db8::1"}})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v2/zones/1/records/9":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if body["data"] != "2001:db8::2" || body["type"] != "AAAA" {
				t.Fatalf("unexpected patch payload: %#v", body)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newDynv6Provider()
	p.baseURL = ts.URL
	client := testDynv6Client()
	if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::2")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestDynv6ZoneRootNoop(t *testing.T) {
	client := testDynv6Client()
	client.Record.SubDomain = ""

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/zones":
			_ = json.NewEncoder(w).Encode([]dynv6Zone{{ID: 1, Name: "example.dynv6.net", Ipv4: "1.1.1.1"}})
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newDynv6Provider()
	p.baseURL = ts.URL
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestDynv6MissingToken(t *testing.T) {
	p := newDynv6Provider()
	client := testDynv6Client()
	client.Credentials = map[string]string{}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}
