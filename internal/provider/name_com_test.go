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

func TestNameComCreateRecord(t *testing.T) {
	var gotMethod, gotPath string
	var gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/core/v1/domains/example.com/records":
			_ = json.NewEncoder(w).Encode(nameComRecordListResponse{Records: nil})
		case r.Method == http.MethodPost && r.URL.Path == "/core/v1/domains/example.com/records":
			var payload nameComRecordPayload
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode payload: %v", err)
			}
			if payload.Answer != "1.1.1.1" || payload.Type != "A" || payload.Host != "home" || payload.TTL != 600 {
				t.Fatalf("unexpected payload: %+v", payload)
			}
			_ = json.NewEncoder(w).Encode(nameComRecord{ID: 1, Host: payload.Host, Type: payload.Type, Answer: payload.Answer, TTL: payload.TTL})
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newNameComProvider()
	p.baseURL = ts.URL
	client := appconfig.ClientConfig{
		Name:     "test",
		Provider: "name_com",
		Record:   appconfig.RecordConfig{Domain: "example.com", SubDomain: "home"},
		Credentials: map[string]string{
			"username": "user",
			"token":    "secret",
		},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/core/v1/domains/example.com/records" {
		t.Fatalf("unexpected request: %s %s", gotMethod, gotPath)
	}
	if gotAuth == "" {
		t.Fatal("expected basic auth header")
	}
}

func TestNameComUpdateRecord(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/core/v1/domains/example.com/records":
			_ = json.NewEncoder(w).Encode(nameComRecordListResponse{Records: []nameComRecord{{ID: 9, Host: "home", Type: "A", Answer: "2.2.2.2", TTL: 600}}})
		case r.Method == http.MethodPut && r.URL.Path == "/core/v1/domains/example.com/records/9":
			var payload nameComRecordPayload
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode payload: %v", err)
			}
			if payload.Answer != "1.1.1.1" || payload.Type != "A" || payload.Host != "home" {
				t.Fatalf("unexpected payload: %+v", payload)
			}
			_ = json.NewEncoder(w).Encode(nameComRecord{ID: 9, Host: payload.Host, Type: payload.Type, Answer: payload.Answer, TTL: payload.TTL})
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newNameComProvider()
	p.baseURL = ts.URL
	client := appconfig.ClientConfig{
		Name:     "test",
		Provider: "name_com",
		Record:   appconfig.RecordConfig{Domain: "example.com", SubDomain: "home"},
		Credentials: map[string]string{
			"username": "user",
			"token":    "secret",
		},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update: %v", err)
	}
}

func TestNameComNoopSameIP(t *testing.T) {
	called := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		if r.Method == http.MethodGet && r.URL.Path == "/core/v1/domains/example.com/records" {
			_ = json.NewEncoder(w).Encode(nameComRecordListResponse{Records: []nameComRecord{{ID: 9, Host: "@", Type: "AAAA", Answer: "2001:db8::1", TTL: 600}}})
			return
		}
		t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
	}))
	defer ts.Close()

	p := newNameComProvider()
	p.baseURL = ts.URL
	client := appconfig.ClientConfig{
		Name:     "test",
		Provider: "name_com",
		Record:   appconfig.RecordConfig{Domain: "example.com", SubDomain: "@"},
		Credentials: map[string]string{
			"username": "user",
			"token":    "secret",
		},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatalf("update: %v", err)
	}
	if called != 1 {
		t.Fatalf("unexpected requests: %d", called)
	}
}

func TestNameComMissingCredentials(t *testing.T) {
	p := newNameComProvider()
	err := p.Update(context.Background(), appconfig.ClientConfig{Record: appconfig.RecordConfig{Domain: "example.com"}}, netip.MustParseAddr("1.1.1.1"))
	if err == nil {
		t.Fatal("expected error")
	}
}
