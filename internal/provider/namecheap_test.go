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

func testNamecheapClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "nc",
		Provider: "namecheap",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"password": "secret-token",
		},
	}
}

func TestNamecheapUpdateSuccess(t *testing.T) {
	called := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Method != http.MethodGet {
			t.Fatalf("unexpected method: %s", r.Method)
		}
		if r.URL.Path != "/update" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		q := r.URL.Query()
		if got := q.Get("host"); got != "home" {
			t.Fatalf("host=%q", got)
		}
		if got := q.Get("domain"); got != "example.com" {
			t.Fatalf("domain=%q", got)
		}
		if got := q.Get("password"); got != "secret-token" {
			t.Fatalf("password=%q", got)
		}
		if got := q.Get("ip"); got != "1.2.3.4" {
			t.Fatalf("ip=%q", got)
		}
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="utf-8"?><interface-response><ErrCount>0</ErrCount></interface-response>`))
	}))
	defer ts.Close()

	p := newNamecheapProvider()
	p.baseURL = ts.URL

	if err := p.Update(context.Background(), testNamecheapClient(), netip.MustParseAddr("1.2.3.4")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !called {
		t.Fatal("server not called")
	}
}

func TestNamecheapUpdateFailureBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="utf-8"?><interface-response><ErrCount>1</ErrCount><Errors><Err>bad</Err></Errors></interface-response>`))
	}))
	defer ts.Close()

	p := newNamecheapProvider()
	p.baseURL = ts.URL

	err := p.Update(context.Background(), testNamecheapClient(), netip.MustParseAddr("1.2.3.4"))
	if err == nil {
		t.Fatal("expected error")
	}
	if got := err.Error(); got == "" || got == fmt.Sprintf("%v", nil) {
		t.Fatal("expected non-empty error")
	}
}

func TestNamecheapMissingPassword(t *testing.T) {
	p := newNamecheapProvider()
	client := testNamecheapClient()
	client.Credentials = map[string]string{}

	err := p.Update(context.Background(), client, netip.MustParseAddr("1.2.3.4"))
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestNamecheapIPv6Rejected(t *testing.T) {
	p := newNamecheapProvider()
	err := p.Update(context.Background(), testNamecheapClient(), netip.MustParseAddr("2001:db8::1"))
	if err == nil {
		t.Fatal("expected error")
	}
}
