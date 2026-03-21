package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func TestDynadotUpdateSubdomain(t *testing.T) {
	var gotPath string
	var gotQuery string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	p := newDynadotProvider()
	p.baseURL = ts.URL
	p.httpClient = ts.Client()

	client := appconfig.ClientConfig{
		Name:     "node1",
		Provider: "dynadot",
		Record:   appconfig.RecordConfig{Domain: "example.com", SubDomain: "home"},
		Credentials: map[string]string{
			"pwd": "dynadot-secret",
			"ttl": "600",
		},
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.2.3.4")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if gotPath != "/set_ddns" {
		t.Fatalf("unexpected path: %s", gotPath)
	}
	vals, err := url.ParseQuery(gotQuery)
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	if vals.Get("domain") != "example.com" || vals.Get("subDomain") != "home" || vals.Get("containRoot") != "false" {
		t.Fatalf("unexpected query: %v", vals)
	}
	if vals.Get("ip") != "1.2.3.4" || vals.Get("type") != "A" || vals.Get("ttl") != "600" {
		t.Fatalf("unexpected query values: %v", vals)
	}
}

func TestDynadotUpdateRootDomain(t *testing.T) {
	var gotQuery string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	p := newDynadotProvider()
	p.baseURL = ts.URL
	p.httpClient = ts.Client()

	client := appconfig.ClientConfig{
		Name:     "node1",
		Provider: "dynadot",
		Record:   appconfig.RecordConfig{Domain: "example.com"},
		Credentials: map[string]string{
			"password": "dynadot-secret",
		},
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	vals, err := url.ParseQuery(gotQuery)
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	if vals.Get("containRoot") != "true" || vals.Get("type") != "AAAA" {
		t.Fatalf("unexpected query values: %v", vals)
	}
}

func TestDynadotUpdateFailsWithoutPassword(t *testing.T) {
	p := newDynadotProvider()
	client := appconfig.ClientConfig{
		Name:        "node1",
		Provider:    "dynadot",
		Record:      appconfig.RecordConfig{Domain: "example.com"},
		Credentials: map[string]string{},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.2.3.4")); err == nil {
		t.Fatal("expected error")
	}
}

func TestDynadotUpdatePropagatesHTTPError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("bad request"))
	}))
	defer ts.Close()

	p := newDynadotProvider()
	p.baseURL = ts.URL
	p.httpClient = ts.Client()

	client := appconfig.ClientConfig{
		Name:     "node1",
		Provider: "dynadot",
		Record:   appconfig.RecordConfig{Domain: "example.com"},
		Credentials: map[string]string{
			"pwd": "dynadot-secret",
		},
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.2.3.4")); err == nil {
		t.Fatal("expected error")
	}
}
