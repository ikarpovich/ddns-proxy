package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func testCallbackClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "test-client",
		Provider: "callback",
		Record: appconfig.RecordConfig{
			Domain:       "example.com",
			SubDomain:    "home",
			CustomParams: "label=blue",
		},
		Credentials: map[string]string{
			"url": "http://example.invalid/callback?ip=#{ip}&domain=#{domain}&type=#{recordType}&label=#{label}",
		},
	}
}

func TestCallbackUpdateGETSuccess(t *testing.T) {
	var gotMethod string
	var gotPath string
	var gotContentType string
	var gotBody string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.RequestURI()
		gotContentType = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := testCallbackClient()
	client.Credentials["url"] = ts.URL + "/callback?ip=#{ip}&domain=#{domain}&type=#{recordType}&label=#{label}"
	p := newCallbackProvider()
	p.httpClient = ts.Client()

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if gotMethod != http.MethodGet {
		t.Fatalf("method = %s", gotMethod)
	}
	if gotContentType != "application/x-www-form-urlencoded" {
		t.Fatalf("content-type = %s", gotContentType)
	}
	if gotBody != "" {
		t.Fatalf("body = %q", gotBody)
	}
	if gotPath != "/callback?ip=1.1.1.1&domain=home.example.com&type=A&label=blue" {
		t.Fatalf("path = %s", gotPath)
	}
}

func TestCallbackUpdatePOSTSuccess(t *testing.T) {
	var gotMethod string
	var gotContentType string
	var gotBody string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	client := testCallbackClient()
	client.Credentials["url"] = ts.URL + "/callback"
	client.Credentials["body"] = `{"ip":"#{ip}","domain":"#{domain}","type":"#{recordType}","label":"#{label}"}`
	p := newCallbackProvider()
	p.httpClient = ts.Client()

	if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method = %s", gotMethod)
	}
	if gotContentType != "application/json" {
		t.Fatalf("content-type = %s", gotContentType)
	}
	if gotBody != `{"ip":"2001:db8::1","domain":"home.example.com","type":"AAAA","label":"blue"}` {
		t.Fatalf("body = %s", gotBody)
	}
}

func TestCallbackUpdateFailsOnServerError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer ts.Close()

	client := testCallbackClient()
	client.Credentials["url"] = ts.URL + "/callback"
	p := newCallbackProvider()
	p.httpClient = ts.Client()

	err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1"))
	if err == nil {
		t.Fatal("expected error")
	}
}
