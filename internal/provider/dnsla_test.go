package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func dnslaTestClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "test-client",
		Provider: "dnsla",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"id":     "account-id",
			"secret": "account-secret",
			"ttl":    "300",
		},
	}
}

func TestDnslaCreateRecord(t *testing.T) {
	var sawList, sawCreate bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == dnslaRecordListPath:
			sawList = true
			wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("account-id:account-secret"))
			if got := r.Header.Get("Authorization"); got != wantAuth {
				t.Fatalf("authorization header: got %q want %q", got, wantAuth)
			}
			if got := r.URL.Query().Get("domain"); got != "example.com" {
				t.Fatalf("domain query: %q", got)
			}
			if got := r.URL.Query().Get("host"); got != "home" {
				t.Fatalf("host query: %q", got)
			}
			if got := r.URL.Query().Get("type"); got != "1" {
				t.Fatalf("type query: %q", got)
			}
			_, _ = w.Write([]byte(`{"code":200,"msg":"ok","data":{"total":0,"results":[]}}`))
		case r.Method == http.MethodPost && r.URL.Path == dnslaRecordPath:
			sawCreate = true
			var payload map[string]any
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode create payload: %v", err)
			}
			if payload["Domain"] != "example.com" || payload["Host"] != "home" || payload["Data"] != "1.1.1.1" {
				t.Fatalf("unexpected payload: %#v", payload)
			}
			if payload["Type"] != float64(1) {
				t.Fatalf("unexpected type: %#v", payload["Type"])
			}
			if payload["TTL"] != float64(300) {
				t.Fatalf("unexpected ttl: %#v", payload["TTL"])
			}
			_, _ = w.Write([]byte(`{"code":200,"msg":"ok","data":{"id":"r1"}}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newDnslaProvider()
	p.baseURL = ts.URL

	if err := p.Update(context.Background(), dnslaTestClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !sawList || !sawCreate {
		t.Fatalf("expected list and create calls, sawList=%v sawCreate=%v", sawList, sawCreate)
	}
}

func TestDnslaUpdateRecord(t *testing.T) {
	var sawUpdate bool
	client := dnslaTestClient()
	client.Record.CustomParams = "id=r2"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == dnslaRecordListPath:
			_, _ = w.Write([]byte(`{"code":200,"msg":"ok","data":{"total":2,"results":[{"id":"r1","host":"home","type":1,"data":"1.1.1.1"},{"id":"r2","host":"home","type":1,"data":"2.2.2.2"}]}}`))
		case r.Method == http.MethodPut && r.URL.Path == dnslaRecordPath:
			sawUpdate = true
			var payload map[string]any
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode update payload: %v", err)
			}
			if payload["Id"] != "r2" {
				t.Fatalf("unexpected record id: %#v", payload["Id"])
			}
			if payload["Data"] != "2.2.2.3" {
				t.Fatalf("unexpected data: %#v", payload["Data"])
			}
			_, _ = w.Write([]byte(`{"code":200,"msg":"ok","data":{"id":"r2"}}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newDnslaProvider()
	p.baseURL = ts.URL

	client.Record.SubDomain = "home"
	if err := p.Update(context.Background(), client, netip.MustParseAddr("2.2.2.3")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !sawUpdate {
		t.Fatal("expected update call")
	}
}

func TestDnslaMissingCredentials(t *testing.T) {
	p := newDnslaProvider()
	client := dnslaTestClient()
	client.Credentials = map[string]string{}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func TestDnslaRecordListFailure(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":403,"msg":"denied","data":{"total":0,"results":[]}}`))
	}))
	defer ts.Close()

	p := newDnslaProvider()
	p.baseURL = ts.URL

	if err := p.Update(context.Background(), dnslaTestClient(), netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func TestDnslaAAAARecord(t *testing.T) {
	var sawCreate bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == dnslaRecordListPath:
			if got := r.URL.Query().Get("type"); got != "28" {
				t.Fatalf("type query: %q", got)
			}
			_, _ = w.Write([]byte(`{"code":200,"msg":"ok","data":{"total":0,"results":[]}}`))
		case r.Method == http.MethodPost && r.URL.Path == dnslaRecordPath:
			sawCreate = true
			var payload map[string]any
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode payload: %v", err)
			}
			if payload["Type"] != float64(28) {
				t.Fatalf("unexpected type: %#v", payload["Type"])
			}
			_, _ = w.Write([]byte(`{"code":200,"msg":"ok","data":{"id":"r1"}}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newDnslaProvider()
	p.baseURL = ts.URL

	client := dnslaTestClient()
	if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !sawCreate {
		t.Fatal("expected AAAA create")
	}
}
