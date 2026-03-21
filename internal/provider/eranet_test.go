package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func testEranetClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "node1",
		Provider: "eranet",
		Record:   appconfig.RecordConfig{Domain: "example.com", SubDomain: "home"},
		Credentials: map[string]string{
			"id":     "instance-1",
			"secret": "secret-1",
		},
	}
}

func TestEranetCreateARecord(t *testing.T) {
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch {
		case r.URL.Path == "/api/Dns/DescribeRecordIndex":
			if got := r.URL.Query().Get("Domain"); got != "example.com" {
				t.Fatalf("domain query = %q", got)
			}
			if got := r.URL.Query().Get("Host"); got != "home" {
				t.Fatalf("host query = %q", got)
			}
			_, _ = w.Write([]byte(`{"RequestId":"1","Id":0,"error":"","Data":[]}`))
		case r.URL.Path == "/api/Dns/AddDomainRecord":
			if got := r.URL.Query().Get("Type"); got != "A" {
				t.Fatalf("type query = %q", got)
			}
			if got := r.URL.Query().Get("Value"); got != "1.1.1.1" {
				t.Fatalf("value query = %q", got)
			}
			_, _ = w.Write([]byte(`{"RequestId":"2","Id":0,"error":""}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newEranetProvider()
	p.baseURL = ts.URL
	if err := p.Update(context.Background(), testEranetClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update: %v", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
}

func TestEranetUpdateAAAARecordWithCustomID(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/Dns/DescribeRecordIndex":
			_, _ = w.Write([]byte(`{"RequestId":"1","Id":0,"error":"","Data":[{"id":10,"domain":"example.com","host":"home","type":"AAAA","value":"2001:db8::1"},{"id":22,"domain":"example.com","host":"home","type":"AAAA","value":"2001:db8::2"}]}`))
		case r.URL.Path == "/api/Dns/UpdateDomainRecord":
			if got := r.URL.Query().Get("Type"); got != "AAAA" {
				t.Fatalf("type query = %q", got)
			}
			if got := r.URL.Query().Get("Id"); got != "22" {
				t.Fatalf("id query = %q", got)
			}
			_, _ = w.Write([]byte(`{"RequestId":"2","Id":0,"error":""}`))
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	client := testEranetClient()
	client.Record.CustomParams = "Id=22"
	p := newEranetProvider()
	p.baseURL = ts.URL
	if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::3")); err != nil {
		t.Fatalf("update: %v", err)
	}
}

func TestEranetNoopWhenSameValue(t *testing.T) {
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/Dns/DescribeRecordIndex" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"RequestId":"1","Id":0,"error":"","Data":[{"id":10,"domain":"example.com","host":"home","type":"A","value":"1.1.1.1"}]}`))
	}))
	defer ts.Close()

	p := newEranetProvider()
	p.baseURL = ts.URL
	if err := p.Update(context.Background(), testEranetClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update: %v", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

func TestEranetMissingCredentials(t *testing.T) {
	p := newEranetProvider()
	client := testEranetClient()
	client.Credentials = map[string]string{}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}
