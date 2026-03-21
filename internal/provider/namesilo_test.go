package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func TestNamesiloCreateRecord(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := mustQuery(t, r.URL.RawQuery)
		switch r.URL.Path {
		case namesiloListRecordsPath:
			if got := q.Get("domain"); got != "example.com" {
				t.Fatalf("domain query = %q", got)
			}
			writeNamesiloXML(t, w, 300, "ok", "")
		case namesiloAddRecordPath:
			assertNamesiloCommon(t, q, "example.com", "@", "A", "1.1.1.1", "3600")
			writeNamesiloXML(t, w, 300, "added", "r1")
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newTestNamesiloProvider(ts.URL)
	client := appconfig.ClientConfig{
		Name:     "test",
		Provider: "namesilo",
		Record:   appconfig.RecordConfig{Domain: "example.com"},
		Credentials: map[string]string{
			"secret": "api-key",
		},
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestNamesiloCreateAAAARecord(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := mustQuery(t, r.URL.RawQuery)
		switch r.URL.Path {
		case namesiloListRecordsPath:
			writeNamesiloXML(t, w, 300, "ok", "")
		case namesiloAddRecordPath:
			assertNamesiloCommon(t, q, "example.com", "home", "AAAA", "2001:db8::1", "7200")
			writeNamesiloXML(t, w, 300, "added", "r1")
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newTestNamesiloProvider(ts.URL)
	client := appconfig.ClientConfig{
		Name:     "test",
		Provider: "namesilo",
		Record:   appconfig.RecordConfig{Domain: "example.com", SubDomain: "home"},
		Credentials: map[string]string{
			"secret": "api-key",
			"ttl":    "7200",
		},
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestNamesiloUpdateAndNoOp(t *testing.T) {
	calls := 0
	updateCalls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		q := mustQuery(t, r.URL.RawQuery)
		switch r.URL.Path {
		case namesiloListRecordsPath:
			if calls == 1 {
				writeNamesiloXML(t, w, 300, "ok", `
					<resource_record>
						<record_id>r1</record_id>
						<type>A</type>
						<host>home</host>
						<value>1.1.1.2</value>
						<ttl>3600</ttl>
					</resource_record>`)
				return
			}
			writeNamesiloXML(t, w, 300, "ok", `
				<resource_record>
					<record_id>r1</record_id>
					<type>A</type>
					<host>home</host>
					<value>1.1.1.3</value>
					<ttl>3600</ttl>
				</resource_record>`)
		case namesiloUpdateRecordPath:
			updateCalls++
			if got := q.Get("domain"); got != "example.com" {
				t.Fatalf("domain query = %q", got)
			}
			if got := q.Get("rrhost"); got != "home" {
				t.Fatalf("rrhost query = %q", got)
			}
			if got := q.Get("rrvalue"); got != "1.1.1.3" {
				t.Fatalf("rrvalue query = %q", got)
			}
			if got := q.Get("rrttl"); got != "3600" {
				t.Fatalf("rrttl query = %q", got)
			}
			if got := q.Get("rrid"); got != "r1" {
				t.Fatalf("rrid query = %q", got)
			}
			writeNamesiloXML(t, w, 300, "updated", "r1")
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newTestNamesiloProvider(ts.URL)
	client := appconfig.ClientConfig{
		Name:     "test",
		Provider: "namesilo",
		Record:   appconfig.RecordConfig{Domain: "example.com", SubDomain: "home"},
		Credentials: map[string]string{
			"secret": "api-key",
		},
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.3")); err != nil {
		t.Fatalf("update failed: %v", err)
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.3")); err != nil {
		t.Fatalf("no-op update failed: %v", err)
	}
	if calls != 3 {
		t.Fatalf("expected three total requests, got %d", calls)
	}
	if updateCalls != 1 {
		t.Fatalf("expected one update request, got %d", updateCalls)
	}
}

func TestNamesiloMissingCredentials(t *testing.T) {
	p := newTestNamesiloProvider("http://example.invalid")
	client := appconfig.ClientConfig{
		Name:     "test",
		Provider: "namesilo",
		Record:   appconfig.RecordConfig{Domain: "example.com"},
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func TestNamesiloListFailure(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == namesiloListRecordsPath {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprint(w, "upstream error")
			return
		}
		t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
	}))
	defer ts.Close()

	p := newTestNamesiloProvider(ts.URL)
	client := appconfig.ClientConfig{
		Name:     "test",
		Provider: "namesilo",
		Record:   appconfig.RecordConfig{Domain: "example.com"},
		Credentials: map[string]string{
			"secret": "api-key",
		},
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func newTestNamesiloProvider(baseURL string) *namesiloProvider {
	p := newNamesiloProvider()
	p.baseURL = baseURL
	return p
}

func mustQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	q, err := url.ParseQuery(raw)
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	return q
}

func assertNamesiloCommon(t *testing.T, q url.Values, domain, host, recordType, value, ttl string) {
	t.Helper()
	if got := q.Get("domain"); got != domain {
		t.Fatalf("domain query = %q", got)
	}
	if got := q.Get("rrhost"); got != host {
		t.Fatalf("rrhost query = %q", got)
	}
	if got := q.Get("rrtype"); got != recordType {
		t.Fatalf("rrtype query = %q", got)
	}
	if got := q.Get("rrvalue"); got != value {
		t.Fatalf("rrvalue query = %q", got)
	}
	if got := q.Get("rrttl"); got != ttl {
		t.Fatalf("rrttl query = %q", got)
	}
}

func writeNamesiloXML(t *testing.T, w http.ResponseWriter, code int, detail string, resources string) {
	t.Helper()
	if strings.TrimSpace(resources) != "" {
		resources = "\n" + strings.TrimSpace(resources) + "\n"
	}
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<namesilo>
  <reply>
    <code>%d</code>
    <detail>%s</detail>%s
  </reply>
</namesilo>`, code, detail, resources)
}
