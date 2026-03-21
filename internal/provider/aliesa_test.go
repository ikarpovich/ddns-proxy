package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func newTestAliesaProvider(endpoint string) *aliesaProvider {
	p := newAliesaProvider()
	p.endpoint = endpoint
	p.now = func() time.Time { return time.Date(2025, 3, 21, 12, 0, 0, 0, time.UTC) }
	p.nonce = func() string { return "fixed-nonce" }
	p.httpClient = &http.Client{}
	return p
}

func testAliesaClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "node-a",
		Provider: "aliesa",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"id":     "akid",
			"secret": "secret",
		},
	}
}

func TestAliesaCreateRecord(t *testing.T) {
	var seen []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Query().Get("Action"))
		switch r.URL.Query().Get("Action") {
		case "ListSites":
			if got := r.URL.Query().Get("SiteName"); got != "example.com" {
				t.Fatalf("site name = %q", got)
			}
			_, _ = w.Write([]byte(`{"TotalCount":1,"Sites":[{"SiteId":11,"SiteName":"example.com","AccessType":"DNS"}]}`))
		case "ListRecords":
			if got := r.URL.Query().Get("SiteId"); got != "11" {
				t.Fatalf("site id = %q", got)
			}
			if got := r.URL.Query().Get("RecordName"); got != "home.example.com" {
				t.Fatalf("record name = %q", got)
			}
			if got := r.URL.Query().Get("Type"); got != "A" {
				t.Fatalf("type = %q", got)
			}
			_, _ = w.Write([]byte(`{"TotalCount":0,"Records":[]}`))
		case "CreateRecord":
			if got := r.URL.Query().Get("Ttl"); got != "600" {
				t.Fatalf("ttl = %q", got)
			}
			if got := r.URL.Query().Get("Data"); got != `{"Value":"1.1.1.1"}` {
				t.Fatalf("data = %q", got)
			}
			_, _ = w.Write([]byte(`{"RecordId":123}`))
		default:
			t.Fatalf("unexpected action: %s", r.URL.Query().Get("Action"))
		}
	}))
	defer ts.Close()

	p := newTestAliesaProvider(ts.URL)
	if err := p.Update(context.Background(), testAliesaClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}

	sort.Strings(seen)
	joined := strings.Join(seen, ",")
	if joined != "CreateRecord,ListRecords,ListSites" {
		t.Fatalf("seen actions = %s", joined)
	}
}

func TestAliesaUpdateRecordIPv6(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("Action") {
		case "ListRecords":
			if got := r.URL.Query().Get("Type"); got != "AAAA" {
				t.Fatalf("type = %q", got)
			}
			_, _ = w.Write([]byte(`{"TotalCount":1,"Records":[{"RecordId":7,"RecordName":"home.example.com","Data":{"Value":"2001:db8::2"}}]}`))
		case "UpdateRecord":
			if got := r.URL.Query().Get("RecordId"); got != "7" {
				t.Fatalf("record id = %q", got)
			}
			if got := r.URL.Query().Get("Data"); got != `{"Value":"2001:db8::1"}` {
				t.Fatalf("data = %q", got)
			}
			_, _ = w.Write([]byte(`{"RecordId":0}`))
		default:
			t.Fatalf("unexpected action: %s", r.URL.Query().Get("Action"))
		}
	}))
	defer ts.Close()

	p := newTestAliesaProvider(ts.URL)
	client := testAliesaClient()
	client.Record.CustomParams = "SiteId=11&ttl=900"

	if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestAliesaMissingCredentials(t *testing.T) {
	p := newTestAliesaProvider("http://example.invalid")
	client := testAliesaClient()
	client.Credentials = map[string]string{}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func TestAliesaMissingSite(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("Action") != "ListSites" {
			t.Fatalf("unexpected action: %s", r.URL.Query().Get("Action"))
		}
		_, _ = w.Write([]byte(`{"TotalCount":0,"Sites":[]}`))
	}))
	defer ts.Close()

	p := newTestAliesaProvider(ts.URL)
	if err := p.Update(context.Background(), testAliesaClient(), netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}
