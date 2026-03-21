package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func alidnsTestClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "test-client",
		Provider: "alidns",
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

func newTestAlidnsProvider(ts *httptest.Server) *alidnsProvider {
	p := newAlidnsProvider()
	p.endpoint = ts.URL
	p.now = func() time.Time {
		return time.Date(2026, 3, 21, 0, 0, 0, 0, time.UTC)
	}
	p.nonce = func() string { return "nonce" }
	return p
}

func readAlidnsForm(t *testing.T, r *http.Request) url.Values {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read request body: %v", err)
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		t.Fatalf("parse request body: %v", err)
	}
	return values
}

func TestAlidnsCreatesARecord(t *testing.T) {
	calls := []string{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := readAlidnsForm(t, r)
		action := values.Get("Action")
		calls = append(calls, action)

		switch action {
		case "DescribeSubDomainRecords":
			_, _ = w.Write([]byte(`{"DomainRecords":{"Record":[]}}`))
		case "AddDomainRecord":
			if got := values.Get("RR"); got != "home" {
				t.Fatalf("RR mismatch: %q", got)
			}
			if got := values.Get("Type"); got != "A" {
				t.Fatalf("type mismatch: %q", got)
			}
			if got := values.Get("Value"); got != "1.1.1.1" {
				t.Fatalf("value mismatch: %q", got)
			}
			_, _ = w.Write([]byte(`{"RecordId":"r1"}`))
		default:
			t.Fatalf("unexpected action: %s", action)
		}
	}))
	defer ts.Close()

	p := newTestAlidnsProvider(ts)
	if err := p.Update(context.Background(), alidnsTestClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if len(calls) != 2 || calls[0] != "DescribeSubDomainRecords" || calls[1] != "AddDomainRecord" {
		t.Fatalf("unexpected actions: %v", calls)
	}
}

func TestAlidnsCreatesAAAARecord(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := readAlidnsForm(t, r)
		switch values.Get("Action") {
		case "DescribeSubDomainRecords":
			_, _ = w.Write([]byte(`{"DomainRecords":{"Record":[]}}`))
		case "AddDomainRecord":
			if got := values.Get("Type"); got != "AAAA" {
				t.Fatalf("type mismatch: %q", got)
			}
			if got := values.Get("Value"); got != "2001:db8::1" {
				t.Fatalf("value mismatch: %q", got)
			}
			_, _ = w.Write([]byte(`{"RecordId":"r1"}`))
		default:
			t.Fatalf("unexpected action: %s", values.Get("Action"))
		}
	}))
	defer ts.Close()

	p := newTestAlidnsProvider(ts)
	if err := p.Update(context.Background(), alidnsTestClient(), netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestAlidnsUpdatesExistingRecord(t *testing.T) {
	calls := []string{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := readAlidnsForm(t, r)
		action := values.Get("Action")
		calls = append(calls, action)

		switch action {
		case "DescribeSubDomainRecords":
			_, _ = w.Write([]byte(`{"DomainRecords":{"Record":[{"RecordId":"r1","RR":"home","Type":"A","Value":"2.2.2.2"}]}}`))
		case "UpdateDomainRecord":
			if got := values.Get("RecordId"); got != "r1" {
				t.Fatalf("record id mismatch: %q", got)
			}
			if got := values.Get("Value"); got != "1.1.1.1" {
				t.Fatalf("value mismatch: %q", got)
			}
			_, _ = w.Write([]byte(`{"RecordId":"r1"}`))
		default:
			t.Fatalf("unexpected action: %s", action)
		}
	}))
	defer ts.Close()

	p := newTestAlidnsProvider(ts)
	if err := p.Update(context.Background(), alidnsTestClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if len(calls) != 2 || calls[0] != "DescribeSubDomainRecords" || calls[1] != "UpdateDomainRecord" {
		t.Fatalf("unexpected actions: %v", calls)
	}
}

func TestAlidnsNoopWhenValueMatches(t *testing.T) {
	calls := []string{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := readAlidnsForm(t, r)
		action := values.Get("Action")
		calls = append(calls, action)

		switch action {
		case "DescribeSubDomainRecords":
			_, _ = w.Write([]byte(`{"DomainRecords":{"Record":[{"RecordId":"r1","RR":"home","Type":"A","Value":"1.1.1.1"}]}}`))
		default:
			t.Fatalf("unexpected action: %s", action)
		}
	}))
	defer ts.Close()

	p := newTestAlidnsProvider(ts)
	if err := p.Update(context.Background(), alidnsTestClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if len(calls) != 1 || calls[0] != "DescribeSubDomainRecords" {
		t.Fatalf("unexpected actions: %v", calls)
	}
}

func TestAlidnsMissingCredentials(t *testing.T) {
	p := newAlidnsProvider()
	client := alidnsTestClient()
	client.Credentials = map[string]string{}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func TestAlidnsBackendError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer ts.Close()

	p := newTestAlidnsProvider(ts)
	err := p.Update(context.Background(), alidnsTestClient(), netip.MustParseAddr("1.1.1.1"))
	if err == nil {
		t.Fatal("expected error")
	}
}
