package provider

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func TestTrafficrouteCreateRecord(t *testing.T) {
	now := time.Date(2026, 3, 21, 10, 11, 12, 0, time.UTC)
	calls := 0
	var serverURL string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		host := mustHost(t, serverURL)
		verifyTrafficrouteSignedRequest(t, r, host, now, "ak", "sk")

		switch r.URL.Query().Get("Action") {
		case "ListZones":
			if got := r.URL.Query().Get("Key"); got != "example.com" {
				t.Fatalf("unexpected zone key: %s", got)
			}
			_, _ = w.Write([]byte(`{"ResponseMetadata":{"Error":{"Code":"","Message":""}},"Result":{"Zones":[{"ZID":11,"ZoneName":"example.com","RecordCount":1}]}}`))
		case "ListRecords":
			if got := r.URL.Query().Get("ZID"); got != "11" {
				t.Fatalf("unexpected zid: %s", got)
			}
			if got := r.URL.Query().Get("Host"); got != "home" {
				t.Fatalf("unexpected host: %s", got)
			}
			if got := r.URL.Query().Get("Type"); got != "A" {
				t.Fatalf("unexpected type: %s", got)
			}
			if got := r.URL.Query().Get("SearchMode"); got != "exact" {
				t.Fatalf("unexpected search mode: %s", got)
			}
			_, _ = w.Write([]byte(`{"ResponseMetadata":{"Error":{"Code":"","Message":""}},"Result":{"Records":[],"TotalCount":0}}`))
		case "CreateRecord":
			if got := r.Method; got != http.MethodPost {
				t.Fatalf("unexpected method: %s", got)
			}
			body := mustReadTrafficrouteBody(t, r)
			var record trafficrouteRecord
			if err := json.Unmarshal(body, &record); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if record.ZID != 11 || record.Host != "home" || record.Type != "A" || record.Value != "1.2.3.4" || record.TTL != 600 || record.Line != "default" {
				t.Fatalf("unexpected body: %+v", record)
			}
			_, _ = w.Write([]byte(`{"ResponseMetadata":{"Error":{"Code":"","Message":""}},"Result":{"RecordID":"rec-1","Status":true}}`))
		default:
			t.Fatalf("unexpected action: %s", r.URL.Query().Get("Action"))
		}
	}))
	defer ts.Close()
	serverURL = ts.URL

	p := newTrafficrouteProvider()
	p.baseURL = ts.URL
	p.now = func() time.Time { return now }

	client := appconfig.ClientConfig{
		Name:     "node",
		Provider: "trafficroute",
		Record:   appconfig.RecordConfig{Domain: "example.com", SubDomain: "home"},
		Credentials: map[string]string{
			"id":     "ak",
			"secret": "sk",
		},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.2.3.4")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if calls != 3 {
		t.Fatalf("expected 3 requests, got %d", calls)
	}
}

func TestTrafficrouteUpdateAndNoop(t *testing.T) {
	now := time.Date(2026, 3, 21, 10, 11, 12, 0, time.UTC)
	t.Run("update", func(t *testing.T) {
		calls := 0
		var serverURL string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			host := mustHost(t, serverURL)
			verifyTrafficrouteSignedRequest(t, r, host, now, "ak", "sk")
			switch r.URL.Query().Get("Action") {
			case "ListZones":
				_, _ = w.Write([]byte(`{"ResponseMetadata":{"Error":{"Code":"","Message":""}},"Result":{"Zones":[{"ZID":11,"ZoneName":"example.com","RecordCount":1}]}}`))
			case "ListRecords":
				_, _ = w.Write([]byte(`{"ResponseMetadata":{"Error":{"Code":"","Message":""}},"Result":{"Records":[{"ZID":11,"RecordID":"rec-1","Host":"home","Type":"AAAA","Value":"2001:db8::1","TTL":600,"Line":"default"}],"TotalCount":1}}`))
			case "UpdateRecord":
				body := mustReadTrafficrouteBody(t, r)
				var record trafficrouteRecord
				if err := json.Unmarshal(body, &record); err != nil {
					t.Fatalf("decode body: %v", err)
				}
				if record.RecordID != "rec-1" || record.Value != "2001:db8::2" || record.Type != "AAAA" {
					t.Fatalf("unexpected update body: %+v", record)
				}
				_, _ = w.Write([]byte(`{"ResponseMetadata":{"Error":{"Code":"","Message":""}},"Result":{"RecordID":"rec-1","Status":true}}`))
			default:
				t.Fatalf("unexpected action: %s", r.URL.Query().Get("Action"))
			}
		}))
		defer ts.Close()
		serverURL = ts.URL

		p := newTrafficrouteProvider()
		p.baseURL = ts.URL
		p.now = func() time.Time { return now }

		client := appconfig.ClientConfig{
			Name:     "node",
			Provider: "trafficroute",
			Record:   appconfig.RecordConfig{Domain: "example.com", SubDomain: "home"},
			Credentials: map[string]string{
				"id":     "ak",
				"secret": "sk",
			},
		}
		if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::2")); err != nil {
			t.Fatalf("update failed: %v", err)
		}
		if calls != 3 {
			t.Fatalf("expected 3 requests, got %d", calls)
		}
	})

	t.Run("noop", func(t *testing.T) {
		calls := 0
		var serverURL string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			host := mustHost(t, serverURL)
			verifyTrafficrouteSignedRequest(t, r, host, now, "ak", "sk")
			switch r.URL.Query().Get("Action") {
			case "ListZones":
				_, _ = w.Write([]byte(`{"ResponseMetadata":{"Error":{"Code":"","Message":""}},"Result":{"Zones":[{"ZID":11,"ZoneName":"example.com","RecordCount":1}]}}`))
			case "ListRecords":
				_, _ = w.Write([]byte(`{"ResponseMetadata":{"Error":{"Code":"","Message":""}},"Result":{"Records":[{"ZID":11,"RecordID":"rec-1","Host":"@","Type":"A","Value":"1.1.1.1","TTL":600,"Line":"default"}],"TotalCount":1}}`))
			default:
				t.Fatalf("unexpected action: %s", r.URL.Query().Get("Action"))
			}
		}))
		defer ts.Close()
		serverURL = ts.URL

		p := newTrafficrouteProvider()
		p.baseURL = ts.URL
		p.now = func() time.Time { return now }

		client := appconfig.ClientConfig{
			Name:     "node",
			Provider: "trafficroute",
			Record:   appconfig.RecordConfig{Domain: "example.com"},
			Credentials: map[string]string{
				"id":     "ak",
				"secret": "sk",
			},
		}
		if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
			t.Fatalf("update failed: %v", err)
		}
		if calls != 2 {
			t.Fatalf("expected 2 requests, got %d", calls)
		}
	})
}

func TestTrafficrouteHTTPError(t *testing.T) {
	now := time.Date(2026, 3, 21, 10, 11, 12, 0, time.UTC)
	var serverURL string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := mustHost(t, serverURL)
		verifyTrafficrouteSignedRequest(t, r, host, now, "ak", "sk")
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer ts.Close()
	serverURL = ts.URL

	p := newTrafficrouteProvider()
	p.baseURL = ts.URL
	p.now = func() time.Time { return now }

	client := appconfig.ClientConfig{
		Name:     "node",
		Provider: "trafficroute",
		Record:   appconfig.RecordConfig{Domain: "example.com"},
		Credentials: map[string]string{
			"id":     "ak",
			"secret": "sk",
		},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil || !strings.Contains(err.Error(), "trafficroute http status 500") {
		t.Fatalf("expected http error, got %v", err)
	}
}

func TestTrafficrouteMissingCredentials(t *testing.T) {
	p := newTrafficrouteProvider()
	client := appconfig.ClientConfig{
		Name:     "node",
		Provider: "trafficroute",
		Record:   appconfig.RecordConfig{Domain: "example.com"},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func verifyTrafficrouteSignedRequest(t *testing.T, r *http.Request, host string, now time.Time, accessID, secret string) {
	t.Helper()

	if got := r.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("unexpected content type: %s", got)
	}
	if got := r.Host; got != host {
		t.Fatalf("unexpected host header: %s", got)
	}
	if got := r.Header.Get("X-Date"); got != now.UTC().Format("20060102T150405Z") {
		t.Fatalf("unexpected x-date: %s", got)
	}

	body := mustReadTrafficrouteBody(t, r)
	payloadHash := trafficrouteHexSHA256(body)
	if got := r.Header.Get("X-Content-Sha256"); got != payloadHash {
		t.Fatalf("unexpected payload hash: %s", got)
	}

	signedHeaders := []string{"content-type", "host", "x-content-sha256", "x-date"}
	sort.Strings(signedHeaders)
	canonicalHeaders := []string{
		"content-type:application/json",
		"host:" + host,
		"x-content-sha256:" + payloadHash,
		"x-date:" + now.UTC().Format("20060102T150405Z"),
	}
	canonicalRequest := strings.Join([]string{
		r.Method,
		"/",
		r.URL.RawQuery,
		strings.Join(canonicalHeaders, "\n"),
		"",
		strings.Join(signedHeaders, ";"),
		payloadHash,
	}, "\n")
	scope := strings.Join([]string{now.UTC().Format("20060102"), trafficrouteRegion, trafficrouteService, "request"}, "/")
	stringToSign := strings.Join([]string{
		"HMAC-SHA256",
		now.UTC().Format("20060102T150405Z"),
		scope,
		trafficrouteHexSHA256([]byte(canonicalRequest)),
	}, "\n")
	kDate := trafficrouteHMACSHA256([]byte(secret), now.UTC().Format("20060102"))
	kRegion := trafficrouteHMACSHA256(kDate, trafficrouteRegion)
	kService := trafficrouteHMACSHA256(kRegion, trafficrouteService)
	kSigning := trafficrouteHMACSHA256(kService, "request")
	expected := "HMAC-SHA256 Credential=" + accessID + "/" + scope + ", SignedHeaders=" + strings.Join(signedHeaders, ";") + ", Signature=" + hex.EncodeToString(trafficrouteHMACSHA256(kSigning, stringToSign))
	if got := r.Header.Get("Authorization"); got != expected {
		t.Fatalf("unexpected authorization:\n got: %s\nwant: %s", got, expected)
	}
}

func mustReadTrafficrouteBody(t *testing.T, r *http.Request) []byte {
	t.Helper()
	data, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if err := r.Body.Close(); err != nil {
		t.Fatalf("close body: %v", err)
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	return data
}

func mustHost(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	return u.Host
}
