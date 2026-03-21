package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func edgeOneClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "edge",
		Provider: "edgeone",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"id":     "secret-id",
			"secret": "secret-key",
		},
	}
}

func TestEdgeOneCreateRecord(t *testing.T) {
	var actions []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actions = append(actions, r.Header.Get("X-TC-Action"))
		body, _ := io.ReadAll(r.Body)
		defer func() { _ = r.Body.Close() }()
		switch r.Header.Get("X-TC-Action") {
		case "DescribeZones":
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"TotalCount": 1, "Zones": []map[string]string{{"ZoneId": "zone-1", "ZoneName": "example.com"}}}})
		case "DescribeDnsRecords":
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"TotalCount": 0, "DnsRecords": []any{}}})
		case "CreateDnsRecord":
			var payload edgeOneRecord
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("unmarshal create payload: %v", err)
			}
			if payload.ZoneId != "zone-1" || payload.Name != "home.example.com" || payload.Type != "A" || payload.Content != "1.1.1.1" || payload.Location != "Default" {
				t.Fatalf("unexpected create payload: %+v", payload)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{}})
		default:
			t.Fatalf("unexpected action %q", r.Header.Get("X-TC-Action"))
		}
	}))
	defer ts.Close()

	p := newEdgeOneProvider()
	p.baseURL = ts.URL
	p.now = func() time.Time { return time.Unix(1700000000, 0).UTC() }
	p.nonce = func() string { return "nonce" }

	if err := p.Update(context.Background(), edgeOneClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if len(actions) != 3 || actions[0] != "DescribeZones" || actions[1] != "DescribeDnsRecords" || actions[2] != "CreateDnsRecord" {
		t.Fatalf("unexpected actions: %#v", actions)
	}
}

func TestEdgeOneModifyRecord(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-TC-Action") {
		case "DescribeZones":
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"TotalCount": 1, "Zones": []map[string]string{{"ZoneId": "zone-1", "ZoneName": "example.com"}}}})
		case "DescribeDnsRecords":
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"TotalCount": 1, "DnsRecords": []map[string]any{{"RecordId": "r1", "Name": "home.example.com", "Type": "AAAA", "Content": "2001:db8::1", "Status": "enable", "Location": "Default", "TTL": 600}}}})
		case "ModifyDnsRecords":
			var payload struct {
				ZoneId     string          `json:"ZoneId"`
				DnsRecords []edgeOneRecord `json:"DnsRecords"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode modify payload: %v", err)
			}
			if payload.ZoneId != "zone-1" || len(payload.DnsRecords) != 1 {
				t.Fatalf("unexpected modify payload: %+v", payload)
			}
			rec := payload.DnsRecords[0]
			if rec.RecordId != "r1" || rec.Name != "home.example.com" || rec.Type != "AAAA" || rec.Content != "2001:db8::2" {
				t.Fatalf("unexpected record: %+v", rec)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{}})
		default:
			t.Fatalf("unexpected action %q", r.Header.Get("X-TC-Action"))
		}
	}))
	defer ts.Close()

	p := newEdgeOneProvider()
	p.baseURL = ts.URL
	p.now = func() time.Time { return time.Unix(1700000000, 0).UTC() }
	p.nonce = func() string { return "nonce" }

	if err := p.Update(context.Background(), edgeOneClient(), netip.MustParseAddr("2001:db8::2")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestEdgeOneNoopAndValidationErrors(t *testing.T) {
	p := newEdgeOneProvider()
	p.baseURL = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-TC-Action") {
		case "DescribeZones":
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"TotalCount": 1, "Zones": []map[string]string{{"ZoneId": "zone-1", "ZoneName": "example.com"}}}})
		case "DescribeDnsRecords":
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"TotalCount": 1, "DnsRecords": []map[string]any{{"RecordId": "r1", "Name": "home.example.com", "Type": "A", "Content": "1.1.1.1", "Status": "enable", "Location": "Default", "TTL": 600}}}})
		default:
			t.Fatalf("unexpected action %q", r.Header.Get("X-TC-Action"))
		}
	})).URL
	p.now = func() time.Time { return time.Unix(1700000000, 0).UTC() }
	p.nonce = func() string { return "nonce" }

	if err := p.Update(context.Background(), edgeOneClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("expected noop to succeed: %v", err)
	}

	bad := edgeOneClient()
	bad.Credentials = map[string]string{}
	if err := p.Update(context.Background(), bad, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected missing credentials error")
	}
}

func TestEdgeOneZoneNotFound(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-TC-Action") == "DescribeZones" {
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"TotalCount": 0, "Zones": []any{}}})
			return
		}
		t.Fatalf("unexpected action %q", r.Header.Get("X-TC-Action"))
	}))
	defer ts.Close()

	p := newEdgeOneProvider()
	p.baseURL = ts.URL
	p.now = func() time.Time { return time.Unix(1700000000, 0).UTC() }
	p.nonce = func() string { return "nonce" }

	if err := p.Update(context.Background(), edgeOneClient(), netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected zone lookup error")
	}
}
