package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func TestDnspodCreateRecord(t *testing.T) {
	var actions []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		actions = append(actions, r.Header.Get("X-TC-Action"))
		switch r.Header.Get("X-TC-Action") {
		case "DescribeRecordList":
			if !bytes.Contains(body, []byte(`"RecordType":"A"`)) {
				t.Fatalf("unexpected list body: %s", string(body))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{"RecordList": []any{}},
			})
		case "CreateRecord":
			if !bytes.Contains(body, []byte(`"Value":"1.1.1.1"`)) {
				t.Fatalf("unexpected create body: %s", string(body))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{"RecordId": 123},
			})
		default:
			t.Fatalf("unexpected action: %s", r.Header.Get("X-TC-Action"))
		}
	}))
	defer srv.Close()

	p := newDnspodProvider()
	p.endpoint = srv.URL
	client := appconfig.ClientConfig{
		Name:     "test",
		Provider: "dnspod",
		Record:   appconfig.RecordConfig{Domain: "example.com", SubDomain: "home"},
		Credentials: map[string]string{
			"id":     "secret-id",
			"secret": "secret-key",
		},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if len(actions) != 2 || actions[0] != "DescribeRecordList" || actions[1] != "CreateRecord" {
		t.Fatalf("unexpected actions: %#v", actions)
	}
}

func TestDnspodModifyRecordForIPv6(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.Header.Get("X-TC-Action") {
		case "DescribeRecordList":
			if !bytes.Contains(body, []byte(`"RecordType":"AAAA"`)) {
				t.Fatalf("unexpected list body: %s", string(body))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"RecordList": []any{
						map[string]any{
							"Id":         42,
							"SubDomain":  "home",
							"RecordType": "AAAA",
							"RecordLine": "Default",
							"Value":      "2001:db8::1",
						},
					},
				},
			})
		case "ModifyRecord":
			if !bytes.Contains(body, []byte(`"RecordId":42`)) {
				t.Fatalf("unexpected modify body: %s", string(body))
			}
			if !bytes.Contains(body, []byte(`"Value":"2001:db8::2"`)) {
				t.Fatalf("unexpected modify body: %s", string(body))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{}})
		default:
			t.Fatalf("unexpected action: %s", r.Header.Get("X-TC-Action"))
		}
	}))
	defer srv.Close()

	p := newDnspodProvider()
	p.endpoint = srv.URL
	client := appconfig.ClientConfig{
		Name:     "test",
		Provider: "dnspod",
		Record:   appconfig.RecordConfig{Domain: "example.com", SubDomain: "home"},
		Credentials: map[string]string{
			"id":     "secret-id",
			"secret": "secret-key",
		},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::2")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestDnspodRejectsMissingCredentials(t *testing.T) {
	p := newDnspodProvider()
	client := appconfig.ClientConfig{
		Name:     "test",
		Provider: "dnspod",
		Record:   appconfig.RecordConfig{Domain: "example.com"},
		Credentials: map[string]string{
			"secret": "secret-key",
		},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func TestDnspodReturnsErrorOnHTTPFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	p := newDnspodProvider()
	p.endpoint = srv.URL
	client := appconfig.ClientConfig{
		Name:     "test",
		Provider: "dnspod",
		Record:   appconfig.RecordConfig{Domain: "example.com"},
		Credentials: map[string]string{
			"id":     "secret-id",
			"secret": "secret-key",
		},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}
