package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func testBaiduClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "baidu-test",
		Provider: "baiducloud",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"id":     "ak",
			"secret": "sk",
			"ttl":    "600",
		},
	}
}

func decodeBody(t *testing.T, r *http.Request, out any) {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("decode body: %v", err)
	}
}

func TestBaiducloudCreateRecord(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "bce-auth-v1/ak/") {
			t.Fatalf("missing baidu auth header: %q", r.Header.Get("Authorization"))
		}
		switch r.URL.Path {
		case "/v1/domain/resolve/list":
			var req baiduListRequest
			decodeBody(t, r, &req)
			if req.Domain != "example.com" {
				t.Fatalf("unexpected list domain: %+v", req)
			}
			_, _ = w.Write([]byte(`{"totalCount":0,"result":[]}`))
		case "/v1/domain/resolve/add":
			var req baiduCreateRequest
			decodeBody(t, r, &req)
			if req.Domain != "home" || req.RdType != "A" || req.Rdata != "1.1.1.1" || req.ZoneName != "example.com" || req.TTL != 600 {
				t.Fatalf("unexpected create payload: %+v", req)
			}
			_, _ = w.Write([]byte(`{"totalCount":1,"result":[]}`))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	p := newBaiducloudProvider()
	p.baseURL = server.URL
	if err := p.Update(context.Background(), testBaiduClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update: %v", err)
	}
}

func TestBaiducloudUpdateRecord(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/domain/resolve/list":
			var req baiduListRequest
			decodeBody(t, r, &req)
			_, _ = w.Write([]byte(`{"totalCount":1,"result":[{"recordId":7,"domain":"home","view":"default","rdtype":"A","ttl":300,"rdata":"9.9.9.9","zoneName":"example.com"}]}`))
		case "/v1/domain/resolve/edit":
			var req baiduModifyRequest
			decodeBody(t, r, &req)
			if req.RecordID != 7 || req.RdType != "A" || req.Rdata != "1.1.1.1" || req.ZoneName != "example.com" || req.TTL != 600 {
				t.Fatalf("unexpected edit payload: %+v", req)
			}
			_, _ = w.Write([]byte(`{"totalCount":1,"result":[]}`))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	p := newBaiducloudProvider()
	p.baseURL = server.URL
	if err := p.Update(context.Background(), testBaiduClient(), netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update: %v", err)
	}
}

func TestBaiducloudIPv6UsesAAAA(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/domain/resolve/list":
			_, _ = w.Write([]byte(`{"totalCount":0,"result":[]}`))
		case "/v1/domain/resolve/add":
			var req baiduCreateRequest
			decodeBody(t, r, &req)
			if req.RdType != "AAAA" || req.Rdata != "2001:db8::1" {
				t.Fatalf("unexpected create payload: %+v", req)
			}
			_, _ = w.Write([]byte(`{"totalCount":1,"result":[]}`))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	p := newBaiducloudProvider()
	p.baseURL = server.URL
	if err := p.Update(context.Background(), testBaiduClient(), netip.MustParseAddr("2001:db8::1")); err != nil {
		t.Fatalf("update: %v", err)
	}
}

func TestBaiducloudMissingCredentials(t *testing.T) {
	p := newBaiducloudProvider()
	client := testBaiduClient()
	client.Credentials = map[string]string{}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}
