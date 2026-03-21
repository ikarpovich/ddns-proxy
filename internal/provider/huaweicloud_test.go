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
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func newTestHuaweicloudProvider(ts *httptest.Server) *huaweicloudProvider {
	return &huaweicloudProvider{
		httpClient: ts.Client(),
		endpoint:   ts.URL,
		now:        func() time.Time { return time.Date(2026, 3, 21, 14, 0, 0, 0, time.UTC) },
	}
}

func testHuaweicloudClient() appconfig.ClientConfig {
	return appconfig.ClientConfig{
		Name:     "node1",
		Provider: "huaweicloud",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"id":       "akid",
			"secret":   "secret",
			"ttl":      "600",
			"endpoint": "",
			"region":   "",
		},
	}
}

func TestHuaweicloudCreateRecordSet(t *testing.T) {
	var seenAuth string
	var seenDate string
	var seenBody map[string]any

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got == "" {
			t.Fatalf("missing auth header")
		} else {
			seenAuth = got
		}
		seenDate = r.Header.Get("X-Sdk-Date")
		if !strings.HasPrefix(r.URL.Path, "/v2/") {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/zones":
			_, _ = io.WriteString(w, `{"zones":[{"id":"zone-1","name":"example.com"}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v2/zones/zone-1/recordsets":
			_, _ = io.WriteString(w, `{"recordsets":[]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v2/zones/zone-1/recordsets":
			if err := json.NewDecoder(r.Body).Decode(&seenBody); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			_, _ = io.WriteString(w, `{"id":"record-1"}`)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newTestHuaweicloudProvider(ts)
	client := testHuaweicloudClient()
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if seenAuth == "" || seenDate == "" {
		t.Fatalf("expected signing headers")
	}
	if seenBody["name"] != "home.example.com." {
		t.Fatalf("unexpected name: %#v", seenBody["name"])
	}
	if seenBody["type"] != "A" {
		t.Fatalf("unexpected type: %#v", seenBody["type"])
	}
}

func TestHuaweicloudUpdateRecordSet(t *testing.T) {
	var updateSeen bool
	var updateBody map[string]any

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/zones":
			_, _ = io.WriteString(w, `{"zones":[{"id":"zone-1","name":"example.com"}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v2/zones/zone-1/recordsets":
			_, _ = io.WriteString(w, `{"recordsets":[{"id":"record-1","name":"home.example.com.","type":"A","ttl":300,"records":["1.1.1.2"]}]}`)
		case r.Method == http.MethodPut && r.URL.Path == "/v2.1/zones/zone-1/recordsets/record-1":
			updateSeen = true
			if err := json.NewDecoder(r.Body).Decode(&updateBody); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			_, _ = io.WriteString(w, `{"id":"record-1"}`)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newTestHuaweicloudProvider(ts)
	client := testHuaweicloudClient()
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !updateSeen {
		t.Fatal("expected update call")
	}
	if updateBody["records"] == nil {
		t.Fatalf("expected records in update body")
	}
}

func TestHuaweicloudNoopWhenUnchanged(t *testing.T) {
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/zones":
			_, _ = io.WriteString(w, `{"zones":[{"id":"zone-1","name":"example.com"}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v2/zones/zone-1/recordsets":
			_, _ = io.WriteString(w, `{"recordsets":[{"id":"record-1","name":"home.example.com.","type":"A","ttl":300,"records":["1.1.1.1"]}]}`)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	p := newTestHuaweicloudProvider(ts)
	client := testHuaweicloudClient()
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected only lookup calls, got %d", calls)
	}
}

func TestHuaweicloudMissingCredentials(t *testing.T) {
	p := newTestHuaweicloudProvider(httptest.NewServer(http.NotFoundHandler()))
	client := testHuaweicloudClient()
	client.Credentials = map[string]string{}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func TestHuaweicloudZoneNotFound(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v2/zones" {
			_, _ = io.WriteString(w, `{"zones":[]}`)
			return
		}
		t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
	}))
	defer ts.Close()

	p := newTestHuaweicloudProvider(ts)
	client := testHuaweicloudClient()
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}
