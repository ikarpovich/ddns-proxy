package provider

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"testing"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func TestNowcnCreateRecord(t *testing.T) {
	p := newNowcnProvider()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("unexpected method: %s", r.Method)
		}
		if r.URL.Path != "/api/Dns/DescribeRecordIndex" && r.URL.Path != "/api/Dns/AddDomainRecord" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		verifyNowcnQuery(t, r.URL.Query(), "ak", "sk", r.Method)
		switch r.URL.Path {
		case "/api/Dns/DescribeRecordIndex":
			_, _ = w.Write([]byte(`{"RequestId":"r1","Id":1,"error":"","Data":[]}`))
		case "/api/Dns/AddDomainRecord":
			_, _ = w.Write([]byte(`{"RequestId":"r2","Id":2,"error":""}`))
		}
	}))
	defer ts.Close()
	p.baseURL = ts.URL

	client := appconfig.ClientConfig{
		Name:     "node",
		Provider: "nowcn",
		Record:   appconfig.RecordConfig{Domain: "example.com", SubDomain: "home"},
		Credentials: map[string]string{
			"id":     "ak",
			"secret": "sk",
		},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.2.3.4")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
}

func TestNowcnUpdateRecordAndNoop(t *testing.T) {
	calls := 0
	p := newNowcnProvider()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		verifyNowcnQuery(t, r.URL.Query(), "ak", "sk", r.Method)
		switch r.URL.Path {
		case "/api/Dns/DescribeRecordIndex":
			_, _ = w.Write([]byte(`{"RequestId":"r1","Id":1,"error":"","Data":[{"id":7,"Domain":"example.com","Host":"home","Type":"AAAA","Value":"1::1","State":1}]}`))
		case "/api/Dns/UpdateDomainRecord":
			_, _ = w.Write([]byte(`{"RequestId":"r2","Id":2,"error":""}`))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer ts.Close()
	p.baseURL = ts.URL

	client := appconfig.ClientConfig{
		Name:     "node",
		Provider: "nowcn",
		Record:   appconfig.RecordConfig{Domain: "example.com", SubDomain: "home"},
		Credentials: map[string]string{
			"id":     "ak",
			"secret": "sk",
		},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("2::2")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected 2 requests, got %d", calls)
	}
}

func TestNowcnNoopOnSameIP(t *testing.T) {
	p := newNowcnProvider()
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		verifyNowcnQuery(t, r.URL.Query(), "ak", "sk", r.Method)
		_, _ = w.Write([]byte(`{"RequestId":"r1","Id":1,"error":"","Data":[{"id":7,"Domain":"example.com","Host":"@","Type":"A","Value":"1.1.1.1","State":1}]}`))
	}))
	defer ts.Close()
	p.baseURL = ts.URL

	client := appconfig.ClientConfig{
		Name:     "node",
		Provider: "nowcn",
		Record:   appconfig.RecordConfig{Domain: "example.com"},
		Credentials: map[string]string{
			"id":     "ak",
			"secret": "sk",
		},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected 1 request, got %d", calls)
	}
}

func TestNowcnMissingCredentials(t *testing.T) {
	p := newNowcnProvider()
	client := appconfig.ClientConfig{Record: appconfig.RecordConfig{Domain: "example.com"}}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func verifyNowcnQuery(t *testing.T, q url.Values, accessID, secret, method string) {
	t.Helper()
	for _, key := range []string{"AccessInstanceID", "SignatureMethod", "SignatureNonce", "Timestamp", "Signature"} {
		if q.Get(key) == "" {
			t.Fatalf("missing query key %s", key)
		}
	}
	if got := q.Get("AccessInstanceID"); got != accessID {
		t.Fatalf("unexpected access id: %s", got)
	}
	if got := q.Get("SignatureMethod"); got != "HMAC-SHA1" {
		t.Fatalf("unexpected signature method: %s", got)
	}

	flat := make(map[string]string, len(q))
	for k, v := range q {
		flat[k] = v[0]
	}
	sig := flat["Signature"]
	delete(flat, "Signature")
	delete(flat, "AccessInstanceID")
	delete(flat, "SignatureMethod")
	delete(flat, "SignatureNonce")
	delete(flat, "Timestamp")

	keys := make([]string, 0, len(flat)+4)
	for k := range flat {
		keys = append(keys, k)
	}
	keys = append(keys, "AccessInstanceID", "SignatureMethod", "SignatureNonce", "Timestamp")
	sort.Strings(keys)

	canonical := make([]string, 0, len(keys))
	for _, k := range keys {
		var val string
		switch k {
		case "AccessInstanceID":
			val = accessID
		case "SignatureMethod":
			val = "HMAC-SHA1"
		case "SignatureNonce":
			val = q.Get("SignatureNonce")
		case "Timestamp":
			val = q.Get("Timestamp")
		default:
			val = flat[k]
		}
		canonical = append(canonical, nowcnPercentEncode(k)+"="+nowcnPercentEncode(val))
	}
	stringToSign := method + "&" + nowcnPercentEncode("/") + "&" + nowcnPercentEncode(strings.Join(canonical, "&"))
	mac := hmacSHA1([]byte(secret+"&"), stringToSign)
	expected := base64.StdEncoding.EncodeToString(mac)
	if sig != expected {
		t.Fatalf("signature mismatch: got %s want %s", sig, expected)
	}
}

func hmacSHA1(key []byte, data string) []byte {
	h := hmac.New(sha1.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}
