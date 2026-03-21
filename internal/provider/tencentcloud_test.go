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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

func TestTencentcloudCreateRecord(t *testing.T) {
	var calls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		body := readTencentcloudBody(t, r)
		switch call {
		case 1:
			assertTencentcloudSigned(t, r, body, "DescribeRecordList", createTencentcloudNow(), "sid", "skey")
			assertTencentcloudRecordListRequest(t, body, "example.com", "home", "A")
			writeTencentcloudJSON(w, tencentcloudRecordListResponse{})
		case 2:
			assertTencentcloudSigned(t, r, body, "CreateRecord", createTencentcloudNow(), "sid", "skey")
			assertTencentcloudRecordMutationRequest(t, body, "CreateRecord", "example.com", "home", "A", "默认", "1.2.3.4", 600, 0)
			writeTencentcloudJSON(w, tencentcloudCommonResponse{})
		default:
			t.Fatalf("unexpected call %d", call)
		}
	}))
	defer ts.Close()

	p := newTencentcloudProvider()
	p.endpoint = ts.URL
	p.now = createTencentcloudNow
	client := appconfig.ClientConfig{
		Name:     "test-client",
		Provider: "tencentcloud",
		Record: appconfig.RecordConfig{
			Domain:    "example.com",
			SubDomain: "home",
		},
		Credentials: map[string]string{
			"secret_id":   "sid",
			"secret_key":  "skey",
			"record_line": "默认",
		},
	}

	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.2.3.4")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 requests, got %d", got)
	}
}

func TestTencentcloudUpdateRecordAndNoopOnSameValue(t *testing.T) {
	t.Run("update", func(t *testing.T) {
		var calls atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			call := calls.Add(1)
			body := readTencentcloudBody(t, r)
			switch call {
			case 1:
				assertTencentcloudSigned(t, r, body, "DescribeRecordList", createTencentcloudNow(), "sid", "skey")
				assertTencentcloudRecordListRequest(t, body, "example.com", "home", "AAAA")
				resp := tencentcloudRecordListResponse{}
				resp.Response.RecordList = []tencentcloudRecord{
					{RecordId: 11, SubDomain: "home", RecordType: "AAAA", Value: "2001:db8::1"},
					{RecordId: 22, SubDomain: "home", RecordType: "AAAA", Value: "2001:db8::2"},
				}
				writeTencentcloudJSON(w, resp)
			case 2:
				assertTencentcloudSigned(t, r, body, "ModifyRecord", createTencentcloudNow(), "sid", "skey")
				assertTencentcloudRecordMutationRequest(t, body, "ModifyRecord", "example.com", "home", "AAAA", "custom-line", "2001:db8::3", 1800, 22)
				writeTencentcloudJSON(w, tencentcloudCommonResponse{})
			default:
				t.Fatalf("unexpected call %d", call)
			}
		}))
		defer ts.Close()

		p := newTencentcloudProvider()
		p.endpoint = ts.URL
		p.now = createTencentcloudNow
		client := appconfig.ClientConfig{
			Name:     "test-client",
			Provider: "tencentcloud",
			Record: appconfig.RecordConfig{
				Domain:    "example.com",
				SubDomain: "home",
			},
			Credentials: map[string]string{
				"id":         "sid",
				"secret":     "skey",
				"record_id":  "22",
				"recordLine": "custom-line",
				"TTL":        "1800",
			},
		}

		if err := p.Update(context.Background(), client, netip.MustParseAddr("2001:db8::3")); err != nil {
			t.Fatalf("update failed: %v", err)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("expected 2 requests, got %d", got)
		}
	})

	t.Run("no-op", func(t *testing.T) {
		var calls atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			call := calls.Add(1)
			body := readTencentcloudBody(t, r)
			if call != 1 {
				t.Fatalf("unexpected call %d", call)
			}
			assertTencentcloudSigned(t, r, body, "DescribeRecordList", createTencentcloudNow(), "sid", "skey")
			assertTencentcloudRecordListRequest(t, body, "example.com", "@", "A")
			resp := tencentcloudRecordListResponse{}
			resp.Response.RecordList = []tencentcloudRecord{
				{RecordId: 33, SubDomain: "@", RecordType: "A", Value: "1.1.1.1"},
			}
			writeTencentcloudJSON(w, resp)
		}))
		defer ts.Close()

		p := newTencentcloudProvider()
		p.endpoint = ts.URL
		p.now = createTencentcloudNow
		client := appconfig.ClientConfig{
			Name:     "test-client",
			Provider: "tencentcloud",
			Record: appconfig.RecordConfig{
				Domain: "example.com",
			},
			Credentials: map[string]string{
				"secret_id":  "sid",
				"secret_key": "skey",
			},
		}

		if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err != nil {
			t.Fatalf("update failed: %v", err)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("expected 1 request, got %d", got)
		}
	})
}

func TestTencentcloudMissingCredentials(t *testing.T) {
	p := newTencentcloudProvider()
	client := appconfig.ClientConfig{
		Name:     "test-client",
		Provider: "tencentcloud",
		Record: appconfig.RecordConfig{
			Domain: "example.com",
		},
		Credentials: map[string]string{},
	}
	if err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("expected error")
	}
}

func TestTencentcloudListFailure(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readTencentcloudBody(t, r)
		assertTencentcloudSigned(t, r, body, "DescribeRecordList", createTencentcloudNow(), "sid", "skey")
		writeTencentcloudJSON(w, map[string]any{
			"Response": map[string]any{
				"Error": map[string]any{
					"Code":    "AuthFailure",
					"Message": "bad credentials",
				},
			},
		})
	}))
	defer ts.Close()

	p := newTencentcloudProvider()
	p.endpoint = ts.URL
	p.now = createTencentcloudNow
	client := appconfig.ClientConfig{
		Name:     "test-client",
		Provider: "tencentcloud",
		Record: appconfig.RecordConfig{
			Domain: "example.com",
		},
		Credentials: map[string]string{
			"secret_id":  "sid",
			"secret_key": "skey",
		},
	}

	err := p.Update(context.Background(), client, netip.MustParseAddr("1.1.1.1"))
	if err == nil {
		t.Fatal("expected error")
	}
	if got := err.Error(); !strings.Contains(got, "AuthFailure") {
		t.Fatalf("expected auth failure in error, got %q", got)
	}
}

func createTencentcloudNow() time.Time {
	return time.Unix(1710000000, 0).UTC()
}

func readTencentcloudBody(t *testing.T, r *http.Request) []byte {
	t.Helper()
	body, err := ioReadAll(r.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return body
}

func assertTencentcloudSigned(t *testing.T, r *http.Request, body []byte, action string, now time.Time, secretID, secretKey string) {
	t.Helper()
	timestamp := strconv.FormatInt(now.Unix(), 10)
	host := r.Host
	expected := expectedTencentcloudAuthorization(body, host, action, timestamp, secretID, secretKey)
	if got := r.Header.Get("Authorization"); got != expected {
		t.Fatalf("unexpected authorization\nwant: %s\ngot:  %s", expected, got)
	}
	if got := r.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("unexpected content-type: %q", got)
	}
	if got := r.Header.Get("X-TC-Action"); got != action {
		t.Fatalf("unexpected action: %q", got)
	}
	if got := r.Header.Get("X-TC-Version"); got != tencentcloudVersion {
		t.Fatalf("unexpected version: %q", got)
	}
	if got := r.Header.Get("X-TC-Timestamp"); got != timestamp {
		t.Fatalf("unexpected timestamp: %q", got)
	}
}

func expectedTencentcloudAuthorization(body []byte, host, action, timestamp, secretID, secretKey string) string {
	date := time.Unix(tencentcloudMustParseInt64(timestamp), 0).UTC().Format("2006-01-02")
	credentialScope := date + "/" + tencentcloudService + "/tc3_request"
	canonicalHeaders := strings.Join([]string{
		"content-type:application/json",
		"host:" + host,
		"x-tc-action:" + strings.ToLower(action),
	}, "\n")
	canonicalRequest := strings.Join([]string{
		http.MethodPost,
		"/",
		"",
		canonicalHeaders + "\n",
		"content-type;host;x-tc-action",
		tencentcloudHexSHA256(body),
	}, "\n")
	stringToSign := strings.Join([]string{
		"TC3-HMAC-SHA256",
		timestamp,
		credentialScope,
		tencentcloudHexSHA256([]byte(canonicalRequest)),
	}, "\n")
	secretDate := tencentcloudHMACSHA256([]byte("TC3"+secretKey), date)
	secretService := tencentcloudHMACSHA256(secretDate, tencentcloudService)
	secretSigning := tencentcloudHMACSHA256(secretService, "tc3_request")
	signature := hex.EncodeToString(tencentcloudHMACSHA256(secretSigning, stringToSign))
	return "TC3-HMAC-SHA256 Credential=" + secretID + "/" + credentialScope + ", SignedHeaders=content-type;host;x-tc-action, Signature=" + signature
}

func assertTencentcloudRecordListRequest(t *testing.T, body []byte, domain, subdomain, recordType string) {
	t.Helper()
	var req struct {
		Domain     string `json:"Domain"`
		Subdomain  string `json:"Subdomain"`
		RecordType string `json:"RecordType"`
		Offset     int    `json:"Offset"`
		Limit      int    `json:"Limit"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatalf("unmarshal list request: %v", err)
	}
	if req.Domain != domain || req.Subdomain != subdomain || req.RecordType != recordType {
		t.Fatalf("unexpected list request: %+v", req)
	}
	if req.Offset != 0 || req.Limit != 100 {
		t.Fatalf("unexpected paging: %+v", req)
	}
}

func assertTencentcloudRecordMutationRequest(t *testing.T, body []byte, action, domain, subdomain, recordType, recordLine, value string, ttl int, recordID int64) {
	t.Helper()
	switch action {
	case "CreateRecord":
		var req struct {
			Domain     string `json:"Domain"`
			SubDomain  string `json:"SubDomain"`
			RecordType string `json:"RecordType"`
			RecordLine string `json:"RecordLine"`
			Value      string `json:"Value"`
			TTL        int    `json:"TTL"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatalf("unmarshal create request: %v", err)
		}
		if req.Domain != domain || req.SubDomain != subdomain || req.RecordType != recordType || req.RecordLine != recordLine || req.Value != value || req.TTL != ttl {
			t.Fatalf("unexpected create request: %+v", req)
		}
	case "ModifyRecord":
		var req struct {
			Domain     string `json:"Domain"`
			RecordId   int64  `json:"RecordId"`
			SubDomain  string `json:"SubDomain"`
			RecordType string `json:"RecordType"`
			RecordLine string `json:"RecordLine"`
			Value      string `json:"Value"`
			TTL        int    `json:"TTL"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatalf("unmarshal modify request: %v", err)
		}
		if req.Domain != domain || req.RecordId != recordID || req.SubDomain != subdomain || req.RecordType != recordType || req.RecordLine != recordLine || req.Value != value || req.TTL != ttl {
			t.Fatalf("unexpected modify request: %+v", req)
		}
	default:
		t.Fatalf("unsupported action %q", action)
	}
}

func writeTencentcloudJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func ioReadAll(r io.Reader) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
