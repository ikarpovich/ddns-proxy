package provider

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

const tencentcloudDefaultEndpoint = "https://dnspod.tencentcloudapi.com"
const tencentcloudVersion = "2021-03-23"
const tencentcloudService = "dnspod"

type tencentcloudProvider struct {
	httpClient *http.Client
	endpoint   string
	version    string
	service    string
	now        func() time.Time
}

type tencentcloudRecord struct {
	RecordId   int64  `json:"RecordId"`
	SubDomain  string `json:"SubDomain"`
	RecordType string `json:"RecordType"`
	RecordLine string `json:"RecordLine"`
	Value      string `json:"Value"`
	TTL        int    `json:"TTL"`
}

type tencentcloudError struct {
	Code    string `json:"Code"`
	Message string `json:"Message"`
}

type tencentcloudRecordListResponse struct {
	Response struct {
		Error      tencentcloudError    `json:"Error"`
		TotalCount int                  `json:"TotalCount"`
		RecordList []tencentcloudRecord `json:"RecordList"`
	} `json:"Response"`
}

type tencentcloudCommonResponse struct {
	Response struct {
		Error tencentcloudError `json:"Error"`
	} `json:"Response"`
}

func newTencentcloudProvider() *tencentcloudProvider {
	return &tencentcloudProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		endpoint:   tencentcloudDefaultEndpoint,
		version:    tencentcloudVersion,
		service:    tencentcloudService,
		now:        time.Now,
	}
}

func (p *tencentcloudProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	secretID := tencentcloudFirstNonEmpty(
		client.Credentials["id"],
		client.Credentials["secret_id"],
		client.Credentials["secretId"],
		client.Credentials["token_id"],
		client.Credentials["tokenId"],
	)
	secretKey := tencentcloudFirstNonEmpty(
		client.Credentials["secret"],
		client.Credentials["secret_key"],
		client.Credentials["secretKey"],
		client.Credentials["token_secret"],
		client.Credentials["tokenSecret"],
	)
	if secretID == "" || secretKey == "" {
		return fmt.Errorf("tencentcloud credentials.id and credentials.secret are required")
	}

	domain := strings.TrimSpace(client.Record.Domain)
	if domain == "" {
		return fmt.Errorf("tencentcloud record.domain is required")
	}

	subdomain := strings.TrimSpace(client.Record.SubDomain)
	if subdomain == "" {
		subdomain = "@"
	}
	recordType := tencentcloudRecordTypeForIP(ip)
	recordLine := tencentcloudFirstNonEmpty(client.Credentials["record_line"], client.Credentials["recordLine"], "默认")
	ttl := tencentcloudParsePositiveInt(tencentcloudFirstNonEmpty(client.Credentials["ttl"], client.Credentials["TTL"]), 600)

	records, err := p.listRecords(ctx, secretID, secretKey, domain, subdomain, recordType)
	if err != nil {
		return err
	}

	var selected *tencentcloudRecord
	if recordID := tencentcloudFirstNonEmpty(client.Credentials["record_id"], client.Credentials["recordId"]); recordID != "" {
		wantID, err := strconv.ParseInt(recordID, 10, 64)
		if err != nil {
			return fmt.Errorf("tencentcloud credentials.record_id must be an integer")
		}
		for i := range records {
			if records[i].RecordId == wantID {
				selected = &records[i]
				break
			}
		}
	} else {
		for i := range records {
			if strings.EqualFold(strings.TrimSpace(records[i].SubDomain), subdomain) && strings.EqualFold(strings.TrimSpace(records[i].RecordType), recordType) {
				selected = &records[i]
				break
			}
		}
	}

	if selected != nil {
		if strings.TrimSpace(selected.Value) == ip.String() {
			return nil
		}
		return p.modifyRecord(ctx, secretID, secretKey, domain, selected.RecordId, subdomain, recordType, recordLine, ip.String(), ttl)
	}
	return p.createRecord(ctx, secretID, secretKey, domain, subdomain, recordType, recordLine, ip.String(), ttl)
}

func (p *tencentcloudProvider) listRecords(ctx context.Context, secretID, secretKey, domain, subdomain, recordType string) ([]tencentcloudRecord, error) {
	reqBody := map[string]any{
		"Domain":     domain,
		"Subdomain":  subdomain,
		"RecordType": recordType,
		"Offset":     0,
		"Limit":      100,
	}
	resp := tencentcloudRecordListResponse{}
	if err := p.do(ctx, secretID, secretKey, "DescribeRecordList", reqBody, &resp); err != nil {
		return nil, err
	}
	if resp.Response.Error.Code != "" {
		return nil, fmt.Errorf("tencentcloud describe record list failed: %s: %s", resp.Response.Error.Code, resp.Response.Error.Message)
	}
	return resp.Response.RecordList, nil
}

func (p *tencentcloudProvider) createRecord(ctx context.Context, secretID, secretKey, domain, subdomain, recordType, recordLine, value string, ttl int) error {
	reqBody := map[string]any{
		"Domain":     domain,
		"SubDomain":  subdomain,
		"RecordType": recordType,
		"RecordLine": recordLine,
		"Value":      value,
		"TTL":        ttl,
	}
	resp := tencentcloudCommonResponse{}
	if err := p.do(ctx, secretID, secretKey, "CreateRecord", reqBody, &resp); err != nil {
		return err
	}
	if resp.Response.Error.Code != "" {
		return fmt.Errorf("tencentcloud create record failed: %s: %s", resp.Response.Error.Code, resp.Response.Error.Message)
	}
	return nil
}

func (p *tencentcloudProvider) modifyRecord(ctx context.Context, secretID, secretKey, domain string, recordID int64, subdomain, recordType, recordLine, value string, ttl int) error {
	reqBody := map[string]any{
		"Domain":     domain,
		"RecordId":   recordID,
		"SubDomain":  subdomain,
		"RecordType": recordType,
		"RecordLine": recordLine,
		"Value":      value,
		"TTL":        ttl,
	}
	resp := tencentcloudCommonResponse{}
	if err := p.do(ctx, secretID, secretKey, "ModifyRecord", reqBody, &resp); err != nil {
		return err
	}
	if resp.Response.Error.Code != "" {
		return fmt.Errorf("tencentcloud modify record failed: %s: %s", resp.Response.Error.Code, resp.Response.Error.Message)
	}
	return nil
}

func (p *tencentcloudProvider) do(ctx context.Context, secretID, secretKey, action string, payload any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}

	parsed, err := url.Parse(p.endpoint)
	if err == nil {
		req.Host = parsed.Host
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Host", req.Host)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", p.version)
	req.Header.Set("X-TC-Timestamp", strconv.FormatInt(p.now().Unix(), 10))
	p.sign(req, secretID, secretKey)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("tencentcloud http status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(respBody, out); err != nil {
		return err
	}
	return nil
}

func (p *tencentcloudProvider) sign(req *http.Request, secretID, secretKey string) {
	timestamp := req.Header.Get("X-TC-Timestamp")
	date := time.Unix(tencentcloudMustParseInt64(timestamp), 0).UTC().Format("2006-01-02")
	credentialScope := date + "/" + p.service + "/tc3_request"

	signedHeaders := []string{"content-type", "host", "x-tc-action"}
	canonicalHeaders := strings.Join([]string{
		"content-type:" + strings.TrimSpace(req.Header.Get("Content-Type")),
		"host:" + strings.TrimSpace(req.Host),
		"x-tc-action:" + strings.ToLower(strings.TrimSpace(req.Header.Get("X-TC-Action"))),
	}, "\n")

	canonicalRequest := strings.Join([]string{
		req.Method,
		"/",
		"",
		canonicalHeaders + "\n",
		strings.Join(signedHeaders, ";"),
		tencentcloudHexSHA256(tencentcloudMustReadBody(req)),
	}, "\n")

	stringToSign := strings.Join([]string{
		"TC3-HMAC-SHA256",
		timestamp,
		credentialScope,
		tencentcloudHexSHA256([]byte(canonicalRequest)),
	}, "\n")

	secretDate := tencentcloudHMACSHA256([]byte("TC3"+secretKey), date)
	secretService := tencentcloudHMACSHA256(secretDate, p.service)
	secretSigning := tencentcloudHMACSHA256(secretService, "tc3_request")
	signature := hex.EncodeToString(tencentcloudHMACSHA256(secretSigning, stringToSign))
	req.Header.Set("Authorization", "TC3-HMAC-SHA256 Credential="+secretID+"/"+credentialScope+", SignedHeaders="+strings.Join(signedHeaders, ";")+", Signature="+signature)
}

func tencentcloudFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func tencentcloudRecordTypeForIP(ip netip.Addr) string {
	if ip.Is6() {
		return "AAAA"
	}
	return "A"
}

func tencentcloudParsePositiveInt(raw string, fallback int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}

func tencentcloudHexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func tencentcloudHMACSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func tencentcloudMustParseInt64(v string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	return n
}

func tencentcloudMustReadBody(req *http.Request) []byte {
	if req.Body == nil {
		return nil
	}
	body, _ := io.ReadAll(req.Body)
	req.Body = io.NopCloser(bytes.NewReader(body))
	return body
}
