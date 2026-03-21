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

const dnspodVersion = "2021-03-23"

type dnspodProvider struct {
	httpClient *http.Client
	endpoint   string
}

func newDnspodProvider() *dnspodProvider {
	return &dnspodProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		endpoint:   "https://dnspod.intl.tencentcloudapi.com",
	}
}

func (p *dnspodProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	secretID, secretKey, err := dnspodCredentials(client.Credentials)
	if err != nil {
		return err
	}

	recordType := recordTypeForIP(ip)
	subdomain := client.Record.SubDomain
	if subdomain == "" {
		subdomain = "@"
	}
	recordLine := firstNonEmpty(client.Credentials["record_line"], client.Credentials["recordLine"], "Default")
	ttl := dnspodTTL(client.Credentials)
	domain := client.Record.Domain

	record, err := p.findRecord(ctx, secretID, secretKey, domain, subdomain, recordType)
	if err != nil {
		return err
	}
	if record == nil {
		return p.createRecord(ctx, secretID, secretKey, domain, subdomain, recordType, recordLine, ip.String(), ttl)
	}
	if record.Value == ip.String() {
		return nil
	}
	return p.modifyRecord(ctx, secretID, secretKey, domain, record, recordType, recordLine, ip.String(), ttl)
}

type dnspodRecord struct {
	ID         int64  `json:"Id"`
	SubDomain  string `json:"SubDomain"`
	RecordType string `json:"RecordType"`
	RecordLine string `json:"RecordLine"`
	Value      string `json:"Value"`
}

func (p *dnspodProvider) findRecord(ctx context.Context, secretID, secretKey, domain, subdomain, recordType string) (*dnspodRecord, error) {
	reqBody := map[string]any{
		"Domain":     domain,
		"Subdomain":  subdomain,
		"RecordType": recordType,
		"Offset":     0,
		"Length":     100,
	}
	var resp struct {
		Response struct {
			RecordList []dnspodRecord `json:"RecordList"`
		} `json:"Response"`
	}
	if err := p.do(ctx, secretID, secretKey, "DescribeRecordList", reqBody, &resp); err != nil {
		return nil, err
	}
	for i := range resp.Response.RecordList {
		rec := resp.Response.RecordList[i]
		if strings.EqualFold(rec.SubDomain, subdomain) && strings.EqualFold(rec.RecordType, recordType) {
			return &rec, nil
		}
	}
	return nil, nil
}

func (p *dnspodProvider) createRecord(ctx context.Context, secretID, secretKey, domain, subdomain, recordType, recordLine, value string, ttl int) error {
	reqBody := map[string]any{
		"Domain":     domain,
		"SubDomain":  subdomain,
		"RecordType": recordType,
		"RecordLine": recordLine,
		"Value":      value,
		"TTL":        ttl,
	}
	var resp struct {
		Response struct {
			RecordId int64 `json:"RecordId"`
		} `json:"Response"`
	}
	return p.do(ctx, secretID, secretKey, "CreateRecord", reqBody, &resp)
}

func (p *dnspodProvider) modifyRecord(ctx context.Context, secretID, secretKey, domain string, record *dnspodRecord, recordType, recordLine, value string, ttl int) error {
	reqBody := map[string]any{
		"Domain":     domain,
		"RecordId":   record.ID,
		"SubDomain":  record.SubDomain,
		"RecordType": recordType,
		"RecordLine": recordLine,
		"Value":      value,
		"TTL":        ttl,
	}
	return p.do(ctx, secretID, secretKey, "ModifyRecord", reqBody, nil)
}

func (p *dnspodProvider) do(ctx context.Context, secretID, secretKey, action string, payload any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	endpoint, err := url.Parse(p.endpoint)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", dnspodVersion)
	req.Header.Set("X-TC-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set("Host", endpoint.Host)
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
		return fmt.Errorf("dnspod http status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(respBody, out)
}

func (p *dnspodProvider) sign(req *http.Request, secretID, secretKey string) {
	timestamp := req.Header.Get("X-TC-Timestamp")
	date := time.Unix(mustAtoi64(timestamp), 0).UTC().Format("2006-01-02")
	credentialScope := date + "/dnspod/tc3_request"

	canonicalRequest := strings.Join([]string{
		req.Method,
		"/",
		"",
		"content-type:application/json\nhost:" + req.Host + "\nx-tc-action:" + strings.ToLower(req.Header.Get("X-TC-Action")),
		"",
		"content-type;host;x-tc-action",
		sha256Hex(mustReadBody(req)),
	}, "\n")

	stringToSign := strings.Join([]string{
		"TC3-HMAC-SHA256",
		timestamp,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	secretDate := hmacSHA256([]byte("TC3"+secretKey), date)
	secretService := hmacSHA256(secretDate, "dnspod")
	secretSigning := hmacSHA256(secretService, "tc3_request")
	signature := hex.EncodeToString(hmacSHA256(secretSigning, stringToSign))
	req.Header.Set("Authorization", "TC3-HMAC-SHA256 Credential="+secretID+"/"+credentialScope+", SignedHeaders=content-type;host;x-tc-action, Signature="+signature)
}

func mustReadBody(req *http.Request) []byte {
	if req.Body == nil {
		return nil
	}
	body, _ := io.ReadAll(req.Body)
	req.Body = io.NopCloser(bytes.NewReader(body))
	return body
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

func dnspodCredentials(values map[string]string) (string, string, error) {
	secretID := firstNonEmpty(values["id"], values["secret_id"], values["secretId"], values["token_id"], values["tokenId"])
	secretKey := firstNonEmpty(values["secret"], values["secret_key"], values["secretKey"], values["token_secret"], values["tokenSecret"])
	if secretID == "" || secretKey == "" {
		return "", "", fmt.Errorf("dnspod credentials id and secret are required")
	}
	return secretID, secretKey, nil
}

func dnspodTTL(values map[string]string) int {
	if raw := firstNonEmpty(values["ttl"], values["TTL"]); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return 600
}

func recordTypeForIP(ip netip.Addr) string {
	if ip.Is6() {
		return "AAAA"
	}
	return "A"
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func mustAtoi64(v string) int64 {
	n, _ := strconv.ParseInt(v, 10, 64)
	return n
}
