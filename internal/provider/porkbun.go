package provider

import (
	"bytes"
	"context"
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

const porkbunBaseURL = "https://api.porkbun.com/api/json/v3"

type porkbunProvider struct {
	httpClient *http.Client
	baseURL    string
}

func newPorkbunProvider() *porkbunProvider {
	return &porkbunProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		baseURL:    porkbunBaseURL,
	}
}

type porkbunRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     string `json:"ttl"`
	Prio    string `json:"prio"`
	Notes   string `json:"notes"`
}

type porkbunResponse struct {
	Status  string          `json:"status"`
	Message string          `json:"message"`
	Error   string          `json:"error"`
	ID      string          `json:"id"`
	Records []porkbunRecord `json:"records"`
}

func (p *porkbunProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	apiKey := porkbunFirstNonEmpty(
		client.Credentials["apikey"],
		client.Credentials["api_key"],
		client.Credentials["id"],
	)
	secretKey := porkbunFirstNonEmpty(
		client.Credentials["secretapikey"],
		client.Credentials["secret_api_key"],
		client.Credentials["secret"],
	)
	if apiKey == "" || secretKey == "" {
		return fmt.Errorf("porkbun credentials.apikey and credentials.secretapikey are required")
	}

	domain := strings.TrimSpace(client.Record.Domain)
	if domain == "" {
		return fmt.Errorf("porkbun record.domain is required")
	}
	subdomain := porkbunNormalizeSubdomain(strings.TrimSpace(client.Record.SubDomain))
	recordType := porkbunRecordTypeForIP(ip)
	ttl, err := porkbunTTL(client.Credentials)
	if err != nil {
		return err
	}

	records, err := p.retrieveRecords(ctx, apiKey, secretKey, domain, recordType, subdomain)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return p.createRecord(ctx, apiKey, secretKey, domain, subdomain, recordType, ip.String(), ttl)
	}

	for _, record := range records {
		if !strings.EqualFold(record.Content, ip.String()) {
			return p.updateRecordsByNameType(ctx, apiKey, secretKey, domain, subdomain, recordType, ip.String(), ttl)
		}
	}
	return nil
}

func (p *porkbunProvider) retrieveRecords(ctx context.Context, apiKey, secretKey, domain, recordType, subdomain string) ([]porkbunRecord, error) {
	var resp porkbunResponse
	if err := p.request(ctx, p.recordQueryEndpoint("retrieveByNameType", domain, recordType, subdomain), map[string]string{
		"apikey":       apiKey,
		"secretapikey": secretKey,
	}, &resp); err != nil {
		return nil, err
	}
	if !porkbunStatusOK(resp.Status) {
		return nil, porkbunResponseError("retrieve", resp)
	}
	return resp.Records, nil
}

func (p *porkbunProvider) createRecord(ctx context.Context, apiKey, secretKey, domain, subdomain, recordType, content string, ttl int) error {
	var resp porkbunResponse
	payload := map[string]string{
		"apikey":       apiKey,
		"secretapikey": secretKey,
		"name":         subdomain,
		"type":         recordType,
		"content":      content,
		"ttl":          strconv.Itoa(ttl),
	}
	if err := p.request(ctx, p.recordEndpoint("create", domain), payload, &resp); err != nil {
		return err
	}
	if !porkbunStatusOK(resp.Status) {
		return porkbunResponseError("create", resp)
	}
	return nil
}

func (p *porkbunProvider) updateRecordsByNameType(ctx context.Context, apiKey, secretKey, domain, subdomain, recordType, content string, ttl int) error {
	var resp porkbunResponse
	payload := map[string]string{
		"apikey":       apiKey,
		"secretapikey": secretKey,
		"content":      content,
		"ttl":          strconv.Itoa(ttl),
	}
	if err := p.request(ctx, p.recordQueryEndpoint("editByNameType", domain, recordType, subdomain), payload, &resp); err != nil {
		return err
	}
	if !porkbunStatusOK(resp.Status) {
		return porkbunResponseError("update", resp)
	}
	return nil
}

func (p *porkbunProvider) request(ctx context.Context, endpoint string, payload any, out any) error {
	var body []byte
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = encoded
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	res, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()

	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		return fmt.Errorf("porkbun http status %d: %s", res.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out == nil {
		return nil
	}
	if len(raw) == 0 {
		return fmt.Errorf("porkbun empty response")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return err
	}
	return nil
}

func (p *porkbunProvider) recordEndpoint(action, domain string) string {
	return strings.TrimRight(p.baseURL, "/") + "/dns/" + action + "/" + url.PathEscape(strings.TrimSpace(domain))
}

func (p *porkbunProvider) recordQueryEndpoint(action, domain, recordType, subdomain string) string {
	endpoint := p.recordEndpoint(action, domain) + "/" + url.PathEscape(strings.TrimSpace(recordType))
	if subdomain != "" {
		endpoint += "/" + url.PathEscape(subdomain)
	}
	return endpoint
}

func porkbunStatusOK(status string) bool {
	return strings.EqualFold(strings.TrimSpace(status), "SUCCESS")
}

func porkbunResponseError(operation string, resp porkbunResponse) error {
	message := strings.TrimSpace(resp.Message)
	if message == "" {
		message = strings.TrimSpace(resp.Error)
	}
	if message == "" {
		message = "unknown error"
	}
	return fmt.Errorf("porkbun %s failed: %s", operation, message)
}

func porkbunRecordTypeForIP(ip netip.Addr) string {
	if ip.Is6() {
		return "AAAA"
	}
	return "A"
}

func porkbunTTL(values map[string]string) (int, error) {
	if raw := porkbunFirstNonEmpty(values["ttl"], values["TTL"]); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("porkbun credentials.ttl must be a positive integer")
		}
		return n, nil
	}
	return 600, nil
}

func porkbunNormalizeSubdomain(v string) string {
	if v == "@" {
		return ""
	}
	return v
}

func porkbunFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
