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

const nsoneBaseURL = "https://api.nsone.net/v1/zones"

type nsoneProvider struct {
	httpClient *http.Client
	baseURL    string
}

type nsoneZone struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

type nsoneRecordAnswer struct {
	Answer []string `json:"answer"`
}

type nsoneRecordResponse struct {
	Answers []nsoneRecordAnswer `json:"answers"`
	Domain  string              `json:"domain"`
	ID      string              `json:"id"`
	TTL     int                 `json:"ttl"`
	Type    string              `json:"type"`
	Zone    string              `json:"zone"`
}

type nsoneRecordRequest struct {
	Answers []nsoneRecordAnswer `json:"answers"`
	Domain  string              `json:"domain"`
	TTL     int                 `json:"ttl"`
	Type    string              `json:"type"`
	Zone    string              `json:"zone"`
}

func newNsoneProvider() *nsoneProvider {
	return &nsoneProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		baseURL:    nsoneBaseURL,
	}
}

func (p *nsoneProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	zoneName := strings.TrimSpace(client.Record.Domain)
	if zoneName == "" {
		return fmt.Errorf("nsone record.domain is required")
	}

	token := nsoneFirstNonEmpty(client.Credentials["secret"], client.Credentials["token"], client.Credentials["key"])
	if token == "" {
		return fmt.Errorf("nsone credentials.secret is required")
	}

	ttl := 60
	if raw := nsoneFirstNonEmpty(client.Credentials["ttl"], client.Credentials["TTL"]); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			return fmt.Errorf("nsone credentials.ttl must be a positive integer")
		}
		ttl = parsed
	}

	recordType := nsoneRecordTypeForIP(ip)
	recordName := nsoneFullDomain(client.Record)

	zone, err := p.getZone(ctx, token, zoneName)
	if err != nil {
		return err
	}
	if zone == nil {
		return fmt.Errorf("nsone zone not found for %s", zoneName)
	}

	existing, err := p.getRecord(ctx, token, zoneName, recordName, recordType)
	if err != nil {
		return err
	}
	if existing != nil && nsoneExistingIP(existing) == ip.String() {
		return nil
	}

	request := nsoneRecordRequest{
		Answers: []nsoneRecordAnswer{{Answer: []string{ip.String()}}},
		Domain:  recordName,
		TTL:     ttl,
		Type:    recordType,
		Zone:    zoneName,
	}

	if existing == nil {
		return p.sendRecord(ctx, http.MethodPut, token, zoneName, recordName, recordType, request)
	}
	return p.sendRecord(ctx, http.MethodPost, token, zoneName, recordName, recordType, request)
}

func (p *nsoneProvider) getZone(ctx context.Context, token, zoneName string) (*nsoneZone, error) {
	var out nsoneZone
	params := url.Values{}
	params.Set("records", "false")
	endpoint := fmt.Sprintf("%s/%s?%s", p.baseURL, zoneName, params.Encode())
	if err := p.request(ctx, http.MethodGet, endpoint, token, nil, &out); err != nil {
		return nil, err
	}
	if out.ID == "" && out.Name == "" {
		return nil, nil
	}
	return &out, nil
}

func (p *nsoneProvider) getRecord(ctx context.Context, token, zoneName, recordName, recordType string) (*nsoneRecordResponse, error) {
	var out nsoneRecordResponse
	params := url.Values{}
	params.Set("records", "false")
	endpoint := fmt.Sprintf("%s/%s/%s/%s?%s", p.baseURL, zoneName, recordName, recordType, params.Encode())
	if err := p.request(ctx, http.MethodGet, endpoint, token, nil, &out); err != nil {
		return nil, err
	}
	if len(out.Answers) == 0 {
		return nil, nil
	}
	return &out, nil
}

func (p *nsoneProvider) sendRecord(ctx context.Context, method, token, zoneName, recordName, recordType string, request nsoneRecordRequest) error {
	endpoint := fmt.Sprintf("%s/%s/%s/%s", p.baseURL, zoneName, recordName, recordType)
	return p.request(ctx, method, endpoint, token, request, nil)
}

func (p *nsoneProvider) request(ctx context.Context, method, endpoint, token string, payload any, out any) error {
	var body []byte
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = encoded
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-NSONE-Key", token)
	req.Header.Set("Content-Type", "application/json")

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
		if len(respBody) > 0 {
			return fmt.Errorf("nsone http status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
		}
		return fmt.Errorf("nsone http status %d", resp.StatusCode)
	}
	if out == nil || len(respBody) == 0 {
		return nil
	}
	return json.Unmarshal(respBody, out)
}

func nsoneRecordTypeForIP(ip netip.Addr) string {
	if ip.Is6() {
		return "AAAA"
	}
	return "A"
}

func nsoneFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func nsoneFullDomain(record appconfig.RecordConfig) string {
	if record.SubDomain == "" {
		return record.Domain
	}
	return record.SubDomain + "." + record.Domain
}

func nsoneExistingIP(record *nsoneRecordResponse) string {
	if record == nil || len(record.Answers) == 0 || len(record.Answers[0].Answer) == 0 {
		return ""
	}
	return record.Answers[0].Answer[0]
}
