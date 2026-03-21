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

const vercelBaseURL = "https://api.vercel.com"

type vercelProvider struct {
	httpClient *http.Client
	baseURL    string
}

type vercelRecord struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	RecordType string `json:"recordType"`
	Type       string `json:"type"`
	Value      string `json:"value"`
	TTL        int    `json:"ttl"`
	Comment    string `json:"comment,omitempty"`
}

type vercelRecordList struct {
	Records []vercelRecord
}

func newVercelProvider() *vercelProvider {
	return &vercelProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		baseURL:    vercelBaseURL,
	}
}

func (p *vercelProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	token := vercelCredential(client.Credentials, "token", "secret")
	if token == "" {
		return fmt.Errorf("vercel credentials.token is required")
	}

	domain := strings.TrimSpace(client.Record.Domain)
	if domain == "" {
		return fmt.Errorf("vercel record.domain is required")
	}

	recordName := strings.TrimSpace(client.Record.SubDomain)
	recordType := vercelRecordTypeForIP(ip)
	ttl, err := vercelTTL(client.Credentials)
	if err != nil {
		return err
	}

	records, err := p.listRecords(ctx, token, client.Credentials, domain)
	if err != nil {
		return err
	}

	for _, record := range records.Records {
		if !strings.EqualFold(record.RecordType, recordType) {
			continue
		}
		if strings.TrimSpace(record.Name) != recordName {
			continue
		}
		if record.Value == ip.String() && record.TTL == ttl {
			return nil
		}
		return p.updateRecord(ctx, token, client.Credentials, domain, record.ID, recordName, recordType, ip.String(), ttl)
	}

	return p.createRecord(ctx, token, client.Credentials, domain, recordName, recordType, ip.String(), ttl)
}

func (p *vercelProvider) listRecords(ctx context.Context, token string, creds map[string]string, domain string) (*vercelRecordList, error) {
	var out vercelRecordList
	endpoint := p.baseURL + "/v4/domains/" + url.PathEscape(domain) + "/records"
	if err := p.request(ctx, http.MethodGet, endpoint, token, vercelQueryParams(creds), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (p *vercelProvider) createRecord(ctx context.Context, token string, creds map[string]string, domain, name, recordType, value string, ttl int) error {
	payload := vercelRecord{
		Name:       name,
		RecordType: recordType,
		Type:       recordType,
		Value:      value,
		TTL:        ttl,
	}
	if comment := vercelCredential(creds, "comment"); comment != "" {
		payload.Comment = comment
	}
	endpoint := p.baseURL + "/v2/domains/" + url.PathEscape(domain) + "/records"
	return p.request(ctx, http.MethodPost, endpoint, token, vercelQueryParams(creds), payload, nil)
}

func (p *vercelProvider) updateRecord(ctx context.Context, token string, creds map[string]string, domain, recordID, name, recordType, value string, ttl int) error {
	payload := vercelRecord{
		Name:       name,
		RecordType: recordType,
		Type:       recordType,
		Value:      value,
		TTL:        ttl,
	}
	if comment := vercelCredential(creds, "comment"); comment != "" {
		payload.Comment = comment
	}
	endpoint := p.baseURL + "/v1/domains/records/" + url.PathEscape(recordID)
	return p.request(ctx, http.MethodPatch, endpoint, token, vercelQueryParams(creds), payload, nil)
}

func (p *vercelProvider) request(ctx context.Context, method, endpoint, token string, query url.Values, payload any, out any) error {
	var body []byte
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = encoded
	}

	if len(query) > 0 {
		endpoint = endpoint + "?" + query.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		if len(respBody) > 0 {
			return fmt.Errorf("vercel http status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
		}
		return fmt.Errorf("vercel http status %d", resp.StatusCode)
	}
	if out == nil || len(respBody) == 0 {
		return nil
	}
	return decodeVercelRecords(respBody, out)
}

func decodeVercelRecords(body []byte, out any) error {
	switch dst := out.(type) {
	case *vercelRecordList:
		var records []vercelRecord
		if err := json.Unmarshal(body, &records); err == nil {
			dst.Records = records
			return nil
		}
		var wrapped struct {
			Records []vercelRecord `json:"records"`
			DNS     []vercelRecord `json:"dnsRecords"`
		}
		if err := json.Unmarshal(body, &wrapped); err != nil {
			return err
		}
		dst.Records = wrapped.Records
		if len(dst.Records) == 0 {
			dst.Records = wrapped.DNS
		}
		return nil
	default:
		return json.Unmarshal(body, out)
	}
}

func vercelCredential(creds map[string]string, keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(creds[key]); value != "" {
			return value
		}
	}
	return ""
}

func vercelQueryParams(creds map[string]string) url.Values {
	q := url.Values{}
	if teamID := vercelCredential(creds, "teamId", "team_id"); teamID != "" {
		q.Set("teamId", teamID)
	}
	if slug := vercelCredential(creds, "slug", "teamSlug"); slug != "" {
		q.Set("slug", slug)
	}
	return q
}

func vercelTTL(creds map[string]string) (int, error) {
	raw := vercelCredential(creds, "ttl", "TTL")
	if raw == "" {
		return 60, nil
	}
	ttl, err := strconv.Atoi(raw)
	if err != nil || ttl < 60 {
		return 0, fmt.Errorf("vercel credentials.ttl must be an integer >= 60")
	}
	return ttl, nil
}

func vercelRecordTypeForIP(ip netip.Addr) string {
	if ip.Is6() {
		return "AAAA"
	}
	return "A"
}

func vercelRecordName(record appconfig.RecordConfig) string {
	return strings.TrimSpace(record.SubDomain)
}
