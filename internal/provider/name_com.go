package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

const nameComAPIBaseURL = "https://api.name.com"

type nameComProvider struct {
	httpClient *http.Client
	baseURL    string
}

func newNameComProvider() *nameComProvider {
	return &nameComProvider{
		httpClient: &http.Client{},
		baseURL:    nameComAPIBaseURL,
	}
}

func (p *nameComProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	username := nameComCredential(client, "username", "user", "id")
	token := nameComCredential(client, "token", "secret", "api_token", "apiToken")
	if username == "" || token == "" {
		return fmt.Errorf("name_com credentials.username and credentials.token are required")
	}

	domainName, host := nameComDomainAndHost(client.Record.Domain, client.Record.SubDomain)
	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}
	ttl := nameComTTL(client.Credentials)

	records, err := p.listRecords(ctx, username, token, domainName)
	if err != nil {
		return err
	}

	for _, record := range records {
		if strings.EqualFold(record.Type, recordType) && strings.EqualFold(nameComNormalizeHost(record.Host), nameComNormalizeHost(host)) {
			if record.Answer == ip.String() {
				return nil
			}
			return p.updateRecord(ctx, username, token, domainName, record.ID, nameComRecordPayload{
				Answer: ip.String(),
				Host:   host,
				TTL:    ttl,
				Type:   recordType,
			})
		}
	}

	return p.createRecord(ctx, username, token, domainName, nameComRecordPayload{
		Answer: ip.String(),
		Host:   host,
		TTL:    ttl,
		Type:   recordType,
	})
}

type nameComRecord struct {
	ID     int    `json:"id"`
	Host   string `json:"host"`
	Type   string `json:"type"`
	Answer string `json:"answer"`
	TTL    int    `json:"ttl"`
}

type nameComRecordListResponse struct {
	Records []nameComRecord `json:"records"`
}

type nameComRecordPayload struct {
	Answer string `json:"answer"`
	Host   string `json:"host"`
	TTL    int    `json:"ttl"`
	Type   string `json:"type"`
}

func (p *nameComProvider) listRecords(ctx context.Context, username, token, domainName string) ([]nameComRecord, error) {
	var resp nameComRecordListResponse
	if err := p.do(ctx, username, token, http.MethodGet, p.baseURL+"/core/v1/domains/"+domainName+"/records?perPage=1000&page=1", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Records, nil
}

func (p *nameComProvider) createRecord(ctx context.Context, username, token, domainName string, payload nameComRecordPayload) error {
	var resp nameComRecord
	if err := p.do(ctx, username, token, http.MethodPost, p.baseURL+"/core/v1/domains/"+domainName+"/records", payload, &resp); err != nil {
		return err
	}
	return nil
}

func (p *nameComProvider) updateRecord(ctx context.Context, username, token, domainName string, id int, payload nameComRecordPayload) error {
	var resp nameComRecord
	if err := p.do(ctx, username, token, http.MethodPut, fmt.Sprintf("%s/core/v1/domains/%s/records/%d", p.baseURL, domainName, id), payload, &resp); err != nil {
		return err
	}
	return nil
}

func (p *nameComProvider) do(ctx context.Context, username, token, method, endpoint string, payload any, out any) error {
	var body []byte
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = b
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(username+":"+token)))
	req.Header.Set("Content-Type", "application/json")

	res, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 300 {
		return fmt.Errorf("name.com http status %d", res.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(res.Body).Decode(out)
}

func nameComCredential(client appconfig.ClientConfig, keys ...string) string {
	for _, key := range keys {
		if v := strings.TrimSpace(client.Credentials[key]); v != "" {
			return v
		}
	}
	return ""
}

func nameComTTL(values map[string]string) int {
	for _, key := range []string{"ttl", "TTL"} {
		if raw := strings.TrimSpace(values[key]); raw != "" {
			if ttl, err := strconv.Atoi(raw); err == nil && ttl > 0 {
				if ttl < 300 {
					return 300
				}
				return ttl
			}
		}
	}
	return 600
}

func nameComDomainAndHost(domain, subdomain string) (string, string) {
	host := strings.TrimSpace(subdomain)
	switch host {
	case "", "@":
		host = "@"
	}
	return strings.TrimSpace(domain), host
}

func nameComNormalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" || host == "@" {
		return "@"
	}
	return strings.TrimSuffix(host, ".")
}
