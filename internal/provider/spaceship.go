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

const spaceshipBaseURL = "https://spaceship.dev/api/v1"

type spaceshipProvider struct {
	httpClient *http.Client
	baseURL    string
}

type spaceshipRecord struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Address string `json:"address"`
	TTL     int    `json:"ttl"`
}

type spaceshipRecordsResponse struct {
	Items []spaceshipRecord `json:"items"`
	Total int               `json:"total"`
}

type spaceshipRecordsRequest struct {
	Force bool                   `json:"force"`
	Items []spaceshipRecordInput `json:"items"`
}

type spaceshipRecordInput struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Address string `json:"address"`
	TTL     int    `json:"ttl"`
}

func newSpaceshipProvider() *spaceshipProvider {
	return &spaceshipProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		baseURL:    spaceshipBaseURL,
	}
}

func (p *spaceshipProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	domain := strings.TrimSpace(client.Record.Domain)
	if domain == "" {
		return fmt.Errorf("spaceship record.domain is required")
	}

	apiKey := spaceshipFirstNonEmpty(client.Credentials["key"], client.Credentials["api_key"], client.Credentials["apiKey"], client.Credentials["token"])
	apiSecret := spaceshipFirstNonEmpty(client.Credentials["secret"], client.Credentials["api_secret"], client.Credentials["apiSecret"])
	if apiKey == "" || apiSecret == "" {
		return fmt.Errorf("spaceship credentials.key and credentials.secret are required")
	}

	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}
	recordName := spaceshipRecordName(client.Record.SubDomain)
	ttl, err := spaceshipTTL(client.Credentials)
	if err != nil {
		return err
	}

	existing, err := p.findRecord(ctx, apiKey, apiSecret, domain, recordName, recordType)
	if err != nil {
		return err
	}
	if existing != nil && existing.Address == ip.String() && existing.TTL == ttl {
		return nil
	}

	payload := spaceshipRecordsRequest{
		Force: true,
		Items: []spaceshipRecordInput{
			{
				Type:    recordType,
				Name:    recordName,
				Address: ip.String(),
				TTL:     ttl,
			},
		},
	}
	return p.saveRecords(ctx, apiKey, apiSecret, domain, payload)
}

func (p *spaceshipProvider) findRecord(ctx context.Context, apiKey, apiSecret, domain, name, recordType string) (*spaceshipRecord, error) {
	var skip int
	const take = 500

	for {
		resp, err := p.listRecords(ctx, apiKey, apiSecret, domain, take, skip)
		if err != nil {
			return nil, err
		}
		for i := range resp.Items {
			record := resp.Items[i]
			if !strings.EqualFold(record.Type, recordType) {
				continue
			}
			if spaceshipNormalizeName(record.Name) == spaceshipNormalizeName(name) {
				return &record, nil
			}
		}

		skip += len(resp.Items)
		if len(resp.Items) == 0 {
			return nil, nil
		}
		if resp.Total > 0 && skip >= resp.Total {
			return nil, nil
		}
		if len(resp.Items) < take {
			return nil, nil
		}
	}
}

func (p *spaceshipProvider) listRecords(ctx context.Context, apiKey, apiSecret, domain string, take, skip int) (*spaceshipRecordsResponse, error) {
	var resp spaceshipRecordsResponse
	endpoint := strings.TrimRight(p.baseURL, "/") + "/dns/records/" + url.PathEscape(domain)
	query := url.Values{}
	query.Set("take", strconv.Itoa(take))
	query.Set("skip", strconv.Itoa(skip))
	query.Set("orderBy", "name")
	if err := p.request(ctx, apiKey, apiSecret, http.MethodGet, endpoint+"?"+query.Encode(), nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (p *spaceshipProvider) saveRecords(ctx context.Context, apiKey, apiSecret, domain string, payload spaceshipRecordsRequest) error {
	endpoint := strings.TrimRight(p.baseURL, "/") + "/dns/records/" + url.PathEscape(domain)
	return p.request(ctx, apiKey, apiSecret, http.MethodPut, endpoint, payload, nil)
}

func (p *spaceshipProvider) request(ctx context.Context, apiKey, apiSecret, method, endpoint string, payload any, out any) error {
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
	req.Header.Set("X-API-Key", apiKey)
	req.Header.Set("X-API-Secret", apiSecret)
	req.Header.Set("Content-Type", "application/json")

	res, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()

	payloadBytes, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode >= http.StatusMultipleChoices {
		if len(payloadBytes) > 0 {
			return fmt.Errorf("spaceship http status %d: %s", res.StatusCode, strings.TrimSpace(string(payloadBytes)))
		}
		return fmt.Errorf("spaceship http status %d", res.StatusCode)
	}
	if out == nil || len(payloadBytes) == 0 {
		return nil
	}
	if err := json.Unmarshal(payloadBytes, out); err != nil {
		return fmt.Errorf("spaceship decode response: %w", err)
	}
	return nil
}

func spaceshipFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func spaceshipRecordName(subDomain string) string {
	name := strings.TrimSpace(subDomain)
	if name == "" || name == "@" {
		return "@"
	}
	return strings.TrimSuffix(name, ".")
}

func spaceshipNormalizeName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "@"
	}
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return "@"
	}
	return name
}

func spaceshipTTL(values map[string]string) (int, error) {
	raw := spaceshipFirstNonEmpty(values["ttl"], values["TTL"])
	if raw == "" {
		return 600, nil
	}
	ttl, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("spaceship credentials.ttl must be an integer: %w", err)
	}
	if ttl <= 0 {
		return 0, fmt.Errorf("spaceship credentials.ttl must be greater than zero")
	}
	return ttl, nil
}
