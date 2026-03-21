package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

const gcoreAPIBaseURL = "https://api.gcore.com/dns/v2"

type gcoreProvider struct {
	httpClient *http.Client
	baseURL    string
}

func newGcoreProvider() *gcoreProvider {
	return &gcoreProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		baseURL:    gcoreAPIBaseURL,
	}
}

func gcoreFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func (p *gcoreProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	apiKey := gcoreFirstNonEmpty(
		client.Credentials["secret"],
		client.Credentials["token"],
		client.Credentials["api_key"],
		client.Credentials["apiKey"],
	)
	if apiKey == "" {
		return fmt.Errorf("gcore credentials.secret are required")
	}

	ttl := 120
	if raw := gcoreFirstNonEmpty(client.Credentials["ttl"], client.Credentials["TTL"]); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			ttl = parsed
		}
	}

	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}

	zone, err := p.getZone(ctx, apiKey, client.Record.Domain)
	if err != nil {
		return err
	}
	if zone == nil {
		return fmt.Errorf("gcore zone not found for %s", client.Record.Domain)
	}

	recordName := client.Record.SubDomain
	if recordName == "" || recordName == "@" {
		recordName = zone.Name
	} else {
		recordName = recordName + "." + zone.Name
	}

	existing, err := p.getRRSet(ctx, apiKey, zone.Name, recordName, recordType)
	if err != nil {
		return err
	}
	if existing != nil && existing.currentValue() == ip.String() {
		return nil
	}

	payload := gcoreInputRRSet{
		TTL: ttl,
		ResourceRecords: []gcoreInputResourceRecord{{
			Content: []any{ip.String()},
			Enabled: true,
		}},
	}

	if existing == nil {
		return p.createRRSet(ctx, apiKey, zone.Name, recordName, recordType, payload)
	}
	return p.updateRRSet(ctx, apiKey, zone.Name, recordName, recordType, payload)
}

type gcoreZoneResponse struct {
	Zones []gcoreZone `json:"zones"`
}

type gcoreZone struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

type gcoreRRSetListResponse struct {
	RRSets []gcoreRRSet `json:"rrsets"`
}

type gcoreRRSet struct {
	Name            string                `json:"name"`
	Type            string                `json:"type"`
	TTL             int                   `json:"ttl"`
	ResourceRecords []gcoreResourceRecord `json:"resource_records"`
	Meta            map[string]any        `json:"meta,omitempty"`
}

type gcoreResourceRecord struct {
	Content []any          `json:"content"`
	Enabled bool           `json:"enabled"`
	ID      int            `json:"id,omitempty"`
	Meta    map[string]any `json:"meta,omitempty"`
}

type gcoreInputRRSet struct {
	TTL             int                        `json:"ttl"`
	ResourceRecords []gcoreInputResourceRecord `json:"resource_records"`
	Meta            map[string]any             `json:"meta,omitempty"`
}

type gcoreInputResourceRecord struct {
	Content []any          `json:"content"`
	Enabled bool           `json:"enabled"`
	Meta    map[string]any `json:"meta,omitempty"`
}

func (r *gcoreRRSet) currentValue() string {
	if r == nil || len(r.ResourceRecords) == 0 || len(r.ResourceRecords[0].Content) == 0 {
		return ""
	}
	return fmt.Sprint(r.ResourceRecords[0].Content[0])
}

func (p *gcoreProvider) getZone(ctx context.Context, apiKey, domain string) (*gcoreZone, error) {
	resp := gcoreZoneResponse{}
	u := p.baseURL + "/zones?" + url.Values{"name": []string{domain}}.Encode()
	if err := p.request(ctx, apiKey, http.MethodGet, u, nil, &resp); err != nil {
		return nil, err
	}
	if len(resp.Zones) == 0 {
		return nil, nil
	}
	return &resp.Zones[0], nil
}

func (p *gcoreProvider) getRRSet(ctx context.Context, apiKey, zoneName, recordName, recordType string) (*gcoreRRSet, error) {
	resp := gcoreRRSetListResponse{}
	u := fmt.Sprintf("%s/zones/%s/rrsets", p.baseURL, zoneName)
	if err := p.request(ctx, apiKey, http.MethodGet, u, nil, &resp); err != nil {
		return nil, err
	}
	for i := range resp.RRSets {
		rrset := &resp.RRSets[i]
		if rrset.Name == recordName && rrset.Type == recordType {
			return rrset, nil
		}
	}
	return nil, nil
}

func (p *gcoreProvider) createRRSet(ctx context.Context, apiKey, zoneName, recordName, recordType string, payload gcoreInputRRSet) error {
	u := fmt.Sprintf("%s/zones/%s/%s/%s", p.baseURL, zoneName, recordName, recordType)
	return p.request(ctx, apiKey, http.MethodPost, u, payload, nil)
}

func (p *gcoreProvider) updateRRSet(ctx context.Context, apiKey, zoneName, recordName, recordType string, payload gcoreInputRRSet) error {
	u := fmt.Sprintf("%s/zones/%s/%s/%s", p.baseURL, zoneName, recordName, recordType)
	return p.request(ctx, apiKey, http.MethodPut, u, payload, nil)
}

func (p *gcoreProvider) request(ctx context.Context, apiKey, method, endpoint string, payload any, out any) error {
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
	req.Header.Set("Authorization", "APIKey "+apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("gcore http status %d", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
