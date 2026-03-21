package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

const dynv6BaseURL = "https://dynv6.com"

type dynv6Provider struct {
	httpClient *http.Client
	baseURL    string
}

func newDynv6Provider() *dynv6Provider {
	return &dynv6Provider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		baseURL:    dynv6BaseURL,
	}
}

type dynv6Zone struct {
	ID   uint   `json:"id"`
	Name string `json:"name"`
	Ipv4 string `json:"ipv4address"`
	Ipv6 string `json:"ipv6prefix"`
}

type dynv6Record struct {
	ID     uint   `json:"id"`
	ZoneID uint   `json:"zoneID"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Data   string `json:"data"`
}

func (p *dynv6Provider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	token := firstNonEmpty(client.Credentials["token"], client.Credentials["secret"])
	if token == "" {
		return fmt.Errorf("dynv6 credentials.token is required")
	}

	zoneName := strings.TrimSpace(client.Record.Domain)
	if zoneName == "" {
		return fmt.Errorf("dynv6 record.domain is required")
	}
	recordName := strings.TrimSpace(client.Record.SubDomain)
	recordType := recordTypeForIP(ip)

	zones, err := p.listZones(ctx, token)
	if err != nil {
		return err
	}

	zone, ok := findDynv6Zone(zones, zoneName)
	if !ok {
		return fmt.Errorf("dynv6 zone not found for %s", zoneName)
	}

	zoneID := fmt.Sprintf("%d", zone.ID)
	if recordName == "" {
		return p.updateZoneIP(ctx, token, zoneID, zone, recordType, ip.String(), zoneName)
	}

	record, err := p.findRecord(ctx, token, zoneID, recordName, recordType)
	if err != nil {
		return err
	}
	if record == nil {
		return p.createRecord(ctx, token, zoneID, recordName, recordType, ip.String())
	}
	if record.Data == ip.String() {
		return nil
	}
	return p.updateRecord(ctx, token, zoneID, fmt.Sprintf("%d", record.ID), recordName, recordType, ip.String())
}

func (p *dynv6Provider) listZones(ctx context.Context, token string) ([]dynv6Zone, error) {
	var out []dynv6Zone
	if err := p.request(ctx, http.MethodGet, p.baseURL+"/api/v2/zones", token, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *dynv6Provider) findRecord(ctx context.Context, token, zoneID, name, recordType string) (*dynv6Record, error) {
	var out []dynv6Record
	if err := p.request(ctx, http.MethodGet, p.baseURL+"/api/v2/zones/"+zoneID+"/records", token, nil, &out); err != nil {
		return nil, err
	}
	for i := range out {
		rec := out[i]
		if rec.Name == name && strings.EqualFold(rec.Type, recordType) {
			return &rec, nil
		}
	}
	return nil, nil
}

func (p *dynv6Provider) updateZoneIP(ctx context.Context, token, zoneID string, zone dynv6Zone, recordType, ip string, zoneName string) error {
	payload := map[string]string{}
	if recordType == "A" {
		if zone.Ipv4 == ip {
			return nil
		}
		payload["ipv4address"] = ip
	} else {
		if zone.Ipv6 == ip {
			return nil
		}
		payload["ipv6prefix"] = ip
	}
	if len(payload) == 0 {
		return nil
	}
	return p.request(ctx, http.MethodPatch, p.baseURL+"/api/v2/zones/"+zoneID, token, payload, nil)
}

func (p *dynv6Provider) createRecord(ctx context.Context, token, zoneID, name, recordType, ip string) error {
	payload := map[string]string{
		"name": name,
		"type": recordType,
		"data": ip,
	}
	return p.request(ctx, http.MethodPost, p.baseURL+"/api/v2/zones/"+zoneID+"/records", token, payload, nil)
}

func (p *dynv6Provider) updateRecord(ctx context.Context, token, zoneID, recordID, name, recordType, ip string) error {
	payload := map[string]string{
		"name": name,
		"type": recordType,
		"data": ip,
	}
	return p.request(ctx, http.MethodPatch, p.baseURL+"/api/v2/zones/"+zoneID+"/records/"+recordID, token, payload, nil)
}

func (p *dynv6Provider) request(ctx context.Context, method, endpoint, token string, payload any, out any) error {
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
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	res, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()

	payloadBody, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		return fmt.Errorf("dynv6 http status %d: %s", res.StatusCode, strings.TrimSpace(string(payloadBody)))
	}
	if out == nil || len(payloadBody) == 0 {
		return nil
	}
	return json.Unmarshal(payloadBody, out)
}

func findDynv6Zone(zones []dynv6Zone, zoneName string) (dynv6Zone, bool) {
	for _, zone := range zones {
		if strings.EqualFold(zone.Name, zoneName) {
			return zone, true
		}
	}
	return dynv6Zone{}, false
}
