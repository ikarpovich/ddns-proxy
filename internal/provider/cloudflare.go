package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

const cloudflareBaseURL = "https://api.cloudflare.com/client/v4"

type cloudflareProvider struct {
	httpClient *http.Client
	baseURL    string
}

func newCloudflareProvider() *cloudflareProvider {
	return &cloudflareProvider{
		httpClient: &http.Client{},
		baseURL:    cloudflareBaseURL,
	}
}

func (p *cloudflareProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	token := client.Credentials["token"]
	if token == "" {
		token = client.Credentials["secret"]
	}
	if token == "" {
		return fmt.Errorf("cloudflare credentials.token is required")
	}

	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}
	name := client.Record.Domain
	if client.Record.SubDomain != "" {
		name = client.Record.SubDomain + "." + client.Record.Domain
	}

	zoneID, err := p.findZoneID(ctx, token, client.Record.Domain)
	if err != nil {
		return err
	}
	recordID, err := p.findRecordID(ctx, token, zoneID, recordType, name)
	if err != nil {
		return err
	}
	if recordID == "" {
		return p.createRecord(ctx, token, zoneID, recordType, name, ip.String())
	}
	return p.updateRecord(ctx, token, zoneID, recordID, recordType, name, ip.String())
}

func (p *cloudflareProvider) findZoneID(ctx context.Context, token, domain string) (string, error) {
	resp := struct {
		Success bool `json:"success"`
		Result  []struct {
			ID string `json:"id"`
		} `json:"result"`
	}{}
	u := p.baseURL + "/zones?" + url.Values{"name": []string{domain}}.Encode()
	if err := p.request(ctx, token, http.MethodGet, u, nil, &resp); err != nil {
		return "", err
	}
	if !resp.Success || len(resp.Result) == 0 {
		return "", fmt.Errorf("cloudflare zone not found for %s", domain)
	}
	return resp.Result[0].ID, nil
}

func (p *cloudflareProvider) findRecordID(ctx context.Context, token, zoneID, recordType, name string) (string, error) {
	resp := struct {
		Success bool `json:"success"`
		Result  []struct {
			ID string `json:"id"`
		} `json:"result"`
	}{}
	u := p.baseURL + "/zones/" + zoneID + "/dns_records?" + url.Values{"type": []string{recordType}, "name": []string{name}}.Encode()
	if err := p.request(ctx, token, http.MethodGet, u, nil, &resp); err != nil {
		return "", err
	}
	if !resp.Success || len(resp.Result) == 0 {
		return "", nil
	}
	return resp.Result[0].ID, nil
}

func (p *cloudflareProvider) createRecord(ctx context.Context, token, zoneID, recordType, name, content string) error {
	body := map[string]any{"type": recordType, "name": name, "content": content, "ttl": 1}
	resp := struct {
		Success bool `json:"success"`
	}{}
	u := p.baseURL + "/zones/" + zoneID + "/dns_records"
	if err := p.request(ctx, token, http.MethodPost, u, body, &resp); err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("cloudflare create failed")
	}
	return nil
}

func (p *cloudflareProvider) updateRecord(ctx context.Context, token, zoneID, recordID, recordType, name, content string) error {
	body := map[string]any{"type": recordType, "name": name, "content": content, "ttl": 1}
	resp := struct {
		Success bool `json:"success"`
	}{}
	u := p.baseURL + "/zones/" + zoneID + "/dns_records/" + recordID
	if err := p.request(ctx, token, http.MethodPut, u, body, &resp); err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("cloudflare update failed")
	}
	return nil
}

func (p *cloudflareProvider) request(ctx context.Context, token, method, endpoint string, payload any, out any) error {
	var body []byte
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = b
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewBuffer(body))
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
	if res.StatusCode >= 300 {
		return fmt.Errorf("cloudflare http status %d", res.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(res.Body).Decode(out)
}

func knownProviders() []string {
	// target provider list; implementations are added incrementally.
	return []string{
		"alidns", "aliesa", "baiducloud", "callback", "cloudflare", "dnsla", "dnspod", "dynadot", "dynv6", "edgeone", "eranet", "gcore", "godaddy", "huaweicloud", "name_com", "namecheap", "namesilo", "nowcn", "nsone", "porkbun", "rainyun", "spaceship", "tencentcloud", "trafficroute", "vercel",
	}
}

func sanitizeProviderName(v string) string {
	return strings.ToLower(strings.TrimSpace(v))
}
