package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

const godaddyBaseURL = "https://api.godaddy.com"

type godaddyProvider struct {
	httpClient *http.Client
	baseURL    string
}

type godaddyRecord struct {
	Data string `json:"data"`
	Name string `json:"name"`
	TTL  int    `json:"ttl"`
	Type string `json:"type"`
}

func newGoDaddyProvider() *godaddyProvider {
	return &godaddyProvider{
		httpClient: &http.Client{},
		baseURL:    godaddyBaseURL,
	}
}

func (p *godaddyProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	id := firstCredential(client.Credentials, "id", "key", "api_key", "apiKey")
	secret := firstCredential(client.Credentials, "secret", "api_secret", "apiSecret")
	if id == "" || secret == "" {
		return fmt.Errorf("godaddy credentials.id and credentials.secret are required")
	}

	ttl := 600
	if rawTTL := firstCredential(client.Credentials, "ttl"); rawTTL != "" {
		parsed, err := strconv.Atoi(rawTTL)
		if err != nil {
			return fmt.Errorf("godaddy credentials.ttl must be an integer: %w", err)
		}
		ttl = parsed
	}

	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}

	name := client.Record.SubDomain
	if name == "" {
		name = "@"
	}

	path := fmt.Sprintf("%s/v1/domains/%s/records/%s/%s", p.baseURL, client.Record.Domain, recordType, name)
	payload := []godaddyRecord{{
		Data: ip.String(),
		Name: name,
		TTL:  ttl,
		Type: recordType,
	}}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", fmt.Sprintf("sso-key %s:%s", id, secret))
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if len(b) > 0 {
			return fmt.Errorf("godaddy http status %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
		}
		return fmt.Errorf("godaddy http status %d", resp.StatusCode)
	}
	return nil
}

func firstCredential(credentials map[string]string, keys ...string) string {
	for _, key := range keys {
		if value := credentials[key]; value != "" {
			return value
		}
	}
	return ""
}
