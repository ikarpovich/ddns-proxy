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

type callbackProvider struct {
	httpClient *http.Client
}

func newCallbackProvider() *callbackProvider {
	return &callbackProvider{httpClient: &http.Client{}}
}

func (p *callbackProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	callbackURL := client.Credentials["url"]
	if callbackURL == "" {
		callbackURL = client.Credentials["callback_url"]
	}
	if callbackURL == "" {
		return fmt.Errorf("callback credentials.url is required")
	}

	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}

	values := map[string]string{
		"ip":         ip.String(),
		"domain":     domainName(client.Record),
		"recordType": recordType,
		"ttl":        client.Credentials["ttl"],
	}
	for k, v := range parseCustomParams(client.Record.CustomParams) {
		values[k] = v
	}

	method := http.MethodGet
	bodyTemplate := client.Credentials["body"]
	var body []byte
	contentType := "application/x-www-form-urlencoded"
	if bodyTemplate != "" {
		method = http.MethodPost
		body = []byte(replaceCallbackTemplate(bodyTemplate, values))
		if json.Valid(body) {
			contentType = "application/json"
		}
	}

	reqURL, err := url.Parse(replaceCallbackTemplate(callbackURL, values))
	if err != nil {
		return fmt.Errorf("callback url is invalid: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, method, reqURL.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("callback http status %d", resp.StatusCode)
	}
	return nil
}

func replaceCallbackTemplate(tpl string, values map[string]string) string {
	pairs := make([]string, 0, len(values)*2)
	for k, v := range values {
		pairs = append(pairs, "#{"+k+"}", v)
	}
	return strings.NewReplacer(pairs...).Replace(tpl)
}

func parseCustomParams(raw string) map[string]string {
	if raw == "" {
		return map[string]string{}
	}
	parsed, err := url.ParseQuery(raw)
	if err != nil {
		return map[string]string{}
	}
	out := make(map[string]string, len(parsed))
	for k, v := range parsed {
		if len(v) > 0 {
			out[k] = v[0]
		}
	}
	return out
}

func domainName(record appconfig.RecordConfig) string {
	if record.SubDomain == "" {
		return record.Domain
	}
	return record.SubDomain + "." + record.Domain
}
