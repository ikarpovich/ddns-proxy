package provider

import (
	"context"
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

const dynadotEndpoint = "https://api.dynadot.com"

// Dynadot DDNS endpoint contract, implemented natively.
type dynadotProvider struct {
	httpClient *http.Client
	baseURL    string
}

func newDynadotProvider() *dynadotProvider {
	return &dynadotProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		baseURL:    dynadotEndpoint,
	}
}

func (p *dynadotProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	domain := strings.TrimSpace(client.Record.Domain)
	if domain == "" {
		return fmt.Errorf("dynadot record.domain is required")
	}

	pwd := dynadotFirstNonEmpty(
		client.Credentials["pwd"],
		client.Credentials["password"],
		client.Credentials["secret"],
		client.Credentials["token"],
	)
	if pwd == "" {
		return fmt.Errorf("dynadot credentials.pwd is required")
	}

	ttl := dynadotFirstNonEmpty(client.Credentials["ttl"], client.Credentials["TTL"])
	if ttl == "" {
		ttl = "300"
	}
	if _, err := strconv.Atoi(ttl); err != nil {
		return fmt.Errorf("dynadot credentials.ttl must be a positive integer")
	}

	q := url.Values{}
	q.Set("domain", domain)
	q.Set("ip", ip.String())
	q.Set("pwd", pwd)
	q.Set("ttl", ttl)
	q.Set("type", dynadotRecordTypeForIP(ip))

	subDomain := strings.TrimSpace(client.Record.SubDomain)
	if subDomain != "" {
		q.Set("containRoot", "false")
		q.Set("subDomain", subDomain)
	} else {
		q.Set("containRoot", "true")
	}

	endpoint := strings.TrimRight(p.baseURL, "/") + "/set_ddns?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}

	res, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		return fmt.Errorf("dynadot http status %d: %s", res.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func dynadotRecordTypeForIP(ip netip.Addr) string {
	if ip.Is6() {
		return "AAAA"
	}
	return "A"
}

func dynadotFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
