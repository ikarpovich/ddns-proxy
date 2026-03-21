package provider

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

const namecheapBaseURL = "https://dynamicdns.park-your-domain.com"

type namecheapProvider struct {
	httpClient *http.Client
	baseURL    string
}

func newNamecheapProvider() *namecheapProvider {
	return &namecheapProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		baseURL:    namecheapBaseURL,
	}
}

func (p *namecheapProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	if ip.Is6() {
		return fmt.Errorf("namecheap does not support IPv6 updates")
	}

	domain := strings.TrimSpace(client.Record.Domain)
	if domain == "" {
		return fmt.Errorf("namecheap record.domain is required")
	}

	password := namecheapFirstNonEmpty(
		client.Credentials["password"],
		client.Credentials["secret"],
		client.Credentials["token"],
	)
	if password == "" {
		return fmt.Errorf("namecheap credentials.password is required")
	}

	host := strings.TrimSpace(client.Record.SubDomain)
	if host == "" {
		host = "@"
	}

	values := url.Values{}
	values.Set("host", host)
	values.Set("domain", domain)
	values.Set("password", password)
	values.Set("ip", ip.String())

	endpoint := strings.TrimRight(p.baseURL, "/") + "/update?" + values.Encode()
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
		return fmt.Errorf("namecheap http status %d: %s", res.StatusCode, strings.TrimSpace(string(body)))
	}
	if !strings.Contains(string(body), "<ErrCount>0</ErrCount>") {
		return fmt.Errorf("namecheap update failed: %s", strings.TrimSpace(string(body)))
	}
	return nil
}

func namecheapFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
