package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

const (
	dnslaBaseURL        = "http://api.dns.la"
	dnslaRecordListPath = "/api/recordList"
	dnslaRecordPath     = "/api/record"
)

type dnslaProvider struct {
	httpClient *http.Client
	baseURL    string
}

type dnslaRecord struct {
	ID   string `json:"id"`
	Host string `json:"host"`
	Type int    `json:"type"`
	Data string `json:"data"`
}

type dnslaRecordListResponse struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		Total   int           `json:"total"`
		Results []dnslaRecord `json:"results"`
	} `json:"data"`
}

type dnslaStatusResponse struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		ID string `json:"id"`
	} `json:"data"`
}

func newDnslaProvider() *dnslaProvider {
	return &dnslaProvider{
		httpClient: &http.Client{},
		baseURL:    dnslaBaseURL,
	}
}

func (p *dnslaProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	id := strings.TrimSpace(client.Credentials["id"])
	secret := strings.TrimSpace(client.Credentials["secret"])
	if id == "" || secret == "" {
		return fmt.Errorf("dnsla credentials.id and credentials.secret are required")
	}

	recordTypeCode := 1
	if ip.Is6() {
		recordTypeCode = 28
	}

	ttl := 600
	if rawTTL := strings.TrimSpace(client.Credentials["ttl"]); rawTTL != "" {
		parsed, err := strconv.Atoi(rawTTL)
		if err != nil || parsed <= 0 {
			return fmt.Errorf("dnsla credentials.ttl must be a positive integer")
		}
		ttl = parsed
	}

	record, err := p.selectRecord(ctx, id, secret, client.Record.Domain, client.Record.SubDomain, recordTypeCode, client.Record.CustomParams)
	if err != nil {
		return err
	}
	if record != nil && record.Data == ip.String() {
		return nil
	}

	if record != nil {
		return p.modifyRecord(ctx, id, secret, record.ID, client.Record.SubDomain, recordTypeCode, ip.String(), ttl)
	}
	return p.createRecord(ctx, id, secret, client.Record.Domain, client.Record.SubDomain, recordTypeCode, ip.String(), ttl)
}

func (p *dnslaProvider) selectRecord(ctx context.Context, id, secret, domain, host string, recordType int, customParams string) (*dnslaRecord, error) {
	values := url.Values{}
	values.Set("domain", domain)
	values.Set("host", dnslaHost(host))
	values.Set("type", strconv.Itoa(recordType))
	values.Set("pageIndex", "1")
	values.Set("pageSize", "999")

	if customParams != "" {
		extra, err := url.ParseQuery(customParams)
		if err != nil {
			return nil, fmt.Errorf("dnsla custom_params: %w", err)
		}
		for k, vals := range extra {
			for _, v := range vals {
				values.Add(k, v)
			}
		}
	}

	body, err := p.request(ctx, http.MethodGet, p.baseURL+dnslaRecordListPath+"?"+values.Encode(), id, secret, nil)
	if err != nil {
		return nil, err
	}

	var resp dnslaRecordListResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("dnsla record list decode: %w", err)
	}
	if resp.Code != 200 {
		return nil, fmt.Errorf("dnsla record list failed: %s", resp.Msg)
	}
	if resp.Data.Total == 0 || len(resp.Data.Results) == 0 {
		return nil, nil
	}

	selected := resp.Data.Results[0]
	if customParams != "" {
		if extra, err := url.ParseQuery(customParams); err == nil {
			if wantedID := extra.Get("id"); wantedID != "" {
				for _, r := range resp.Data.Results {
					if r.ID == wantedID {
						selected = r
						break
					}
				}
			}
		}
	}

	return &selected, nil
}

func (p *dnslaProvider) createRecord(ctx context.Context, id, secret, domain, host string, recordType int, data string, ttl int) error {
	payload := struct {
		Domain string `json:"Domain"`
		Host   string `json:"Host"`
		Type   int    `json:"Type"`
		Data   string `json:"Data"`
		TTL    int    `json:"TTL"`
	}{
		Domain: domain,
		Host:   dnslaHost(host),
		Type:   recordType,
		Data:   data,
		TTL:    ttl,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	body, err := p.request(ctx, http.MethodPost, p.baseURL+dnslaRecordPath, id, secret, raw)
	if err != nil {
		return err
	}

	var resp dnslaStatusResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("dnsla create decode: %w", err)
	}
	if resp.Code != 200 {
		return fmt.Errorf("dnsla create failed: %s", resp.Msg)
	}
	return nil
}

func (p *dnslaProvider) modifyRecord(ctx context.Context, id, secret, recordID, host string, recordType int, data string, ttl int) error {
	payload := struct {
		ID   string `json:"Id"`
		Host string `json:"Host"`
		Type int    `json:"Type"`
		Data string `json:"Data"`
		TTL  int    `json:"TTL"`
	}{
		ID:   recordID,
		Host: dnslaHost(host),
		Type: recordType,
		Data: data,
		TTL:  ttl,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	body, err := p.request(ctx, http.MethodPut, p.baseURL+dnslaRecordPath, id, secret, raw)
	if err != nil {
		return err
	}

	var resp dnslaStatusResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("dnsla update decode: %w", err)
	}
	if resp.Code != 200 {
		return fmt.Errorf("dnsla update failed: %s", resp.Msg)
	}
	return nil
}

func (p *dnslaProvider) request(ctx context.Context, method, endpoint, id, secret string, payload []byte) ([]byte, error) {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(id+":"+secret)))
	req.Header.Set("Content-Type", "application/json;charset=utf-8")

	res, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode >= 300 {
		return nil, fmt.Errorf("dnsla http status %d", res.StatusCode)
	}
	return io.ReadAll(res.Body)
}

func dnslaHost(subdomain string) string {
	subdomain = strings.TrimSpace(subdomain)
	if subdomain == "" {
		return "@"
	}
	return subdomain
}
