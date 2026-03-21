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
	"strings"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

const rainyunBaseURL = "https://api.v2.rainyun.com"

type rainyunProvider struct {
	httpClient *http.Client
	baseURL    string
}

type rainyunRecord struct {
	RecordID int64  `json:"record_id"`
	Host     string `json:"host"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	Line     string `json:"line"`
	TTL      int    `json:"ttl"`
	Level    int    `json:"level"`
}

type rainyunResp struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func newRainyunProvider() *rainyunProvider {
	return &rainyunProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		baseURL:    rainyunBaseURL,
	}
}

func (p *rainyunProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	domainID := strings.TrimSpace(client.Credentials["id"])
	if domainID == "" {
		domainID = strings.TrimSpace(client.Credentials["domain_id"])
	}
	if domainID == "" {
		return fmt.Errorf("rainyun credentials.id is required")
	}

	token := strings.TrimSpace(client.Credentials["secret"])
	if token == "" {
		token = strings.TrimSpace(client.Credentials["token"])
	}
	if token == "" {
		return fmt.Errorf("rainyun credentials.secret is required")
	}

	host := strings.TrimSpace(client.Record.SubDomain)
	ttl := 600
	if rawTTL := strings.TrimSpace(client.Credentials["ttl"]); rawTTL != "" {
		parsed, err := strconv.Atoi(rawTTL)
		if err != nil || parsed <= 0 {
			return fmt.Errorf("rainyun credentials.ttl must be a positive integer")
		}
		ttl = parsed
	}

	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}

	records, err := p.listRecords(ctx, token, domainID)
	if err != nil {
		return err
	}

	var selected *rainyunRecord
	for i := range records {
		if strings.EqualFold(records[i].Host, host) && strings.EqualFold(records[i].Type, recordType) {
			selected = &records[i]
			break
		}
	}

	if selected != nil {
		if selected.Value == ip.String() {
			return nil
		}
		selected.Value = ip.String()
		selected.TTL = ttl
		return p.patchRecord(ctx, token, domainID, selected)
	}

	return p.createRecord(ctx, token, domainID, &rainyunRecord{
		Host:  host,
		Type:  recordType,
		Value: ip.String(),
		Line:  "DEFAULT",
		TTL:   ttl,
		Level: 10,
	})
}

func (p *rainyunProvider) listRecords(ctx context.Context, token, domainID string) ([]rainyunRecord, error) {
	q := url.Values{}
	q.Set("limit", "100")
	q.Set("page_no", "1")

	resp := struct {
		TotalRecords int             `json:"TotalRecords"`
		Records      []rainyunRecord `json:"Records"`
	}{}
	if err := p.request(ctx, token, http.MethodGet, fmt.Sprintf("/product/domain/%s/dns/", url.PathEscape(domainID)), q, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Records, nil
}

func (p *rainyunProvider) createRecord(ctx context.Context, token, domainID string, record *rainyunRecord) error {
	payload := map[string]any{
		"host":      record.Host,
		"line":      record.Line,
		"level":     record.Level,
		"ttl":       record.TTL,
		"type":      record.Type,
		"value":     record.Value,
		"record_id": 0,
	}
	return p.request(ctx, token, http.MethodPost, fmt.Sprintf("/product/domain/%s/dns", url.PathEscape(domainID)), nil, payload, nil)
}

func (p *rainyunProvider) patchRecord(ctx context.Context, token, domainID string, record *rainyunRecord) error {
	payload := map[string]any{
		"host":      record.Host,
		"line":      record.Line,
		"level":     record.Level,
		"ttl":       record.TTL,
		"type":      record.Type,
		"value":     record.Value,
		"record_id": record.RecordID,
	}
	return p.request(ctx, token, http.MethodPatch, fmt.Sprintf("/product/domain/%s/dns", url.PathEscape(domainID)), nil, payload, nil)
}

func (p *rainyunProvider) request(ctx context.Context, token, method, path string, query url.Values, body any, out any) error {
	u, err := url.Parse(strings.TrimRight(p.baseURL, "/"))
	if err != nil {
		return err
	}
	u.Path = path
	if query != nil {
		u.RawQuery = query.Encode()
	}

	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else {
		byt, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(byt)
	}

	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return err
	}
	req.Header.Set("x-api-key", token)
	if method == http.MethodPost || method == http.MethodPatch || method == http.MethodPut {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	var apiResp rainyunResp
	if err := json.NewDecoder(resp.Body).Decode(&apiResp); err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		if apiResp.Message != "" {
			return fmt.Errorf("rainyun http status %d: %s", resp.StatusCode, apiResp.Message)
		}
		return fmt.Errorf("rainyun http status %d", resp.StatusCode)
	}
	if apiResp.Code != 200 {
		if apiResp.Message != "" {
			return fmt.Errorf("rainyun api error: %s", apiResp.Message)
		}
		return fmt.Errorf("rainyun api error: code=%d", apiResp.Code)
	}
	if out == nil {
		return nil
	}
	if len(apiResp.Data) == 0 {
		return nil
	}
	return json.Unmarshal(apiResp.Data, out)
}
