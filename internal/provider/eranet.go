package provider

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

const eranetBaseURL = "https://www.eranet.com"

type eranetProvider struct {
	httpClient *http.Client
	baseURL    string
}

type eranetRecord struct {
	ID     int    `json:"id"`
	Domain string `json:"domain"`
	Host   string `json:"host"`
	Type   string `json:"type"`
	Value  string `json:"value"`
	State  int    `json:"state"`
}

type eranetRecordListResp struct {
	eranetBaseResult
	Data []eranetRecord `json:"Data"`
}

type eranetBaseResult struct {
	RequestID string `json:"RequestId"`
	ID        int    `json:"Id"`
	Error     string `json:"error"`
}

func newEranetProvider() *eranetProvider {
	return &eranetProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		baseURL:    eranetBaseURL,
	}
}

func (p *eranetProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	accessID, secret := eranetCredentials(client)
	if accessID == "" || secret == "" {
		return fmt.Errorf("eranet credentials.id and credentials.secret are required")
	}

	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}

	host := eranetHost(client.Record)
	ttl := client.Credentials["ttl"]
	if ttl == "" {
		ttl = "600"
	}

	selectedID := eranetCustomParam(client.Record.CustomParams, "Id")
	if selectedID == "" {
		selectedID = eranetCustomParam(client.Record.CustomParams, "id")
	}

	list, err := p.getRecordList(ctx, accessID, secret, client.Record.Domain, host, recordType)
	if err != nil {
		return err
	}

	selected := selectEranetRecord(list.Data, selectedID)
	if selected != nil {
		if selected.Value == ip.String() {
			return nil
		}
		return p.updateRecord(ctx, accessID, secret, client.Record.Domain, host, recordType, ip.String(), ttl, selected.ID)
	}

	return p.createRecord(ctx, accessID, secret, client.Record.Domain, host, recordType, ip.String(), ttl)
}

func (p *eranetProvider) createRecord(ctx context.Context, accessID, secret, domain, host, recordType, value, ttl string) error {
	params := map[string]string{
		"Domain": domain,
		"Host":   host,
		"Type":   recordType,
		"Value":  value,
		"Ttl":    ttl,
	}
	var result eranetBaseResult
	if err := p.request(ctx, accessID, secret, http.MethodGet, "/api/Dns/AddDomainRecord", params, &result); err != nil {
		return fmt.Errorf("create record: %w", err)
	}
	if result.Error != "" {
		return fmt.Errorf("create record: %s", result.Error)
	}
	return nil
}

func (p *eranetProvider) updateRecord(ctx context.Context, accessID, secret, domain, host, recordType, value, ttl string, id int) error {
	params := map[string]string{
		"Id":     strconv.Itoa(id),
		"Domain": domain,
		"Host":   host,
		"Type":   recordType,
		"Value":  value,
		"Ttl":    ttl,
	}
	var result eranetBaseResult
	if err := p.request(ctx, accessID, secret, http.MethodGet, "/api/Dns/UpdateDomainRecord", params, &result); err != nil {
		return fmt.Errorf("update record: %w", err)
	}
	if result.Error != "" {
		return fmt.Errorf("update record: %s", result.Error)
	}
	return nil
}

func (p *eranetProvider) getRecordList(ctx context.Context, accessID, secret, domain, host, recordType string) (*eranetRecordListResp, error) {
	params := map[string]string{
		"Domain": domain,
		"Host":   host,
		"Type":   recordType,
	}
	var result eranetRecordListResp
	if err := p.request(ctx, accessID, secret, http.MethodGet, "/api/Dns/DescribeRecordIndex", params, &result); err != nil {
		return nil, fmt.Errorf("query record list: %w", err)
	}
	if result.Error != "" {
		return nil, fmt.Errorf("query record list: %s", result.Error)
	}
	return &result, nil
}

func (p *eranetProvider) request(ctx context.Context, accessID, secret, method, apiPath string, params map[string]string, out any) error {
	queryString, err := signEranetParams(accessID, secret, method, params)
	if err != nil {
		return err
	}

	endpoint := strings.TrimRight(p.baseURL, "/") + apiPath + "?" + queryString
	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("eranet http status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return err
	}
	return nil
}

func signEranetParams(accessID, secret, method string, params map[string]string) (string, error) {
	work := make(map[string]string, len(params)+4)
	for k, v := range params {
		work[k] = v
	}
	work["AccessInstanceID"] = accessID
	work["SignatureMethod"] = "HMAC-SHA1"
	work["SignatureNonce"] = fmt.Sprintf("%d", time.Now().UnixNano())
	work["Timestamp"] = time.Now().UTC().Format("2006-01-02T15:04:05Z")

	keys := make([]string, 0, len(work))
	for k := range work {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	canonical := make([]string, 0, len(keys))
	for _, k := range keys {
		canonical = append(canonical, eranetPercentEncode(k)+"="+eranetPercentEncode(work[k]))
	}
	stringToSign := method + "&" + eranetPercentEncode("/") + "&" + eranetPercentEncode(strings.Join(canonical, "&"))
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	if _, err := mac.Write([]byte(stringToSign)); err != nil {
		return "", err
	}
	work["Signature"] = base64.StdEncoding.EncodeToString(mac.Sum(nil))

	keys = append(keys, "Signature")
	sort.Strings(keys)
	final := make([]string, 0, len(keys))
	for _, k := range keys {
		final = append(final, eranetPercentEncode(k)+"="+eranetPercentEncode(work[k]))
	}
	return strings.Join(final, "&"), nil
}

func eranetPercentEncode(value string) string {
	if value == "" {
		return ""
	}
	encoded := url.QueryEscape(value)
	encoded = strings.ReplaceAll(encoded, "+", "%20")
	encoded = strings.ReplaceAll(encoded, "*", "%2A")
	encoded = strings.ReplaceAll(encoded, "%7E", "~")
	return encoded
}

func eranetCredentials(client appconfig.ClientConfig) (string, string) {
	accessID := eranetFirstNonEmpty(client.Credentials, "id", "access_id", "accessInstanceID")
	secret := eranetFirstNonEmpty(client.Credentials, "secret", "access_secret", "accessSecret")
	return accessID, secret
}

func eranetHost(record appconfig.RecordConfig) string {
	if record.SubDomain == "" {
		return "@"
	}
	return record.SubDomain
}

func selectEranetRecord(records []eranetRecord, selectedID string) *eranetRecord {
	if len(records) == 0 {
		return nil
	}
	selected := &records[0]
	if selectedID == "" {
		return selected
	}
	for i := range records {
		if strconv.Itoa(records[i].ID) == selectedID {
			return &records[i]
		}
	}
	return selected
}

func eranetFirstNonEmpty(values map[string]string, keys ...string) string {
	for _, key := range keys {
		if v := values[key]; v != "" {
			return v
		}
	}
	return ""
}

func eranetCustomParam(raw, key string) string {
	if raw == "" {
		return ""
	}
	parsed, err := url.ParseQuery(raw)
	if err != nil {
		return ""
	}
	return parsed.Get(key)
}
