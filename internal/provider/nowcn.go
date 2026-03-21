package provider

import (
	"bytes"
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

const nowcnAPIBaseURL = "https://api.now.cn"

type nowcnProvider struct {
	httpClient *http.Client
	baseURL    string
}

type nowcnRecord struct {
	ID     int    `json:"id"`
	Domain string `json:"Domain"`
	Host   string `json:"Host"`
	Type   string `json:"Type"`
	Value  string `json:"Value"`
	State  int    `json:"State"`
}

type nowcnRecordListResp struct {
	RequestID string        `json:"RequestId"`
	ID        int           `json:"Id"`
	Error     string        `json:"error"`
	Data      []nowcnRecord `json:"Data"`
}

type nowcnBaseResult struct {
	RequestID string `json:"RequestId"`
	ID        int    `json:"Id"`
	Error     string `json:"error"`
}

func newNowcnProvider() *nowcnProvider {
	return &nowcnProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		baseURL:    nowcnAPIBaseURL,
	}
}

func (p *nowcnProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	accessID, secret, err := nowcnCredentials(client.Credentials)
	if err != nil {
		return err
	}

	ttl := nowcnFirstNonEmpty(client.Credentials["ttl"], client.Credentials["TTL"])
	if ttl == "" {
		ttl = "600"
	}
	if _, err := strconv.Atoi(ttl); err != nil {
		return fmt.Errorf("nowcn credentials.ttl must be a positive integer")
	}

	recordType := nowcnRecordTypeForIP(ip)
	host := strings.TrimSpace(client.Record.SubDomain)
	if host == "" {
		host = "@"
	}

	selectedID := nowcnCustomParam(client.Record.CustomParams, "Id")
	if selectedID == "" {
		selectedID = nowcnCustomParam(client.Record.CustomParams, "id")
	}

	list, err := p.getRecordList(ctx, accessID, secret, client.Record.Domain, host, recordType)
	if err != nil {
		return err
	}

	selected := nowcnSelectRecord(list.Data, selectedID)
	if selected != nil {
		if selected.Value == ip.String() {
			return nil
		}
		return p.updateRecord(ctx, accessID, secret, client.Record.Domain, host, recordType, ip.String(), ttl, selected.ID)
	}

	return p.createRecord(ctx, accessID, secret, client.Record.Domain, host, recordType, ip.String(), ttl)
}

func (p *nowcnProvider) createRecord(ctx context.Context, accessID, secret, domain, host, recordType, value, ttl string) error {
	params := map[string]string{
		"Domain": domain,
		"Host":   host,
		"Type":   recordType,
		"Value":  value,
		"Ttl":    ttl,
	}
	var result nowcnBaseResult
	if err := p.do(ctx, accessID, secret, http.MethodGet, "/api/Dns/AddDomainRecord", params, &result); err != nil {
		return fmt.Errorf("create record: %w", err)
	}
	if result.Error != "" {
		return fmt.Errorf("create record: %s", result.Error)
	}
	return nil
}

func (p *nowcnProvider) updateRecord(ctx context.Context, accessID, secret, domain, host, recordType, value, ttl string, id int) error {
	params := map[string]string{
		"Id":     strconv.Itoa(id),
		"Domain": domain,
		"Host":   host,
		"Type":   recordType,
		"Value":  value,
		"Ttl":    ttl,
	}
	var result nowcnBaseResult
	if err := p.do(ctx, accessID, secret, http.MethodGet, "/api/Dns/UpdateDomainRecord", params, &result); err != nil {
		return fmt.Errorf("update record: %w", err)
	}
	if result.Error != "" {
		return fmt.Errorf("update record: %s", result.Error)
	}
	return nil
}

func (p *nowcnProvider) getRecordList(ctx context.Context, accessID, secret, domain, host, recordType string) (*nowcnRecordListResp, error) {
	params := map[string]string{
		"Domain": domain,
		"Host":   host,
		"Type":   recordType,
	}
	var result nowcnRecordListResp
	if err := p.do(ctx, accessID, secret, http.MethodGet, "/api/Dns/DescribeRecordIndex", params, &result); err != nil {
		return nil, fmt.Errorf("query record list: %w", err)
	}
	if result.Error != "" {
		return nil, fmt.Errorf("query record list: %s", result.Error)
	}
	return &result, nil
}

func (p *nowcnProvider) do(ctx context.Context, accessID, secret, method, apiPath string, params map[string]string, out any) error {
	queryString, err := nowcnSignParams(accessID, secret, method, params)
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
		return fmt.Errorf("nowcn http status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out == nil {
		return nil
	}
	return jsonUnmarshal(body, out)
}

func nowcnSignParams(accessID, secret, method string, params map[string]string) (string, error) {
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
		canonical = append(canonical, nowcnPercentEncode(k)+"="+nowcnPercentEncode(work[k]))
	}
	stringToSign := method + "&" + nowcnPercentEncode("/") + "&" + nowcnPercentEncode(strings.Join(canonical, "&"))

	mac := hmac.New(sha1.New, []byte(secret+"&"))
	if _, err := mac.Write([]byte(stringToSign)); err != nil {
		return "", err
	}
	work["Signature"] = base64.StdEncoding.EncodeToString(mac.Sum(nil))

	keys = append(keys, "Signature")
	sort.Strings(keys)
	final := make([]string, 0, len(keys))
	for _, k := range keys {
		final = append(final, nowcnPercentEncode(k)+"="+nowcnPercentEncode(work[k]))
	}
	return strings.Join(final, "&"), nil
}

func nowcnPercentEncode(value string) string {
	if value == "" {
		return ""
	}
	encoded := url.QueryEscape(value)
	encoded = strings.ReplaceAll(encoded, "+", "%20")
	encoded = strings.ReplaceAll(encoded, "*", "%2A")
	encoded = strings.ReplaceAll(encoded, "%7E", "~")
	return encoded
}

func nowcnCredentials(values map[string]string) (string, string, error) {
	accessID := nowcnFirstNonEmpty(values["id"], values["access_id"], values["accessId"], values["token_id"], values["tokenId"])
	secret := nowcnFirstNonEmpty(values["secret"], values["access_secret"], values["accessSecret"], values["token_secret"], values["tokenSecret"])
	if accessID == "" || secret == "" {
		return "", "", fmt.Errorf("nowcn credentials.id and credentials.secret are required")
	}
	return accessID, secret, nil
}

func nowcnRecordTypeForIP(ip netip.Addr) string {
	if ip.Is6() {
		return "AAAA"
	}
	return "A"
}

func nowcnCustomParam(customParams, key string) string {
	if strings.TrimSpace(customParams) == "" {
		return ""
	}
	vals, err := url.ParseQuery(customParams)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(vals.Get(key))
}

func nowcnSelectRecord(records []nowcnRecord, selectedID string) *nowcnRecord {
	if len(records) == 0 {
		return nil
	}
	selected := &records[0]
	if selectedID == "" {
		return selected
	}
	for i := range records {
		if strconv.Itoa(records[i].ID) == selectedID {
			selected = &records[i]
			break
		}
	}
	return selected
}

func nowcnFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func jsonUnmarshal(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(out)
}
