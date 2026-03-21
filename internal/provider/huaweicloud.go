package provider

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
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

const huaweicloudDefaultEndpoint = "https://dns.myhuaweicloud.com"

const huaweicloudSignatureAlgorithm = "SDK-HMAC-SHA256"

type huaweicloudProvider struct {
	httpClient *http.Client
	endpoint   string
	now        func() time.Time
}

func newHuaweicloudProvider() *huaweicloudProvider {
	return &huaweicloudProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		endpoint:   huaweicloudDefaultEndpoint,
		now:        time.Now,
	}
}

func (p *huaweicloudProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	accessKeyID := huaweicloudFirstNonEmpty(
		client.Credentials["id"],
		client.Credentials["ak"],
		client.Credentials["access_key_id"],
		client.Credentials["accessKeyID"],
	)
	accessKeySecret := huaweicloudFirstNonEmpty(
		client.Credentials["secret"],
		client.Credentials["sk"],
		client.Credentials["secret_access_key"],
		client.Credentials["accessKeySecret"],
	)
	if accessKeyID == "" || accessKeySecret == "" {
		return fmt.Errorf("huaweicloud credentials.id and credentials.secret are required")
	}

	endpoint := huaweicloudFirstNonEmpty(client.Credentials["endpoint"], client.Credentials["dns_endpoint"])
	if endpoint == "" {
		region := strings.TrimSpace(client.Credentials["region"])
		if region != "" {
			endpoint = "https://dns." + region + ".myhuaweicloud.com"
		} else {
			endpoint = p.endpoint
		}
	}
	endpoint = strings.TrimRight(endpoint, "/")

	ttl := 300
	if raw := huaweicloudFirstNonEmpty(client.Credentials["ttl"], client.Credentials["TTL"]); raw != "" {
		parsed, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || parsed <= 0 {
			return fmt.Errorf("huaweicloud credentials.ttl must be a positive integer")
		}
		ttl = parsed
	}

	zoneName := strings.TrimSpace(client.Record.Domain)
	if zoneName == "" {
		return fmt.Errorf("huaweicloud record.domain is required")
	}
	recordName := huaweicloudRecordName(zoneName, strings.TrimSpace(client.Record.SubDomain))
	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}

	zone, err := p.findZone(ctx, endpoint, accessKeyID, accessKeySecret, zoneName)
	if err != nil {
		return err
	}

	recordSet, err := p.findRecordSet(ctx, endpoint, accessKeyID, accessKeySecret, zone.ID, recordName, recordType)
	if err != nil {
		return err
	}
	if recordSet != nil && len(recordSet.Records) == 1 && recordSet.Records[0] == ip.String() {
		return nil
	}
	if recordSet == nil {
		return p.createRecordSet(ctx, endpoint, accessKeyID, accessKeySecret, zone.ID, recordName, recordType, ttl, ip.String())
	}
	return p.updateRecordSet(ctx, endpoint, accessKeyID, accessKeySecret, zone.ID, recordSet.ID, recordName, recordType, ttl, ip.String())
}

type huaweicloudZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type huaweicloudZonesResponse struct {
	Zones []huaweicloudZone `json:"zones"`
}

type huaweicloudRecordSet struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	Records []string `json:"records"`
}

type huaweicloudRecordSetsResponse struct {
	RecordSets []huaweicloudRecordSet `json:"recordsets"`
}

func (p *huaweicloudProvider) findZone(ctx context.Context, endpoint, ak, sk, zoneName string) (*huaweicloudZone, error) {
	resp := huaweicloudZonesResponse{}
	query := url.Values{}
	query.Set("type", "public")
	query.Set("name", zoneName)
	query.Set("limit", "50")
	query.Set("offset", "0")
	query.Set("status", "ACTIVE")
	if err := p.doRequest(ctx, endpoint, ak, sk, http.MethodGet, "/v2/zones", query, nil, &resp); err != nil {
		return nil, err
	}
	for _, zone := range resp.Zones {
		if strings.EqualFold(strings.TrimSpace(zone.Name), zoneName) {
			z := zone
			return &z, nil
		}
	}
	return nil, fmt.Errorf("huaweicloud zone not found for %s", zoneName)
}

func (p *huaweicloudProvider) findRecordSet(ctx context.Context, endpoint, ak, sk, zoneID, recordName, recordType string) (*huaweicloudRecordSet, error) {
	resp := huaweicloudRecordSetsResponse{}
	query := url.Values{}
	query.Set("search_mode", "equal")
	query.Set("name", recordName)
	query.Set("type", recordType)
	query.Set("limit", "50")
	query.Set("offset", "0")
	if err := p.doRequest(ctx, endpoint, ak, sk, http.MethodGet, "/v2/zones/"+zoneID+"/recordsets", query, nil, &resp); err != nil {
		return nil, err
	}
	for _, rs := range resp.RecordSets {
		if strings.EqualFold(strings.TrimSpace(rs.Name), recordName) && strings.EqualFold(strings.TrimSpace(rs.Type), recordType) {
			r := rs
			return &r, nil
		}
	}
	return nil, nil
}

func (p *huaweicloudProvider) createRecordSet(ctx context.Context, endpoint, ak, sk, zoneID, name, recordType string, ttl int, ip string) error {
	body := map[string]any{
		"name":    name,
		"type":    recordType,
		"ttl":     ttl,
		"records": []string{ip},
	}
	return p.doRequest(ctx, endpoint, ak, sk, http.MethodPost, "/v2/zones/"+zoneID+"/recordsets", nil, body, nil)
}

func (p *huaweicloudProvider) updateRecordSet(ctx context.Context, endpoint, ak, sk, zoneID, recordSetID, name, recordType string, ttl int, ip string) error {
	body := map[string]any{
		"name":    name,
		"type":    recordType,
		"ttl":     ttl,
		"records": []string{ip},
	}
	return p.doRequest(ctx, endpoint, ak, sk, http.MethodPut, "/v2.1/zones/"+zoneID+"/recordsets/"+recordSetID, nil, body, nil)
}

func (p *huaweicloudProvider) doRequest(ctx context.Context, endpoint, ak, sk, method, path string, query url.Values, body any, out any) error {
	var payload []byte
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = encoded
	}

	reqURL := strings.TrimRight(endpoint, "/") + path
	if len(query) > 0 {
		reqURL += "?" + huaweicloudCanonicalQuery(query)
	}

	req, err := http.NewRequestWithContext(ctx, method, reqURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	parsed, err := url.Parse(endpoint)
	if err == nil {
		req.Host = parsed.Host
	}
	req.Header.Set("Host", req.Host)
	req.Header.Set("X-Sdk-Date", p.now().UTC().Format("20060102T150405Z"))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	p.signRequest(req, ak, sk, payload)

	res, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		return fmt.Errorf("huaweicloud http status %d: %s", res.StatusCode, strings.TrimSpace(string(data)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

func (p *huaweicloudProvider) signRequest(req *http.Request, ak, sk string, payload []byte) {
	signedHeaders := []string{"host", "x-sdk-date"}
	if req.Header.Get("Content-Type") != "" {
		signedHeaders = append([]string{"content-type"}, signedHeaders...)
	}
	sort.Strings(signedHeaders)

	canonicalHeaders := make([]string, 0, len(signedHeaders))
	for _, header := range signedHeaders {
		value := req.Header.Get(http.CanonicalHeaderKey(header))
		if strings.EqualFold(header, "host") {
			value = req.Host
		}
		canonicalHeaders = append(canonicalHeaders, header+":"+strings.TrimSpace(value))
	}

	canonicalRequest := strings.Join([]string{
		req.Method,
		huaweicloudCanonicalURI(req.URL.Path),
		huaweicloudCanonicalQuery(req.URL.Query()),
		strings.Join(canonicalHeaders, "\n") + "\n",
		strings.Join(signedHeaders, ";"),
		huaweicloudHexSHA256(payload),
	}, "\n")

	timestamp := req.Header.Get("X-Sdk-Date")
	stringToSign := strings.Join([]string{
		huaweicloudSignatureAlgorithm,
		timestamp,
		huaweicloudHexSHA256([]byte(canonicalRequest)),
	}, "\n")
	mac := hmac.New(sha256.New, []byte(sk))
	_, _ = mac.Write([]byte(stringToSign))
	signature := hex.EncodeToString(mac.Sum(nil))

	req.Header.Set("Authorization", fmt.Sprintf("%s Access=%s, SignedHeaders=%s, Signature=%s", huaweicloudSignatureAlgorithm, ak, strings.Join(signedHeaders, ";"), signature))
}

func huaweicloudCanonicalURI(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = huaweicloudEscape(part)
	}
	return strings.Join(parts, "/")
}

func huaweicloudCanonicalQuery(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(values))
	for _, key := range keys {
		vals := append([]string(nil), values[key]...)
		sort.Strings(vals)
		for _, value := range vals {
			parts = append(parts, huaweicloudEscape(key)+"="+huaweicloudEscape(value))
		}
	}
	return strings.Join(parts, "&")
}

func huaweicloudHexSHA256(payload []byte) string {
	h := sha256.New()
	_, _ = h.Write(payload)
	return hex.EncodeToString(h.Sum(nil))
}

func huaweicloudEscape(v string) string {
	if v == "" {
		return ""
	}
	encoded := url.QueryEscape(v)
	encoded = strings.ReplaceAll(encoded, "+", "%20")
	encoded = strings.ReplaceAll(encoded, "*", "%2A")
	encoded = strings.ReplaceAll(encoded, "%7E", "~")
	return encoded
}

func huaweicloudFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func huaweicloudRecordName(zoneName, subDomain string) string {
	if subDomain == "" {
		return zoneName + "."
	}
	return subDomain + "." + zoneName + "."
}
