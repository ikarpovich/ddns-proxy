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

const trafficrouteBaseURL = "https://open.volcengineapi.com"
const trafficrouteVersion = "2018-08-01"
const trafficrouteRegion = "cn-north-1"
const trafficrouteService = "DNS"

type trafficrouteProvider struct {
	httpClient *http.Client
	baseURL    string
	version    string
	region     string
	service    string
	now        func() time.Time
}

type trafficrouteZone struct {
	ZID         int    `json:"ZID"`
	ZoneName    string `json:"ZoneName"`
	RecordCount int    `json:"RecordCount"`
}

type trafficrouteRecord struct {
	ZID      int    `json:"ZID"`
	RecordID string `json:"RecordID"`
	Host     string `json:"Host"`
	Type     string `json:"Type"`
	Value    string `json:"Value"`
	TTL      int    `json:"TTL"`
	Line     string `json:"Line"`
}

type trafficrouteResponse struct {
	ResponseMetadata struct {
		RequestID string `json:"RequestId"`
		Action    string `json:"Action"`
		Version   string `json:"Version"`
		Service   string `json:"Service"`
		Region    string `json:"Region"`
		Error     struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		} `json:"Error"`
	} `json:"ResponseMetadata"`
	Result struct {
		Zones      []trafficrouteZone   `json:"Zones,omitempty"`
		Records    []trafficrouteRecord `json:"Records,omitempty"`
		Total      int                  `json:"Total,omitempty"`
		TotalCount int                  `json:"TotalCount,omitempty"`
		RecordID   string               `json:"RecordID,omitempty"`
		Status     bool                 `json:"Status,omitempty"`
	} `json:"Result"`
}

func newTrafficrouteProvider() *trafficrouteProvider {
	return &trafficrouteProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		baseURL:    trafficrouteBaseURL,
		version:    trafficrouteVersion,
		region:     trafficrouteRegion,
		service:    trafficrouteService,
		now:        time.Now,
	}
}

func (p *trafficrouteProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	accessID, secret, err := trafficrouteCredentials(client.Credentials)
	if err != nil {
		return err
	}

	domain := strings.TrimSpace(client.Record.Domain)
	if domain == "" {
		return fmt.Errorf("trafficroute record.domain is required")
	}

	ttl := trafficrouteFirstNonEmpty(client.Credentials["ttl"], client.Credentials["TTL"])
	if ttl == "" {
		ttl = "600"
	}
	if _, err := strconv.Atoi(ttl); err != nil {
		return fmt.Errorf("trafficroute credentials.ttl must be a positive integer")
	}

	recordType := trafficrouteRecordTypeForIP(ip)
	host := strings.TrimSpace(client.Record.SubDomain)
	if host == "" {
		host = "@"
	}

	recordID := trafficrouteRecordID(client.Record.CustomParams)

	zone, err := p.listZone(ctx, accessID, secret, domain)
	if err != nil {
		return err
	}

	records, err := p.listRecords(ctx, accessID, secret, zone.ZID, host, recordType)
	if err != nil {
		return err
	}

	selected := trafficrouteSelectRecord(records, host, recordType, recordID)
	if selected != nil {
		if selected.Value == ip.String() {
			return nil
		}
		return p.updateRecord(ctx, accessID, secret, zone.ZID, selected.RecordID, host, recordType, ip.String(), ttl)
	}

	return p.createRecord(ctx, accessID, secret, zone.ZID, host, recordType, ip.String(), ttl)
}

func (p *trafficrouteProvider) listZone(ctx context.Context, accessID, secret, domain string) (*trafficrouteZone, error) {
	var resp trafficrouteResponse
	if err := p.do(ctx, accessID, secret, http.MethodGet, "ListZones", map[string][]string{"Key": []string{domain}}, nil, &resp); err != nil {
		return nil, fmt.Errorf("query zones: %w", err)
	}
	if resp.ResponseMetadata.Error.Code != "" {
		return nil, fmt.Errorf("query zones: %s", resp.ResponseMetadata.Error.Message)
	}
	for i := range resp.Result.Zones {
		if resp.Result.Zones[i].ZoneName == domain {
			return &resp.Result.Zones[i], nil
		}
	}
	return nil, fmt.Errorf("trafficroute zone not found for %s", domain)
}

func (p *trafficrouteProvider) listRecords(ctx context.Context, accessID, secret string, zid int, host, recordType string) ([]trafficrouteRecord, error) {
	query := map[string][]string{
		"ZID":        {strconv.Itoa(zid)},
		"Type":       {recordType},
		"Host":       {host},
		"SearchMode": {"exact"},
		"PageNumber": {"1"},
		"PageSize":   {"500"},
	}
	var resp trafficrouteResponse
	if err := p.do(ctx, accessID, secret, http.MethodGet, "ListRecords", query, nil, &resp); err != nil {
		return nil, fmt.Errorf("query records: %w", err)
	}
	if resp.ResponseMetadata.Error.Code != "" {
		return nil, fmt.Errorf("query records: %s", resp.ResponseMetadata.Error.Message)
	}
	return resp.Result.Records, nil
}

func (p *trafficrouteProvider) createRecord(ctx context.Context, accessID, secret string, zid int, host, recordType, value, ttl string) error {
	body := trafficrouteRecord{
		ZID:   zid,
		Host:  host,
		Type:  recordType,
		Value: value,
		TTL:   trafficrouteParseTTL(ttl),
		Line:  "default",
	}
	var resp trafficrouteResponse
	if err := p.do(ctx, accessID, secret, http.MethodPost, "CreateRecord", nil, body, &resp); err != nil {
		return fmt.Errorf("create record: %w", err)
	}
	if resp.ResponseMetadata.Error.Code != "" {
		return fmt.Errorf("create record: %s", resp.ResponseMetadata.Error.Message)
	}
	if !resp.Result.Status && resp.Result.RecordID == "" {
		return fmt.Errorf("create record failed")
	}
	return nil
}

func (p *trafficrouteProvider) updateRecord(ctx context.Context, accessID, secret string, zid int, recordID, host, recordType, value, ttl string) error {
	body := trafficrouteRecord{
		ZID:      zid,
		RecordID: recordID,
		Host:     host,
		Type:     recordType,
		Value:    value,
		TTL:      trafficrouteParseTTL(ttl),
		Line:     "default",
	}
	var resp trafficrouteResponse
	if err := p.do(ctx, accessID, secret, http.MethodPost, "UpdateRecord", nil, body, &resp); err != nil {
		return fmt.Errorf("update record: %w", err)
	}
	if resp.ResponseMetadata.Error.Code != "" {
		return fmt.Errorf("update record: %s", resp.ResponseMetadata.Error.Message)
	}
	if !resp.Result.Status && resp.Result.RecordID == "" {
		return fmt.Errorf("update record failed")
	}
	return nil
}

func (p *trafficrouteProvider) do(ctx context.Context, accessID, secret, method, action string, query map[string][]string, payload any, out any) error {
	var body []byte
	var err error
	if payload != nil {
		body, err = json.Marshal(payload)
		if err != nil {
			return err
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(p.baseURL, "/")+"/", bytes.NewReader(body))
	if err != nil {
		return err
	}

	urlValues := req.URL.Query()
	for k, v := range query {
		urlValues[k] = append([]string(nil), v...)
	}
	urlValues.Set("Action", action)
	urlValues.Set("Version", p.version)
	req.URL.RawQuery = urlValues.Encode()

	if err := p.sign(req, accessID, secret, body); err != nil {
		return err
	}

	res, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		if len(data) > 0 {
			return fmt.Errorf("trafficroute http status %d: %s", res.StatusCode, strings.TrimSpace(string(data)))
		}
		return fmt.Errorf("trafficroute http status %d", res.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

func (p *trafficrouteProvider) sign(req *http.Request, accessID, secret string, body []byte) error {
	now := p.now().UTC()
	xDate := now.Format("20060102T150405Z")
	shortDate := xDate[:8]
	bodyHash := trafficrouteHexSHA256(body)

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Date", xDate)
	req.Header.Set("X-Content-Sha256", bodyHash)

	signedHeaders := []string{"content-type", "host", "x-content-sha256", "x-date"}
	sort.Strings(signedHeaders)
	canonicalHeaders := []string{
		"content-type:application/json",
		"host:" + req.URL.Host,
		"x-content-sha256:" + bodyHash,
		"x-date:" + xDate,
	}
	canonicalRequest := strings.Join([]string{
		req.Method,
		"/",
		req.URL.RawQuery,
		strings.Join(canonicalHeaders, "\n"),
		"",
		strings.Join(signedHeaders, ";"),
		bodyHash,
	}, "\n")
	credentialScope := strings.Join([]string{shortDate, p.region, p.service, "request"}, "/")
	stringToSign := strings.Join([]string{
		"HMAC-SHA256",
		xDate,
		credentialScope,
		trafficrouteHexSHA256([]byte(canonicalRequest)),
	}, "\n")

	kDate := trafficrouteHMACSHA256([]byte(secret), shortDate)
	kRegion := trafficrouteHMACSHA256(kDate, p.region)
	kService := trafficrouteHMACSHA256(kRegion, p.service)
	kSigning := trafficrouteHMACSHA256(kService, "request")
	signature := hex.EncodeToString(trafficrouteHMACSHA256(kSigning, stringToSign))
	req.Header.Set("Authorization", fmt.Sprintf(
		"HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessID,
		credentialScope,
		strings.Join(signedHeaders, ";"),
		signature,
	))
	return nil
}

func trafficrouteCredentials(values map[string]string) (string, string, error) {
	accessID := trafficrouteFirstNonEmpty(
		values["id"],
		values["access_key"],
		values["accessKey"],
		values["access_key_id"],
		values["accessKeyId"],
		values["ak"],
	)
	secret := trafficrouteFirstNonEmpty(
		values["secret"],
		values["secret_key"],
		values["secretKey"],
		values["secret_access_key"],
		values["secretAccessKey"],
		values["sk"],
	)
	if accessID == "" || secret == "" {
		return "", "", fmt.Errorf("trafficroute credentials.id and credentials.secret are required")
	}
	return accessID, secret, nil
}

func trafficrouteSelectRecord(records []trafficrouteRecord, host, recordType, recordID string) *trafficrouteRecord {
	if len(records) == 0 {
		return nil
	}
	if recordID != "" {
		for i := range records {
			if records[i].RecordID == recordID {
				return &records[i]
			}
		}
		return nil
	}
	for i := range records {
		if records[i].Host == host && records[i].Type == recordType {
			return &records[i]
		}
	}
	return nil
}

func trafficrouteRecordTypeForIP(ip netip.Addr) string {
	if ip.Is6() {
		return "AAAA"
	}
	return "A"
}

func trafficrouteRecordID(customParams string) string {
	if strings.TrimSpace(customParams) == "" {
		return ""
	}
	vals, err := url.ParseQuery(customParams)
	if err != nil {
		return ""
	}
	return trafficrouteFirstNonEmpty(
		strings.TrimSpace(vals.Get("RecordID")),
		strings.TrimSpace(vals.Get("record_id")),
		strings.TrimSpace(vals.Get("recordId")),
		strings.TrimSpace(vals.Get("id")),
	)
}

func trafficrouteParseTTL(value string) int {
	ttl, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || ttl <= 0 {
		return 600
	}
	return ttl
}

func trafficrouteHexSHA256(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func trafficrouteHMACSHA256(key []byte, content string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(content))
	return mac.Sum(nil)
}

func trafficrouteFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
