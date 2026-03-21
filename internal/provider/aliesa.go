package provider

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

const (
	aliesaDefaultEndpoint = "https://esa.cn-hangzhou.aliyuncs.com/"
	aliesaAPIVersion      = "2024-09-10"
)

type aliesaProvider struct {
	httpClient *http.Client
	endpoint   string
	apiVersion string
	now        func() time.Time
	nonce      func() string
}

type aliesaSite struct {
	SiteId     int64  `json:"SiteId"`
	SiteName   string `json:"SiteName"`
	AccessType string `json:"AccessType"`
}

type aliesaRecord struct {
	RecordId   int64  `json:"RecordId"`
	RecordName string `json:"RecordName"`
	Data       struct {
		Value string `json:"Value"`
	} `json:"Data"`
}

type aliesaSiteResponse struct {
	TotalCount int          `json:"TotalCount"`
	Sites      []aliesaSite `json:"Sites"`
}

type aliesaRecordResponse struct {
	TotalCount int            `json:"TotalCount"`
	Records    []aliesaRecord `json:"Records"`
}

type aliesaMutationResponse struct {
	OriginPoolId int64  `json:"Id"`
	RecordID     int64  `json:"RecordId"`
	RequestID    string `json:"RequestId"`
}

func newAliesaProvider() *aliesaProvider {
	return &aliesaProvider{
		httpClient: &http.Client{},
		endpoint:   aliesaDefaultEndpoint,
		apiVersion: aliesaAPIVersion,
		now:        time.Now,
		nonce: func() string {
			return strconv.FormatInt(time.Now().UnixNano(), 10)
		},
	}
}

func (p *aliesaProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	if !ip.IsValid() {
		return fmt.Errorf("aliesa: invalid ip")
	}

	accessKeyID := firstStringCredential(client.Credentials, "id", "access_key_id", "accessKeyId")
	accessKeySecret := firstStringCredential(client.Credentials, "secret", "access_key_secret", "accessKeySecret")
	if accessKeyID == "" || accessKeySecret == "" {
		return fmt.Errorf("aliesa credentials.id and credentials.secret are required")
	}

	recordName := client.Record.Domain
	if sub := strings.TrimSpace(client.Record.SubDomain); sub != "" {
		recordName = sub + "." + recordName
	}

	customParams := parseQueryValues(client.Record.CustomParams)
	ttl := firstValue(customParams, "Ttl", "ttl")
	if ttl == "" {
		ttl = "600"
	}

	siteID, hasSiteID := parseIntFirst(customParams, "SiteId", "site_id", "siteId")
	if !hasSiteID {
		site, err := p.lookupSite(ctx, accessKeyID, accessKeySecret, client.Record.Domain)
		if err != nil {
			return err
		}
		siteID = site.SiteId
	}

	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}

	record, found, err := p.lookupRecord(ctx, accessKeyID, accessKeySecret, siteID, recordName, recordType, customParams)
	if err != nil {
		return err
	}
	if found && record.Data.Value == ip.String() {
		return nil
	}
	if found {
		return p.updateRecord(ctx, accessKeyID, accessKeySecret, siteID, record.RecordId, recordName, recordType, ip.String(), ttl, customParams)
	}
	return p.createRecord(ctx, accessKeyID, accessKeySecret, siteID, recordName, recordType, ip.String(), ttl, customParams)
}

func (p *aliesaProvider) lookupSite(ctx context.Context, accessKeyID, accessKeySecret, siteName string) (aliesaSite, error) {
	var resp aliesaSiteResponse
	params := url.Values{}
	params.Set("Action", "ListSites")
	params.Set("SiteName", siteName)
	if err := p.request(ctx, http.MethodGet, accessKeyID, accessKeySecret, params, &resp); err != nil {
		return aliesaSite{}, err
	}
	if len(resp.Sites) == 0 {
		return aliesaSite{}, fmt.Errorf("aliesa site not found for %s", siteName)
	}
	return resp.Sites[0], nil
}

func (p *aliesaProvider) lookupRecord(ctx context.Context, accessKeyID, accessKeySecret string, siteID int64, recordName, recordType string, customParams url.Values) (aliesaRecord, bool, error) {
	var resp aliesaRecordResponse
	params := url.Values{}
	params.Set("Action", "ListRecords")
	params.Set("SiteId", strconv.FormatInt(siteID, 10))
	params.Set("RecordName", recordName)
	params.Set("Type", recordType)
	if err := p.request(ctx, http.MethodGet, accessKeyID, accessKeySecret, params, &resp); err != nil {
		return aliesaRecord{}, false, err
	}
	if len(resp.Records) == 0 {
		return aliesaRecord{}, false, nil
	}

	if recordID := firstValue(customParams, "RecordId", "record_id", "recordId"); recordID != "" {
		for _, record := range resp.Records {
			if strconv.FormatInt(record.RecordId, 10) == recordID {
				return record, true, nil
			}
		}
		return aliesaRecord{}, false, nil
	}

	return resp.Records[0], true, nil
}

func (p *aliesaProvider) createRecord(ctx context.Context, accessKeyID, accessKeySecret string, siteID int64, recordName, recordType, ipAddr, ttl string, customParams url.Values) error {
	params := cloneValues(customParams)
	params.Set("Action", "CreateRecord")
	params.Set("SiteId", strconv.FormatInt(siteID, 10))
	params.Set("RecordName", recordName)
	params.Set("Type", recordType)
	params.Set("Data", `{"Value":"`+ipAddr+`"}`)
	params.Set("Ttl", ttl)
	if params.Has("Proxied") && !params.Has("BizName") {
		params.Set("BizName", "web")
	}

	var resp aliesaMutationResponse
	if err := p.request(ctx, http.MethodPost, accessKeyID, accessKeySecret, params, &resp); err != nil {
		return err
	}
	if resp.RecordID == 0 {
		return fmt.Errorf("aliesa create record returned empty record id")
	}
	return nil
}

func (p *aliesaProvider) updateRecord(ctx context.Context, accessKeyID, accessKeySecret string, siteID, recordID int64, recordName, recordType, ipAddr, ttl string, customParams url.Values) error {
	params := cloneValues(customParams)
	params.Set("Action", "UpdateRecord")
	params.Set("SiteId", strconv.FormatInt(siteID, 10))
	params.Set("RecordId", strconv.FormatInt(recordID, 10))
	params.Set("RecordName", recordName)
	params.Set("Type", recordType)
	params.Set("Data", `{"Value":"`+ipAddr+`"}`)
	params.Set("Ttl", ttl)
	if params.Has("Proxied") && !params.Has("BizName") {
		params.Set("BizName", "web")
	}

	var resp aliesaMutationResponse
	return p.request(ctx, http.MethodPost, accessKeyID, accessKeySecret, params, &resp)
}

func (p *aliesaProvider) request(ctx context.Context, method, accessKeyID, accessKeySecret string, params url.Values, out any) error {
	params = cloneValues(params)
	aliyunSign(params, method, accessKeyID, accessKeySecret, p.apiVersion, p.now(), p.nonce())

	req, err := http.NewRequestWithContext(ctx, method, p.endpoint, bytes.NewReader(nil))
	if err != nil {
		return err
	}
	req.URL.RawQuery = params.Encode()

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("aliesa http status %d", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func aliyunSign(params url.Values, method, accessKeyID, accessKeySecret, apiVersion string, now time.Time, nonce string) {
	params.Set("SignatureMethod", "HMAC-SHA1")
	params.Set("SignatureNonce", nonce)
	params.Set("AccessKeyId", accessKeyID)
	params.Set("SignatureVersion", "1.0")
	params.Set("Timestamp", now.UTC().Format("2006-01-02T15:04:05Z"))
	params.Set("Format", "JSON")
	params.Set("Version", apiVersion)
	params.Set("Signature", aliyunSignature(method, accessKeySecret, params))
}

func aliyunSignature(method, accessKeySecret string, params url.Values) string {
	key := []byte(accessKeySecret + "&")
	h := hmac.New(sha1.New, key)
	aliyunWriteCanonicalRequest(h, method, params)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func aliyunWriteCanonicalRequest(w hash.Hash, method string, params url.Values) {
	canonical := aliyunCanonicalQuery(params)
	_, _ = w.Write([]byte(method + "&" + aliyunPercentEncode("/") + "&" + aliyunPercentEncode(canonical)))
}

func aliyunCanonicalQuery(params url.Values) string {
	keys := make([]string, 0, len(params))
	for key := range params {
		if key == "Signature" {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)

	pairs := make([]string, 0, len(keys))
	for _, key := range keys {
		values := append([]string(nil), params[key]...)
		sort.Strings(values)
		for _, value := range values {
			pairs = append(pairs, aliyunPercentEncode(key)+"="+aliyunPercentEncode(value))
		}
	}
	return strings.Join(pairs, "&")
}

func aliyunPercentEncode(value string) string {
	if value == "" {
		return ""
	}
	encoded := url.QueryEscape(value)
	encoded = strings.ReplaceAll(encoded, "+", "%20")
	encoded = strings.ReplaceAll(encoded, "*", "%2A")
	encoded = strings.ReplaceAll(encoded, "%7E", "~")
	return encoded
}

func parseQueryValues(raw string) url.Values {
	if raw == "" {
		return url.Values{}
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return url.Values{}
	}
	return values
}

func firstStringCredential(values map[string]string, keys ...string) string {
	for _, key := range keys {
		if v := strings.TrimSpace(values[key]); v != "" {
			return v
		}
	}
	return ""
}

func cloneValues(src url.Values) url.Values {
	if src == nil {
		return url.Values{}
	}
	dst := make(url.Values, len(src))
	for key, values := range src {
		dst[key] = append([]string(nil), values...)
	}
	return dst
}

func firstValue(values url.Values, keys ...string) string {
	for _, key := range keys {
		if v := values.Get(key); v != "" {
			return v
		}
	}
	return ""
}

func parseIntFirst(values url.Values, keys ...string) (int64, bool) {
	for _, key := range keys {
		v := values.Get(key)
		if v == "" {
			continue
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err == nil && n != 0 {
			return n, true
		}
	}
	return 0, false
}
