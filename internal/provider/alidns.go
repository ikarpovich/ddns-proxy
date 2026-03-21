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

const alidnsEndpoint = "https://alidns.aliyuncs.com/"

type alidnsProvider struct {
	httpClient *http.Client
	endpoint   string
	now        func() time.Time
	nonce      func() string
}

func newAlidnsProvider() *alidnsProvider {
	return &alidnsProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		endpoint:   alidnsEndpoint,
		now:        time.Now,
		nonce:      defaultAlidnsNonce,
	}
}

func (p *alidnsProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	accessKeyID := strings.TrimSpace(client.Credentials["id"])
	accessKeySecret := strings.TrimSpace(client.Credentials["secret"])
	if accessKeyID == "" || accessKeySecret == "" {
		return fmt.Errorf("alidns credentials.id and credentials.secret are required")
	}

	domain := strings.TrimSpace(client.Record.Domain)
	if domain == "" {
		return fmt.Errorf("alidns record.domain is required")
	}
	rr := strings.TrimSpace(client.Record.SubDomain)
	if rr == "" {
		rr = "@"
	}

	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}

	records, err := p.describeSubDomainRecords(ctx, accessKeyID, accessKeySecret, domain, rr, recordType)
	if err != nil {
		return err
	}

	for _, record := range records {
		if !strings.EqualFold(record.Type, recordType) {
			continue
		}
		if record.Value == ip.String() {
			return nil
		}
		return p.updateDomainRecord(ctx, accessKeyID, accessKeySecret, record.RecordID, rr, recordType, ip.String())
	}

	return p.addDomainRecord(ctx, accessKeyID, accessKeySecret, domain, rr, recordType, ip.String())
}

func (p *alidnsProvider) describeSubDomainRecords(ctx context.Context, keyID, secret, domain, rr, recordType string) ([]alidnsRecord, error) {
	resp := struct {
		Code          string `json:"Code"`
		Message       string `json:"Message"`
		DomainRecords struct {
			Record []alidnsRecord `json:"Record"`
		} `json:"DomainRecords"`
	}{}

	form := url.Values{}
	form.Set("DomainName", domain)
	form.Set("RRKeyWord", rr)
	form.Set("TypeKeyWord", recordType)

	if err := p.doRPC(ctx, keyID, secret, "DescribeSubDomainRecords", form, &resp); err != nil {
		return nil, err
	}
	if resp.Code != "" {
		return nil, fmt.Errorf("alidns describe failed: %s", resp.Message)
	}
	return resp.DomainRecords.Record, nil
}

func (p *alidnsProvider) addDomainRecord(ctx context.Context, keyID, secret, domain, rr, recordType, value string) error {
	resp := struct {
		Code    string `json:"Code"`
		Message string `json:"Message"`
	}{}

	form := url.Values{}
	form.Set("DomainName", domain)
	form.Set("RR", rr)
	form.Set("Type", recordType)
	form.Set("Value", value)
	if err := p.doRPC(ctx, keyID, secret, "AddDomainRecord", form, &resp); err != nil {
		return err
	}
	if resp.Code != "" {
		return fmt.Errorf("alidns add failed: %s", resp.Message)
	}
	return nil
}

func (p *alidnsProvider) updateDomainRecord(ctx context.Context, keyID, secret, recordID, rr, recordType, value string) error {
	resp := struct {
		Code    string `json:"Code"`
		Message string `json:"Message"`
	}{}

	form := url.Values{}
	form.Set("RecordId", recordID)
	form.Set("RR", rr)
	form.Set("Type", recordType)
	form.Set("Value", value)
	if err := p.doRPC(ctx, keyID, secret, "UpdateDomainRecord", form, &resp); err != nil {
		return err
	}
	if resp.Code != "" {
		return fmt.Errorf("alidns update failed: %s", resp.Message)
	}
	return nil
}

func (p *alidnsProvider) doRPC(ctx context.Context, keyID, secret, action string, form url.Values, out any) error {
	params := url.Values{}
	params.Set("AccessKeyId", keyID)
	params.Set("Action", action)
	params.Set("Format", "JSON")
	params.Set("SignatureMethod", "HMAC-SHA1")
	params.Set("SignatureNonce", p.nonce())
	params.Set("SignatureVersion", "1.0")
	params.Set("Timestamp", p.now().UTC().Format("2006-01-02T15:04:05Z"))
	params.Set("Version", "2015-01-09")
	for k, values := range form {
		if len(values) > 0 {
			params.Set(k, values[0])
		}
	}

	params.Set("Signature", signAliyunRequest(params, secret))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, strings.NewReader(params.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	res, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()

	payload, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		return fmt.Errorf("alidns http status %d: %s", res.StatusCode, strings.TrimSpace(string(payload)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(payload, out)
}

type alidnsRecord struct {
	RecordID string `json:"RecordId"`
	RR       string `json:"RR"`
	Type     string `json:"Type"`
	Value    string `json:"Value"`
}

func signAliyunRequest(params url.Values, secret string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonical strings.Builder
	for i, k := range keys {
		if i > 0 {
			canonical.WriteByte('&')
		}
		canonical.WriteString(percentEncode(k))
		canonical.WriteByte('=')
		canonical.WriteString(percentEncode(params.Get(k)))
	}

	stringToSign := "POST&%2F&" + percentEncode(canonical.String())
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	_, _ = mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func percentEncode(v string) string {
	if v == "" {
		return ""
	}
	encoded := url.QueryEscape(v)
	encoded = strings.ReplaceAll(encoded, "+", "%20")
	encoded = strings.ReplaceAll(encoded, "*", "%2A")
	encoded = strings.ReplaceAll(encoded, "%7E", "~")
	return encoded
}

func defaultAlidnsNonce() string {
	return strconv.FormatInt(time.Now().UnixNano(), 10)
}
