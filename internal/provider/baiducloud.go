package provider

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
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

const baiducloudBaseURL = "https://bcd.baidubce.com"

type baiducloudProvider struct {
	httpClient *http.Client
	baseURL    string
	defaultTTL int
}

func newBaiducloudProvider() *baiducloudProvider {
	return &baiducloudProvider{
		httpClient: &http.Client{},
		baseURL:    baiducloudBaseURL,
		defaultTTL: 300,
	}
}

type baiduRecord struct {
	RecordID uint   `json:"recordId"`
	Domain   string `json:"domain"`
	View     string `json:"view"`
	RdType   string `json:"rdtype"`
	TTL      int    `json:"ttl"`
	Rdata    string `json:"rdata"`
	ZoneName string `json:"zoneName"`
	Status   string `json:"status"`
}

type baiduRecordsResponse struct {
	TotalCount int           `json:"totalCount"`
	Result     []baiduRecord `json:"result"`
}

type baiduListRequest struct {
	Domain   string `json:"domain"`
	PageNum  int    `json:"pageNum"`
	PageSize int    `json:"pageSize"`
}

type baiduModifyRequest struct {
	RecordID uint   `json:"recordId"`
	Domain   string `json:"domain"`
	View     string `json:"view"`
	RdType   string `json:"rdType"`
	TTL      int    `json:"ttl"`
	Rdata    string `json:"rdata"`
	ZoneName string `json:"zoneName"`
}

type baiduCreateRequest struct {
	Domain   string `json:"domain"`
	RdType   string `json:"rdType"`
	TTL      int    `json:"ttl"`
	Rdata    string `json:"rdata"`
	ZoneName string `json:"zoneName"`
}

func (p *baiducloudProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	accessKeyID := strings.TrimSpace(client.Credentials["id"])
	accessSecret := strings.TrimSpace(client.Credentials["secret"])
	if accessKeyID == "" || accessSecret == "" {
		return fmt.Errorf("baiducloud credentials.id and credentials.secret are required")
	}

	ttl := p.defaultTTL
	if raw := strings.TrimSpace(client.Credentials["ttl"]); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			return fmt.Errorf("baiducloud credentials.ttl must be a positive integer")
		}
		ttl = parsed
	}

	zoneName := strings.TrimSpace(client.Record.Domain)
	if zoneName == "" {
		return fmt.Errorf("baiducloud record.domain is required")
	}
	subDomain := strings.TrimSpace(client.Record.SubDomain)
	if subDomain == "" {
		subDomain = "@"
	}
	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}

	records, err := p.listRecords(ctx, accessKeyID, accessSecret, zoneName)
	if err != nil {
		return err
	}

	for _, record := range records.Result {
		if record.Domain != subDomain {
			continue
		}
		if record.Rdata == ip.String() && strings.EqualFold(record.RdType, recordType) {
			return nil
		}
		return p.editRecord(ctx, accessKeyID, accessSecret, zoneName, subDomain, record, recordType, ttl, ip.String())
	}

	return p.createRecord(ctx, accessKeyID, accessSecret, zoneName, subDomain, recordType, ttl, ip.String())
}

func (p *baiducloudProvider) listRecords(ctx context.Context, accessKeyID, accessSecret, zoneName string) (baiduRecordsResponse, error) {
	var out baiduRecordsResponse
	body := baiduListRequest{Domain: zoneName, PageNum: 1, PageSize: 1000}
	if err := p.request(ctx, accessKeyID, accessSecret, http.MethodPost, p.baseURL+"/v1/domain/resolve/list", body, &out); err != nil {
		return baiduRecordsResponse{}, err
	}
	return out, nil
}

func (p *baiducloudProvider) createRecord(ctx context.Context, accessKeyID, accessSecret, zoneName, subDomain, recordType string, ttl int, ip string) error {
	payload := baiduCreateRequest{Domain: subDomain, RdType: recordType, TTL: ttl, Rdata: ip, ZoneName: zoneName}
	var out baiduRecordsResponse
	if err := p.request(ctx, accessKeyID, accessSecret, http.MethodPost, p.baseURL+"/v1/domain/resolve/add", payload, &out); err != nil {
		return err
	}
	return nil
}

func (p *baiducloudProvider) editRecord(ctx context.Context, accessKeyID, accessSecret, zoneName, subDomain string, existing baiduRecord, recordType string, ttl int, ip string) error {
	payload := baiduModifyRequest{
		RecordID: existing.RecordID,
		Domain:   existing.Domain,
		View:     existing.View,
		RdType:   recordType,
		TTL:      existing.TTL,
		Rdata:    ip,
		ZoneName: existing.ZoneName,
	}
	if payload.View == "" {
		payload.View = "default"
	}
	if payload.ZoneName == "" {
		payload.ZoneName = zoneName
	}
	if payload.Domain == "" {
		payload.Domain = subDomain
	}
	if ttl > 0 {
		payload.TTL = ttl
	}
	var out baiduRecordsResponse
	if err := p.request(ctx, accessKeyID, accessSecret, http.MethodPost, p.baseURL+"/v1/domain/resolve/edit", payload, &out); err != nil {
		return err
	}
	return nil
}

func (p *baiducloudProvider) request(ctx context.Context, accessKeyID, accessSecret, method, endpoint string, payload any, out any) error {
	var body []byte
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = encoded
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if u, err := url.Parse(endpoint); err == nil {
		req.Host = u.Host
	}
	signBaiduRequest(req, accessKeyID, accessSecret)

	res, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 300 {
		return fmt.Errorf("baiducloud http status %d", res.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(res.Body).Decode(out)
}

func signBaiduRequest(r *http.Request, accessKeyID, accessSecret string) {
	prefix := "bce-auth-v1/" + accessKeyID + "/" + time.Now().UTC().Format("2006-01-02T15:04:05Z") + "/1800"
	canonicalURI := baiduCanonicalURI(r.URL.Path)
	canonicalRequest := strings.Join([]string{r.Method, canonicalURI, "", "host:" + r.Host}, "\n")
	signingKey := hmacSHA256Hex(accessSecret, prefix)
	signature := hmacSHA256Hex(signingKey, canonicalRequest)
	r.Header.Set("Authorization", prefix+"/host/"+signature)
}

func baiduCanonicalURI(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func hmacSHA256Hex(secret, message string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}
