package provider

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

const namesiloBaseURL = "https://www.namesilo.com"

const (
	namesiloListRecordsPath    = "/api/dnsListRecords"
	namesiloAddRecordPath      = "/api/dnsAddRecord"
	namesiloUpdateRecordPath   = "/api/dnsUpdateRecord"
	namesiloDefaultRecordTTL   = 3600
	namesiloXMLSuccessCode     = 300
	namesiloDefaultReplyFormat = "xml"
)

type namesiloProvider struct {
	httpClient *http.Client
	baseURL    string
}

type namesiloResponse struct {
	XMLName xml.Name        `xml:"namesilo"`
	Request namesiloRequest `xml:"request"`
	Reply   namesiloReply   `xml:"reply"`
}

type namesiloRequest struct {
	Operation string `xml:"operation"`
	IP        string `xml:"ip"`
}

type namesiloReply struct {
	Code          int                      `xml:"code"`
	Detail        string                   `xml:"detail"`
	RecordID      string                   `xml:"record_id"`
	ResourceItems []namesiloResourceRecord `xml:"resource_record"`
}

type namesiloResourceRecord struct {
	RecordID string `xml:"record_id"`
	Type     string `xml:"type"`
	Host     string `xml:"host"`
	Value    string `xml:"value"`
	TTL      int    `xml:"ttl"`
}

func newNamesiloProvider() *namesiloProvider {
	return &namesiloProvider{
		httpClient: &http.Client{},
		baseURL:    namesiloBaseURL,
	}
}

func (p *namesiloProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	secret := namesiloFirstCredential(client.Credentials, "secret", "token", "key", "api_key", "apiKey", "password")
	if secret == "" {
		return fmt.Errorf("namesilo credentials.secret is required")
	}

	ttl := namesiloDefaultRecordTTL
	if rawTTL := namesiloFirstCredential(client.Credentials, "ttl", "TTL"); rawTTL != "" {
		parsed, err := strconv.Atoi(rawTTL)
		if err != nil {
			return fmt.Errorf("namesilo credentials.ttl must be an integer: %w", err)
		}
		ttl = parsed
	}

	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}

	host := client.Record.SubDomain
	if host == "" {
		host = "@"
	}

	records, err := p.listRecords(ctx, secret, client.Record.Domain)
	if err != nil {
		return err
	}

	match := namesiloFindResourceRecord(records.Reply.ResourceItems, recordType, host)
	if match != nil {
		if match.Value == ip.String() {
			return nil
		}
		return p.updateRecord(ctx, secret, client.Record.Domain, host, match.RecordID, recordType, ip.String(), ttl)
	}

	return p.addRecord(ctx, secret, client.Record.Domain, host, recordType, ip.String(), ttl)
}

func (p *namesiloProvider) listRecords(ctx context.Context, secret, domain string) (*namesiloResponse, error) {
	var resp namesiloResponse
	if err := p.getXML(ctx, p.buildListURL(secret, domain), &resp); err != nil {
		return nil, err
	}
	if resp.Reply.Code != namesiloXMLSuccessCode {
		return nil, fmt.Errorf("namesilo list records failed: %s", strings.TrimSpace(resp.Reply.Detail))
	}
	return &resp, nil
}

func (p *namesiloProvider) addRecord(ctx context.Context, secret, domain, host, recordType, ip string, ttl int) error {
	var resp namesiloResponse
	if err := p.getXML(ctx, p.buildAddURL(secret, domain, host, recordType, ip, ttl), &resp); err != nil {
		return err
	}
	if resp.Reply.Code != namesiloXMLSuccessCode {
		return fmt.Errorf("namesilo add record failed: %s", strings.TrimSpace(resp.Reply.Detail))
	}
	return nil
}

func (p *namesiloProvider) updateRecord(ctx context.Context, secret, domain, host, recordID, recordType, ip string, ttl int) error {
	var resp namesiloResponse
	if err := p.getXML(ctx, p.buildUpdateURL(secret, domain, host, recordID, recordType, ip, ttl), &resp); err != nil {
		return err
	}
	if resp.Reply.Code != namesiloXMLSuccessCode {
		return fmt.Errorf("namesilo update record failed: %s", strings.TrimSpace(resp.Reply.Detail))
	}
	return nil
}

func (p *namesiloProvider) buildListURL(secret, domain string) string {
	return p.baseURL + namesiloListRecordsPath + "?version=1&type=" + namesiloDefaultReplyFormat +
		"&key=" + url.QueryEscape(secret) + "&domain=" + url.QueryEscape(domain)
}

func (p *namesiloProvider) buildAddURL(secret, domain, host, recordType, ip string, ttl int) string {
	return p.baseURL + namesiloAddRecordPath + "?version=1&type=" + namesiloDefaultReplyFormat +
		"&key=" + url.QueryEscape(secret) +
		"&domain=" + url.QueryEscape(domain) +
		"&rrhost=" + url.QueryEscape(host) +
		"&rrtype=" + url.QueryEscape(recordType) +
		"&rrvalue=" + url.QueryEscape(ip) +
		"&rrttl=" + strconv.Itoa(ttl)
}

func (p *namesiloProvider) buildUpdateURL(secret, domain, host, recordID, recordType, ip string, ttl int) string {
	return p.baseURL + namesiloUpdateRecordPath + "?version=1&type=" + namesiloDefaultReplyFormat +
		"&key=" + url.QueryEscape(secret) +
		"&domain=" + url.QueryEscape(domain) +
		"&rrhost=" + url.QueryEscape(host) +
		"&rrid=" + url.QueryEscape(recordID) +
		"&rrtype=" + url.QueryEscape(recordType) +
		"&rrvalue=" + url.QueryEscape(ip) +
		"&rrttl=" + strconv.Itoa(ttl)
}

func (p *namesiloProvider) getXML(ctx context.Context, endpoint string, out *namesiloResponse) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return err
	}

	res, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		if len(body) == 0 {
			return fmt.Errorf("namesilo http status %d", res.StatusCode)
		}
		return fmt.Errorf("namesilo http status %d: %s", res.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := xml.NewDecoder(bytes.NewReader(body)).Decode(out); err != nil {
		return err
	}
	return nil
}

func namesiloFirstCredential(credentials map[string]string, keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(credentials[key]); value != "" {
			return value
		}
	}
	return ""
}

func namesiloFindResourceRecord(records []namesiloResourceRecord, recordType, host string) *namesiloResourceRecord {
	for i := range records {
		if records[i].Type == recordType && records[i].Host == host {
			return &records[i]
		}
	}
	return nil
}
