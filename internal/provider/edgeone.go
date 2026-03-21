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
	"strconv"
	"strings"
	"time"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
	"golang.org/x/net/idna"
)

const edgeOneBaseURL = "https://teo.tencentcloudapi.com"
const edgeOneVersion = "2022-09-01"
const edgeOneService = "teo"
const edgeOneHost = "teo.tencentcloudapi.com"

type edgeOneProvider struct {
	httpClient *http.Client
	baseURL    string
	version    string
	now        func() time.Time
	nonce      func() string
}

func newEdgeOneProvider() *edgeOneProvider {
	return &edgeOneProvider{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		baseURL:    edgeOneBaseURL,
		version:    edgeOneVersion,
		now:        time.Now,
		nonce:      defaultEdgeOneNonce,
	}
}

type edgeOneRecord struct {
	ZoneId   string `json:"ZoneId"`
	Name     string `json:"Name"`
	Type     string `json:"Type"`
	Content  string `json:"Content"`
	Location string `json:"Location"`
	TTL      int    `json:"TTL"`
	Weight   int    `json:"Weight,omitempty"`
	RecordId string `json:"RecordId,omitempty"`
	Status   string `json:"Status,omitempty"`
}

type edgeOneRecordResponse struct {
	Response struct {
		DnsRecords []edgeOneRecord `json:"DnsRecords"`
		TotalCount int             `json:"TotalCount"`
		Error      struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		} `json:"Error"`
	} `json:"Response"`
}

type edgeOneZoneResponse struct {
	Response struct {
		TotalCount int `json:"TotalCount"`
		Zones      []struct {
			ZoneId   string `json:"ZoneId"`
			ZoneName string `json:"ZoneName"`
		} `json:"Zones"`
		Error struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		} `json:"Error"`
	} `json:"Response"`
}

type edgeOneDescribeDns struct {
	ZoneId  string          `json:"ZoneId,omitempty"`
	Filters []edgeOneFilter `json:"Filters"`
}

type edgeOneFilter struct {
	Name   string   `json:"Name"`
	Values []string `json:"Values"`
}

func (p *edgeOneProvider) Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error {
	secretID := strings.TrimSpace(client.Credentials["id"])
	secretKey := strings.TrimSpace(client.Credentials["secret"])
	if secretID == "" || secretKey == "" {
		return fmt.Errorf("edgeone credentials.id and credentials.secret are required")
	}

	domain := strings.TrimSpace(client.Record.Domain)
	if domain == "" {
		return fmt.Errorf("edgeone record.domain is required")
	}

	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}
	fullDomain := domainName(client.Record)
	asciiFullDomain, err := toASCII(fullDomain)
	if err != nil {
		return fmt.Errorf("edgeone record.domain is invalid: %w", err)
	}
	asciiZoneName, err := toASCII(domain)
	if err != nil {
		return fmt.Errorf("edgeone record.domain is invalid: %w", err)
	}

	ttl := parsePositiveInt(client.Credentials["ttl"], 600)
	location := "Default"
	customParams := parseCustomParams(client.Record.CustomParams)
	if v := customParams["Location"]; v != "" {
		location = v
	} else if v := customParams["location"]; v != "" {
		location = v
	}

	zoneID, err := p.findZone(ctx, secretID, secretKey, asciiZoneName)
	if err != nil {
		return err
	}
	records, err := p.findRecords(ctx, secretID, secretKey, zoneID, asciiFullDomain, recordType)
	if err != nil {
		return err
	}

	var selected *edgeOneRecord
	if recordID := strings.TrimSpace(customParams["RecordId"]); recordID != "" {
		for i := range records.Response.DnsRecords {
			r := &records.Response.DnsRecords[i]
			if r.RecordId == recordID {
				selected = r
				break
			}
		}
	} else {
		for i := range records.Response.DnsRecords {
			r := &records.Response.DnsRecords[i]
			if r.Name == asciiFullDomain && r.Type == recordType {
				selected = r
				break
			}
		}
	}

	if selected != nil {
		if selected.Content == ip.String() {
			return nil
		}
		return p.modify(ctx, secretID, secretKey, zoneID, selected, asciiFullDomain, recordType, ip.String(), location, ttl)
	}
	return p.create(ctx, secretID, secretKey, zoneID, asciiFullDomain, recordType, ip.String(), location, ttl)
}

func (p *edgeOneProvider) findZone(ctx context.Context, secretID, secretKey, zoneName string) (string, error) {
	resp := edgeOneZoneResponse{}
	req := edgeOneDescribeDns{Filters: []edgeOneFilter{{Name: "zone-name", Values: []string{zoneName}}}}
	if err := p.request(ctx, secretID, secretKey, "DescribeZones", req, &resp); err != nil {
		return "", err
	}
	if resp.Response.Error.Code != "" {
		return "", fmt.Errorf("edgeone describe zones failed: %s", resp.Response.Error.Message)
	}
	if len(resp.Response.Zones) == 0 || resp.Response.Zones[0].ZoneName != zoneName {
		return "", fmt.Errorf("edgeone zone not found for %s", zoneName)
	}
	return resp.Response.Zones[0].ZoneId, nil
}

func (p *edgeOneProvider) findRecords(ctx context.Context, secretID, secretKey, zoneID, fullDomain, recordType string) (edgeOneRecordResponse, error) {
	resp := edgeOneRecordResponse{}
	req := edgeOneDescribeDns{ZoneId: zoneID, Filters: []edgeOneFilter{{Name: "name", Values: []string{fullDomain}}, {Name: "type", Values: []string{recordType}}}}
	if err := p.request(ctx, secretID, secretKey, "DescribeDnsRecords", req, &resp); err != nil {
		return edgeOneRecordResponse{}, err
	}
	if resp.Response.Error.Code != "" {
		return edgeOneRecordResponse{}, fmt.Errorf("edgeone describe records failed: %s", resp.Response.Error.Message)
	}
	return resp, nil
}

func (p *edgeOneProvider) create(ctx context.Context, secretID, secretKey, zoneID, fullDomain, recordType, ipAddr, location string, ttl int) error {
	resp := edgeOneResponse{}
	req := edgeOneRecord{ZoneId: zoneID, Name: fullDomain, Type: recordType, Content: ipAddr, Location: location, TTL: ttl}
	if err := p.request(ctx, secretID, secretKey, "CreateDnsRecord", req, &resp); err != nil {
		return err
	}
	if resp.Response.Error.Code != "" {
		return fmt.Errorf("edgeone create failed: %s", resp.Response.Error.Message)
	}
	return nil
}

func (p *edgeOneProvider) modify(ctx context.Context, secretID, secretKey, zoneID string, record *edgeOneRecord, fullDomain, recordType, ipAddr, location string, ttl int) error {
	resp := edgeOneResponse{}
	updated := *record
	updated.ZoneId = zoneID
	updated.Name = fullDomain
	updated.Type = recordType
	updated.Content = ipAddr
	updated.Location = location
	updated.TTL = ttl
	payload := struct {
		ZoneId     string          `json:"ZoneId"`
		DnsRecords []edgeOneRecord `json:"DnsRecords"`
	}{ZoneId: zoneID, DnsRecords: []edgeOneRecord{updated}}
	if err := p.request(ctx, secretID, secretKey, "ModifyDnsRecords", payload, &resp); err != nil {
		return err
	}
	if resp.Response.Error.Code != "" {
		return fmt.Errorf("edgeone modify failed: %s", resp.Response.Error.Message)
	}
	return nil
}

type edgeOneResponse struct {
	Response struct {
		Error struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		} `json:"Error"`
	} `json:"Response"`
}

func (p *edgeOneProvider) request(ctx context.Context, secretID, secretKey, action string, payload any, out any) error {
	var body []byte
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = encoded
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-TC-Version", p.version)
	p.sign(req, secretID, secretKey, action, body)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("edgeone http status %d", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (p *edgeOneProvider) sign(req *http.Request, secretID, secretKey, action string, body []byte) {
	timestamp := p.now().Unix()
	timestampStr := strconv.FormatInt(timestamp, 10)
	req.Header.Set("Host", edgeOneHost)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Timestamp", timestampStr)
	payloadHash := edgeOneSHA256Hex(body)
	canonicalHeaders := "content-type:application/json\nhost:" + edgeOneHost + "\nx-tc-action:" + strings.ToLower(action) + "\n"
	canonicalRequest := strings.Join([]string{
		http.MethodPost,
		"/",
		"",
		canonicalHeaders,
		"content-type;host;x-tc-action",
		payloadHash,
	}, "\n")
	stringToSign := strings.Join([]string{
		"TC3-HMAC-SHA256",
		timestampStr,
		strings.Join([]string{time.Unix(timestamp, 0).UTC().Format("2006-01-02"), edgeOneService, "tc3_request"}, "/"),
		edgeOneSHA256HexString(canonicalRequest),
	}, "\n")
	secretDate := edgeOneHmacSHA256([]byte("TC3"+secretKey), time.Unix(timestamp, 0).UTC().Format("2006-01-02"))
	secretService := edgeOneHmacSHA256(secretDate, edgeOneService)
	secretSigning := edgeOneHmacSHA256(secretService, "tc3_request")
	signature := hex.EncodeToString(edgeOneHmacSHA256(secretSigning, stringToSign))
	credentialScope := strings.Join([]string{time.Unix(timestamp, 0).UTC().Format("2006-01-02"), edgeOneService, "tc3_request"}, "/")
	authorization := strings.Join([]string{
		"TC3-HMAC-SHA256 Credential=" + secretID + "/" + credentialScope,
		"SignedHeaders=content-type;host;x-tc-action",
		"Signature=" + signature,
	}, ", ")
	req.Header.Set("Authorization", authorization)
}

func edgeOneHmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func edgeOneSHA256Hex(body []byte) string {
	h := sha256.Sum256(body)
	return hex.EncodeToString(h[:])
}

func edgeOneSHA256HexString(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func toASCII(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	return idna.Lookup.ToASCII(v)
}

func parsePositiveInt(raw string, fallback int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}

func defaultEdgeOneNonce() string { return strconv.FormatInt(time.Now().UnixNano(), 10) }
