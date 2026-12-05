package acme

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrZoneListUnsupported means the panel cannot enumerate zones for this hook.
// The caller can fall back to a domain from the configured certificates.
var ErrZoneListUnsupported = errors.New("this provider does not support listing zones")

// ListZones asks the provider for the zones the credentials can manage. A
// successful call proves the credentials authenticate; the returned names are
// used to pick a zone for the TXT test without asking the user.
func (c *Client) ListZones(ctx context.Context, hook string, env []string) ([]string, error) {
	creds := envValues(env)
	switch hook {
	case "dns_ali":
		return c.listAliZones(ctx, creds)
	case "dns_cf":
		return c.listCloudflareZones(ctx, creds)
	default:
		return nil, ErrZoneListUnsupported
	}
}

func envValues(env []string) map[string]string {
	out := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			out[k] = v
		}
	}
	return out
}

func (c *Client) httpClient() *http.Client {
	timeout := c.Timeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 20 * time.Second
	}
	return &http.Client{Timeout: timeout}
}

func (c *Client) getJSON(ctx context.Context, endpoint string, headers map[string]string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("unexpected response: %w", err)
	}
	return nil
}

// --- Alibaba Cloud ---------------------------------------------------------

type aliDomainsResponse struct {
	Domains struct {
		Domain []struct {
			DomainName string `json:"DomainName"`
		} `json:"Domain"`
	} `json:"Domains"`
	TotalCount int    `json:"TotalCount"`
	Code       string `json:"Code"`
	Message    string `json:"Message"`
}

func (c *Client) listAliZones(ctx context.Context, creds map[string]string) ([]string, error) {
	key, secret := creds["Ali_Key"], creds["Ali_Secret"]
	if key == "" || secret == "" {
		return nil, errors.New("Ali_Key and Ali_Secret are required")
	}
	base := strings.TrimRight(c.AliDNSBase, "/")
	var zones []string
	for page := 1; page <= 10; page++ {
		endpoint, err := aliSignedURL(base, key, secret, map[string]string{
			"Action":           "DescribeDomains",
			"Version":          "2015-01-09",
			"Format":           "json",
			"PageNumber":       strconv.Itoa(page),
			"PageSize":         "100",
			"SignatureMethod":  "HMAC-SHA1",
			"SignatureVersion": "1.0",
			"SignatureNonce":   randomHex(16),
			"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		})
		if err != nil {
			return nil, err
		}
		var out aliDomainsResponse
		if err := c.getJSON(ctx, endpoint, nil, &out); err != nil {
			return nil, err
		}
		if out.Code != "" {
			return nil, fmt.Errorf("%s: %s", out.Code, out.Message)
		}
		for _, d := range out.Domains.Domain {
			if d.DomainName != "" {
				zones = append(zones, d.DomainName)
			}
		}
		if len(out.Domains.Domain) == 0 || len(zones) >= out.TotalCount {
			break
		}
	}
	sort.Strings(zones)
	return zones, nil
}

// aliSignedURL builds a signed Alibaba Cloud RPC GET URL.
func aliSignedURL(base, key, secret string, params map[string]string) (string, error) {
	params["AccessKeyId"] = key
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
		canonical.WriteString(aliEncode(k))
		canonical.WriteByte('=')
		canonical.WriteString(aliEncode(params[k]))
	}
	stringToSign := "GET&%2F&" + aliEncode(canonical.String())
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	mac.Write([]byte(stringToSign))
	signature := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return base + "/?Signature=" + aliEncode(signature) + "&" + canonical.String(), nil
}

// aliEncode is RFC 3986 percent-encoding as Alibaba Cloud expects it.
func aliEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch >= 'A' && ch <= 'Z', ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9',
			ch == '-', ch == '_', ch == '.', ch == '~':
			b.WriteByte(ch)
		default:
			fmt.Fprintf(&b, "%%%02X", ch)
		}
	}
	return b.String()
}

// --- Cloudflare ------------------------------------------------------------

type cfZonesResponse struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result []struct {
		Name string `json:"name"`
	} `json:"result"`
	ResultInfo struct {
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

func (c *Client) listCloudflareZones(ctx context.Context, creds map[string]string) ([]string, error) {
	headers := map[string]string{}
	switch {
	case creds["CF_Token"] != "":
		headers["Authorization"] = "Bearer " + creds["CF_Token"]
	case creds["CF_Key"] != "" && creds["CF_Email"] != "":
		headers["X-Auth-Email"] = creds["CF_Email"]
		headers["X-Auth-Key"] = creds["CF_Key"]
	default:
		return nil, errors.New("CF_Token (with CF_Account_ID) or CF_Key and CF_Email are required")
	}
	base := strings.TrimRight(c.CloudflareBase, "/")
	var zones []string
	for page := 1; page <= 10; page++ {
		var out cfZonesResponse
		endpoint := fmt.Sprintf("%s/zones?per_page=50&page=%d", base, page)
		if err := c.getJSON(ctx, endpoint, headers, &out); err != nil {
			return nil, err
		}
		if !out.Success {
			msg := "cloudflare rejected the request"
			if len(out.Errors) > 0 {
				msg = fmt.Sprintf("%s (code %d)", out.Errors[0].Message, out.Errors[0].Code)
			}
			return nil, errors.New(msg)
		}
		for _, z := range out.Result {
			if z.Name != "" {
				zones = append(zones, z.Name)
			}
		}
		if page >= out.ResultInfo.TotalPages || len(out.Result) == 0 {
			break
		}
	}
	sort.Strings(zones)
	return zones, nil
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return url.QueryEscape(strconv.FormatInt(time.Now().UnixNano(), 16))
	}
	return hex.EncodeToString(buf)
}
