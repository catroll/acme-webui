package webui

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var domainRE = regexp.MustCompile(`^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// normalizeDomain lowercases and validates a DNS name. Wildcards are allowed
// only as the leftmost label.
func normalizeDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "", newBadRequest("domain is required")
	}
	if len(d) > 253 {
		return "", newBadRequest("domain is too long")
	}
	if !domainRE.MatchString(d) {
		return "", newBadRequest(fmt.Sprintf("%q is not a valid domain", raw))
	}
	return d, nil
}

// parseAltNames accepts commas, spaces or newlines as separators and drops
// duplicates and the main domain.
func parseAltNames(raw, main string) ([]string, error) {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == ';'
	})
	seen := map[string]bool{main: true}
	var out []string
	for _, f := range fields {
		d, err := normalizeDomain(f)
		if err != nil {
			return nil, err
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	if len(out) > 50 {
		return nil, newBadRequest("at most 50 alternative names")
	}
	return out, nil
}

var keyLengths = map[string]bool{
	"2048": true, "3072": true, "4096": true, "8192": true,
	"ec-256": true, "ec-384": true, "ec-521": true,
}

func validKeyLength(v string) error {
	if !keyLengths[v] {
		return newBadRequest("key length must be 2048, 3072, 4096, 8192, ec-256, ec-384 or ec-521")
	}
	return nil
}

// caAliases are the server names acme.sh understands in --server.
var caAliases = map[string]bool{
	"letsencrypt": true, "letsencrypt_test": true, "letsencrypttest": true,
	"zerossl": true, "google": true, "google_test": true, "googletest": true,
	"sslcom": true, "actalis": true,
}

func validServer(v string) error {
	if v == "" || caAliases[v] {
		return nil
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return newBadRequest("server must be a CA alias (letsencrypt, zerossl, google, ...) or an https directory URL")
	}
	return nil
}

// caAPIURLs maps the directory URL acme.sh stores in Le_API back to the alias
// the form uses, so a reissue keeps the CA the certificate was issued from.
var caAPIURLs = map[string]string{
	"https://acme-v02.api.letsencrypt.org/directory":         "letsencrypt",
	"https://acme-staging-v02.api.letsencrypt.org/directory": "letsencrypt_test",
}

// serverFromAPI returns the --server value for a stored Le_API. An unknown
// https directory is passed through unchanged (acme.sh accepts URLs); anything
// else falls back to the configured default CA.
func serverFromAPI(api, fallback string) string {
	if alias, ok := caAPIURLs[api]; ok {
		return alias
	}
	if strings.HasPrefix(api, "https://") {
		return api
	}
	return fallback
}

func validPriority(v string) error {
	switch v {
	case "", "min", "low", "default", "high", "max", "urgent":
		return nil
	}
	return newBadRequest("priority must be min, low, default, high, max or urgent")
}

func validNtfyURL(v string) error {
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return newBadRequest("ntfy base url must be an http(s) URL with a host")
	}
	return nil
}

var topicRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func validTopic(v string) error {
	if !topicRE.MatchString(v) {
		return newBadRequest("topic must be 1-64 characters of A-Z a-z 0-9 _ -")
	}
	return nil
}
