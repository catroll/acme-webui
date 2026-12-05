package acme

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestListCloudflareZones(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		page := r.URL.Query().Get("page")
		w.Header().Set("Content-Type", "application/json")
		if page == "2" {
			fmt.Fprint(w, `{"success":true,"result":[{"name":"d3v.cn"}],"result_info":{"total_pages":2}}`)
			return
		}
		fmt.Fprint(w, `{"success":true,"result":[{"name":"catroll.com"}],"result_info":{"total_pages":2}}`)
	}))
	defer srv.Close()

	c := NewClient(t.TempDir(), "", "", 5*time.Second)
	c.CloudflareBase = srv.URL
	zones, err := c.ListZones(context.Background(), "dns_cf", []string{"CF_Token=tok"})
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer tok" {
		t.Errorf("authorization = %q", gotAuth)
	}
	if len(zones) != 2 || zones[0] != "catroll.com" || zones[1] != "d3v.cn" {
		t.Errorf("zones = %v", zones)
	}
}

func TestListCloudflareZonesFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"success":false,"errors":[{"code":403,"message":"Authentication error"}]}`)
	}))
	defer srv.Close()
	c := NewClient(t.TempDir(), "", "", 5*time.Second)
	c.CloudflareBase = srv.URL
	_, err := c.ListZones(context.Background(), "dns_cf", []string{"CF_Token=tok"})
	if err == nil || !strings.Contains(err.Error(), "Authentication error") {
		t.Errorf("error = %v", err)
	}
	// Global key credentials need the email.
	if _, err := c.ListZones(context.Background(), "dns_cf", []string{"CF_Key=key"}); err == nil {
		t.Error("CF_Key without CF_Email was accepted")
	}
}

func TestListAliZones(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		page := r.URL.Query().Get("PageNumber")
		w.Header().Set("Content-Type", "application/json")
		if page == "2" {
			fmt.Fprint(w, `{"Domains":{"Domain":[{"DomainName":"markjour.com"}]},"TotalCount":2}`)
			return
		}
		fmt.Fprint(w, `{"Domains":{"Domain":[{"DomainName":"d3v.cn"}]},"TotalCount":2}`)
	}))
	defer srv.Close()

	c := NewClient(t.TempDir(), "", "", 5*time.Second)
	c.AliDNSBase = srv.URL
	zones, err := c.ListZones(context.Background(), "dns_ali", []string{"Ali_Key=k", "Ali_Secret=s"})
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 2 || zones[0] != "d3v.cn" || zones[1] != "markjour.com" {
		t.Errorf("zones = %v", zones)
	}
	for _, want := range []string{"Action=DescribeDomains", "Signature=", "AccessKeyId=k", "Version=2015-01-09", "PageNumber=2"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query missing %q: %s", want, gotQuery)
		}
	}
}

func TestListAliZonesError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"Code":"InvalidAccessKeyId.AccessPolicyDenied","Message":"Specified access key denied due to access policy."}`)
	}))
	defer srv.Close()
	c := NewClient(t.TempDir(), "", "", 5*time.Second)
	c.AliDNSBase = srv.URL
	_, err := c.ListZones(context.Background(), "dns_ali", []string{"Ali_Key=k", "Ali_Secret=s"})
	if err == nil || !strings.Contains(err.Error(), "AccessPolicyDenied") || !strings.Contains(err.Error(), "access policy") {
		t.Errorf("error = %v", err)
	}
	if _, err := c.ListZones(context.Background(), "dns_ali", nil); err == nil {
		t.Error("missing credentials were accepted")
	}
}

func TestListZonesUnsupported(t *testing.T) {
	c := NewClient(t.TempDir(), "", "", time.Second)
	_, err := c.ListZones(context.Background(), "dns_debug", nil)
	if err != ErrZoneListUnsupported {
		t.Errorf("error = %v", err)
	}
}

func TestAliSignedURL(t *testing.T) {
	endpoint, err := aliSignedURL("https://alidns.aliyuncs.com", "key", "secret", map[string]string{
		"Action":           "DescribeDomains",
		"Version":          "2015-01-09",
		"Format":           "json",
		"SignatureNonce":   "abc",
		"Timestamp":        "2026-12-06T00:00:00Z",
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Signature=", "Action=DescribeDomains", "AccessKeyId=key"} {
		if !strings.Contains(endpoint, want) {
			t.Errorf("url missing %q: %s", want, endpoint)
		}
	}
}
