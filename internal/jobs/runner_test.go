package jobs

import (
	"testing"

	"acme-webui/internal/acme"
	"acme-webui/internal/history"
)

func TestChooseZonePrefersCertificateZone(t *testing.T) {
	zones := []string{"catroll.com", "d3v.cn", "elsewhere.test"}
	if got := chooseZone(zones, []string{"markjour.com"}); got != "catroll.com" {
		t.Errorf("without a matching certificate it should take the first zone, got %q", got)
	}
	if got := chooseZone(zones, []string{"aaa.d3v.cn"}); got != "d3v.cn" {
		t.Errorf("should prefer the certificate's zone, got %q", got)
	}
	if got := chooseZone(zones, []string{"d3v.cn"}); got != "d3v.cn" {
		t.Errorf("exact zone match, got %q", got)
	}
}

func TestDNSTestSummary(t *testing.T) {
	ok := dnsTestSummary(history.StatusSuccess, acme.Result{ExitCode: 0}, &dnsTestOutcome{
		zones: 2, record: "acme-webui-ab12.catroll.com",
	})
	if ok != "credentials work: 2 zone(s) visible; wrote and removed TXT acme-webui-ab12.catroll.com" {
		t.Errorf("summary = %q", ok)
	}
	fail := dnsTestSummary(history.StatusFailed, acme.Result{Output: "line one\nFAILED: dns_cf could not create x"}, &dnsTestOutcome{
		zones: 2, record: "x",
	})
	if fail != "TXT test failed: FAILED: dns_cf could not create x" {
		t.Errorf("summary = %q", fail)
	}
	listing := dnsTestSummary(history.StatusFailed, acme.Result{}, &dnsTestOutcome{listErr: errTestList})
	if listing != "zone listing failed: boom" {
		t.Errorf("summary = %q", listing)
	}
}

type testErr string

func (e testErr) Error() string { return string(e) }

var errTestList = testErr("boom")
