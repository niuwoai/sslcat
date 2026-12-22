package threatintel

import (
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestTorExitNodesSourceIsDisabledByDefault(t *testing.T) {
	manager := NewThreatIntelManager(nil)
	manager.initSources()

	source, ok := manager.sources["tor_exit_nodes"]
	if !ok {
		t.Fatal("tor exit nodes source is missing")
	}
	if source.Enabled {
		t.Fatal("tor exit nodes source must be disabled by default")
	}
	if source.URL != "https://check.torproject.org/torbulkexitlist" {
		t.Fatalf("unexpected tor exit nodes URL: %s", source.URL)
	}
}

func TestDefaultSourcesExcludeDeadFeeds(t *testing.T) {
	manager := NewThreatIntelManager(nil)
	manager.initSources()

	if _, exists := manager.sources["malware_domains"]; exists {
		t.Fatal("retired malware_domains source should not be in default sources")
	}
	if _, exists := manager.sources["spamhaus_edrop"]; exists {
		t.Fatal("merged spamhaus_edrop source should not be in default sources")
	}
	for _, key := range []string{"malware_bazaar", "urlhaus", "tor_exit_nodes"} {
		src, ok := manager.sources[key]
		if !ok {
			t.Fatalf("expected optional source %s to exist", key)
		}
		if src.Enabled {
			t.Fatalf("expected source %s to be disabled by default", key)
		}
	}
	for _, key := range []string{"emerging_threats", "spamhaus_drop", "openphish", "phishtank", "blocklist_de", "dshield", "feodo_tracker"} {
		src, ok := manager.sources[key]
		if !ok || !src.Enabled {
			t.Fatalf("expected live source %s to be enabled by default", key)
		}
	}
}

func TestUpdateFeedsRejectNon2xxStatusCodes(t *testing.T) {
	statuses := []int{http.StatusNotFound, http.StatusForbidden, http.StatusGone, http.StatusInternalServerError}
	for _, code := range statuses {
		statusCode := code
		manager := NewThreatIntelManager(nil)
		manager.httpClient = &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: statusCode,
					Body:       io.NopCloser(strings.NewReader("error page")),
					Header:     make(http.Header),
				}, nil
			}),
		}
		src := &ThreatIntelSource{Name: "TestSource", URL: "https://feed.example.test/list.txt"}

		iocs, size, ok, errMsg := manager.updateMalwareDomains(src)
		if ok {
			t.Fatalf("status %d: expected update to fail, got ok=true", code)
		}
		if iocs != 0 || size != 0 {
			t.Fatalf("status %d: expected 0 iocs/bytes on failure, got iocs=%d size=%d", code, iocs, size)
		}
		if !strings.Contains(errMsg, fmt.Sprintf("HTTP %d", code)) {
			t.Fatalf("status %d: expected HTTP status in error message, got %q", code, errMsg)
		}
	}
}

func TestFetchFeedSendsUserAgentAndParses200(t *testing.T) {
	var gotUA string
	manager := NewThreatIntelManager(nil)
	manager.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			gotUA = req.Header.Get("User-Agent")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("# comment\n203.0.113.10\n203.0.113.11\n")),
				Header:     make(http.Header),
			}, nil
		}),
	}
	src := &ThreatIntelSource{Name: "Emerging Threats", URL: "https://feed.example.test/ips.txt"}
	iocs, size, ok, errMsg := manager.updateEmergingThreats(src)
	if !ok || errMsg != "" {
		t.Fatalf("expected success, got ok=%v err=%q", ok, errMsg)
	}
	if iocs != 2 || size == 0 {
		t.Fatalf("expected 2 IOCs and non-zero size, got iocs=%d size=%d", iocs, size)
	}
	if !strings.HasPrefix(gotUA, "SSLcat-ThreatIntel/") {
		t.Fatalf("expected SSLcat User-Agent header, got %q", gotUA)
	}
}

func TestAddIOCUsesBoundedPersistenceWorker(t *testing.T) {
	manager := NewThreatIntelManager(nil)
	manager.startPersistenceWorker()
	defer manager.Stop()

	baseline := runtime.NumGoroutine()
	for i := range iocPersistenceQueueSize * 4 {
		manager.AddIOC(&IOC{
			Value: fmt.Sprintf("198.51.100.%d", i),
			Type:  IOCTypeIP,
		})
	}

	deadline := time.Now().Add(time.Second)
	for len(manager.persistenceQueue) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	if current := runtime.NumGoroutine(); current > baseline+2 {
		t.Fatalf("unexpected goroutine growth: baseline=%d current=%d", baseline, current)
	}
}
