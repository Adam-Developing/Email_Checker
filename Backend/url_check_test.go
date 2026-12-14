package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVTCache(t *testing.T) {
	testKey := "test:example.com"
	testVerdict := &Verdict{
		Score:           0,
		Report:          "https://example.com/report",
		PlatformVerdict: false,
		FinalDecision:   false,
	}
	testStats := &DomainVTStats{
		Harmless:   25,
		Malicious:  0,
		Suspicious: 0,
		Undetected: 10,
	}

	// 1. Initial get should be false
	if _, _, found := getFromVTCache(testKey); found {
		t.Fatalf("expected key %s not to be in cache", testKey)
	}

	// 2. Set in cache and retrieve
	setInVTCache(testKey, testVerdict, testStats)
	cachedV, cachedStats, found := getFromVTCache(testKey)
	if !found {
		t.Fatalf("expected key %s to be found in cache", testKey)
	}
	if cachedV.Report != testVerdict.Report {
		t.Errorf("expected report %s, got %s", testVerdict.Report, cachedV.Report)
	}
	if cachedStats == nil || cachedStats.Harmless != 25 {
		t.Errorf("expected harmless stats 25, got %v", cachedStats)
	}

	// 3. Test expiration logic
	vtCacheMu.Lock()
	vtCache[testKey] = vtCacheEntry{
		verdict:     testVerdict,
		domainStats: testStats,
		timestamp:   time.Now().Add(-7 * time.Hour), // Older than 6 hours
	}
	vtCacheMu.Unlock()

	if _, _, found := getFromVTCache(testKey); found {
		t.Errorf("expected expired cache entry to return false")
	}
}

func TestSharedHostingDomains(t *testing.T) {
	shared := []string{
		"firebaseapp.com",
		"pages.dev",
		"workers.dev",
		"github.io",
		"s3.amazonaws.com",
		"ngrok.io",
		"duckdns.org",
		"linodeobjects.com",
		"linodeusercontent.com",
	}
	for _, d := range shared {
		if _, ok := sharedHostingDomains[d]; !ok {
			t.Errorf("expected %s to be in sharedHostingDomains map", d)
		}
		if !isSharedHostingDomain(d) {
			t.Errorf("expected %s to be recognized by isSharedHostingDomain", d)
		}
	}

	// Test subdomain matching (e.g. Linode object storage buckets, S3 buckets, etc.)
	subdomainShared := []string{
		"mybucket.us-east-1.linodeobjects.com",
		"asset-bucket.linodeobjects.com",
		"192-168-1-1.ip.linodeusercontent.com",
		"my-bucket.s3.amazonaws.com",
		"test-project.firebaseapp.com",
		"developer.github.io",
	}
	for _, d := range subdomainShared {
		if !isSharedHostingDomain(d) {
			t.Errorf("expected subdomain %s to be recognized as shared hosting domain", d)
		}
	}

	notShared := []string{
		"shell.hirevue-app.eu",
		"hirevue-app.eu",
		"modernhire.eu",
		"shell.com",
		"google.com",
		"paypal.com",
		"notlinodeobjects.com",
	}
	for _, d := range notShared {
		if isSharedHostingDomain(d) {
			t.Errorf("expected %s to NOT be recognized as shared hosting domain", d)
		}
	}
}

func TestConcurrentGetFinalURL(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect1":
			http.Redirect(w, r, "/target1", http.StatusMovedPermanently)
		case "/target1":
			_, _ = w.Write([]byte("Target 1 content"))
		case "/redirect2":
			http.Redirect(w, r, "/target2", http.StatusFound)
		case "/target2":
			_, _ = w.Write([]byte("Target 2 content"))
		case "/direct":
			_, _ = w.Write([]byte("Direct content"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	urlsToTest := map[string]struct{}{
		ts.URL + "/redirect1": {},
		ts.URL + "/redirect2": {},
		ts.URL + "/direct":    {},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var finalUniqueURLs = make(map[string]struct{})
	var resolveMu sync.Mutex
	var resolveWg sync.WaitGroup

	for u := range urlsToTest {
		resolveWg.Add(1)
		go func(rawURL string) {
			defer resolveWg.Done()
			final, err := getFinalURL(ctx, rawURL)
			resolveMu.Lock()
			defer resolveMu.Unlock()
			if err == nil && final != "" {
				finalUniqueURLs[final] = struct{}{}
			} else {
				finalUniqueURLs[rawURL] = struct{}{}
			}
		}(u)
	}
	resolveWg.Wait()

	expected1 := ts.URL + "/target1"
	expected2 := ts.URL + "/target2"
	expected3 := ts.URL + "/direct"

	if _, ok := finalUniqueURLs[expected1]; !ok {
		t.Errorf("expected %s in resolved URLs, got %v", expected1, finalUniqueURLs)
	}
	if _, ok := finalUniqueURLs[expected2]; !ok {
		t.Errorf("expected %s in resolved URLs, got %v", expected2, finalUniqueURLs)
	}
	if _, ok := finalUniqueURLs[expected3]; !ok {
		t.Errorf("expected %s in resolved URLs, got %v", expected3, finalUniqueURLs)
	}
}

func TestCheckDomainVTotalMock(t *testing.T) {
	var apiHits int
	mockVT := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits++
		if r.Header.Get("x-apikey") != "test-vt-api-key" {
			http.Error(w, "missing api key", http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/domains/clean-company.com"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"attributes": map[string]interface{}{
						"last_analysis_stats": map[string]int{
							"harmless":   50,
							"malicious":  0,
							"suspicious": 0,
							"undetected": 20,
						},
						"categories": map[string]string{"Vendor1": "business"},
						"reputation": 100,
					},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/domains/phishing-site.com"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"attributes": map[string]interface{}{
						"last_analysis_stats": map[string]int{
							"harmless":   0,
							"malicious":  5,
							"suspicious": 2,
							"undetected": 10,
						},
						"categories": map[string]string{"Vendor1": "phishing"},
						"reputation": -50,
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockVT.Close()

	origBase, origKey := vtAPIBaseURL, VTotalAPIKey
	vtAPIBaseURL = mockVT.URL
	VTotalAPIKey = "test-vt-api-key"
	defer func() {
		vtAPIBaseURL = origBase
		VTotalAPIKey = origKey
	}()

	vtCacheMu.Lock()
	delete(vtCache, "domain:clean-company.com")
	delete(vtCache, "domain:phishing-site.com")
	delete(vtCache, "domain:unknown-domain.example")
	vtCacheMu.Unlock()

	ctx := context.Background()

	// 1. Real call to checkDomainVTotal for clean domain
	vClean, statsClean, codeClean, err := checkDomainVTotal(ctx, "clean-company.com")
	if err != nil || codeClean != http.StatusOK || vClean == nil || statsClean == nil {
		t.Fatalf("clean domain failed: err=%v code=%d v=%v stats=%v", err, codeClean, vClean, statsClean)
	}
	if vClean.FinalDecision || statsClean.Harmless != 50 || statsClean.Malicious != 0 {
		t.Errorf("unexpected clean domain verdict/stats: %+v / %+v", vClean, statsClean)
	}

	// 2. Second call must hit in-memory cache without making another HTTP request
	hitsBefore := apiHits
	_, _, _, err = checkDomainVTotal(ctx, "clean-company.com")
	if err != nil || apiHits != hitsBefore {
		t.Errorf("expected cached response without new HTTP hit (hits %d -> %d, err=%v)", hitsBefore, apiHits, err)
	}

	// 3. Real call to checkDomainVTotal for phishing domain
	vPhish, statsPhish, codePhish, err := checkDomainVTotal(ctx, "phishing-site.com")
	if err != nil || codePhish != http.StatusOK || vPhish == nil || statsPhish == nil {
		t.Fatalf("phishing domain failed: err=%v code=%d", err, codePhish)
	}
	if !vPhish.FinalDecision || !vPhish.PlatformVerdict || vPhish.Score != 7 {
		t.Errorf("expected phishing domain FinalDecision=true, Score=7; got %+v", vPhish)
	}

	// 4. 404 domain returns status 404 cleanly without error
	vMissing, _, codeMissing, err := checkDomainVTotal(ctx, "unknown-domain.example")
	if err != nil || codeMissing != http.StatusNotFound || vMissing != nil {
		t.Errorf("expected 404 nil verdict for unknown domain, got code=%d v=%v err=%v", codeMissing, vMissing, err)
	}
}

func TestVTBetaThreshold(t *testing.T) {
	urlSingleSusp := "https://single-suspicious.example/page"
	urlTwoSusp := "https://two-suspicious.example/page"
	encSingle := "aHR0cHM6Ly9zaW5nbGUtc3VzcGljaW91cy5leGFtcGxlL3BhZ2U"
	encTwo := "aHR0cHM6Ly90d28tc3VzcGljaW91cy5leGFtcGxlL3BhZ2U"

	mockVT := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/urls/"+encSingle):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"attributes": map[string]interface{}{
						"last_analysis_stats": map[string]int{
							"harmless":   65,
							"malicious":  0,
							"suspicious": 1,
							"undetected": 15,
						},
						"last_analysis_results": map[string]interface{}{
							"SingleEngine": map[string]string{"category": "suspicious"},
						},
					},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/urls/"+encTwo):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"attributes": map[string]interface{}{
						"last_analysis_stats": map[string]int{
							"harmless":   60,
							"malicious":  0,
							"suspicious": 2,
							"undetected": 15,
						},
						"last_analysis_results": map[string]interface{}{
							"EngineA": map[string]string{"category": "suspicious"},
							"EngineB": map[string]string{"category": "suspicious"},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockVT.Close()

	origBase, origKey := vtAPIBaseURL, VTotalAPIKey
	vtAPIBaseURL = mockVT.URL
	VTotalAPIKey = "test-vt-api-key"
	defer func() {
		vtAPIBaseURL = origBase
		VTotalAPIKey = origKey
		ResetVTBetaThreshold()
	}()

	bgCtx := context.Background()

	// 1. Beta Threshold OFF: 1 suspicious engine MUST flag FinalDecision=true in real checkURLsVTotal
	SetVTBetaThreshold(false)
	v1Off, err := checkURLsVTotal(bgCtx, urlSingleSusp, true)
	if err != nil || v1Off == nil || !v1Off.FinalDecision {
		t.Fatalf("expected 1 suspicious engine to flag when beta OFF; got v=%+v err=%v", v1Off, err)
	}

	// 2. Beta Threshold ON: 1 suspicious engine MUST NOT flag, while 2 suspicious engines MUST flag
	SetVTBetaThreshold(true)
	v1On, err := checkURLsVTotal(bgCtx, urlSingleSusp, true)
	if err != nil || v1On == nil || v1On.FinalDecision {
		t.Fatalf("expected 1 suspicious engine NOT to flag when beta ON; got v=%+v err=%v", v1On, err)
	}
	v2On, err := checkURLsVTotal(bgCtx, urlTwoSusp, true)
	if err != nil || v2On == nil || !v2On.FinalDecision {
		t.Fatalf("expected 2 suspicious engines to flag when beta ON; got v=%+v err=%v", v2On, err)
	}

	// 3. Per-request context override (global ON, request context FALSE -> 1 suspicious flags)
	overrideFalseCtx := WithVTBetaThreshold(bgCtx, false)
	vOverrideFalse, err := checkURLsVTotal(overrideFalseCtx, urlSingleSusp, true)
	if err != nil || vOverrideFalse == nil || !vOverrideFalse.FinalDecision {
		t.Errorf("expected context override (false) to flag 1 suspicious engine; got v=%+v err=%v", vOverrideFalse, err)
	}

	// 4. Per-request context override (global OFF, request context TRUE -> 1 suspicious ignored)
	SetVTBetaThreshold(false)
	overrideTrueCtx := WithVTBetaThreshold(bgCtx, true)
	vOverrideTrue, err := checkURLsVTotal(overrideTrueCtx, urlSingleSusp, true)
	if err != nil || vOverrideTrue == nil || vOverrideTrue.FinalDecision {
		t.Errorf("expected context override (true) NOT to flag 1 suspicious engine; got v=%+v err=%v", vOverrideTrue, err)
	}
}
