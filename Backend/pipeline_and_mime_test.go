package main

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jhillyerd/enmime"
)

// 1x1 transparent PNG (base64) for synthetic inline cid: & attachment tests.
const tinyPNGBase64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="

func parseSSEStream(t *testing.T, body string) map[string][]json.RawMessage {
	t.Helper()
	events := make(map[string][]json.RawMessage)
	scanner := bufio.NewScanner(strings.NewReader(body))
	var currentEvent string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event: ") {
			currentEvent = strings.TrimSpace(strings.TrimPrefix(line, "event: "))
		} else if strings.HasPrefix(line, "data: ") && currentEvent != "" {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data: "))
			events[currentEvent] = append(events[currentEvent], json.RawMessage(payload))
			currentEvent = ""
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan SSE body: %v", err)
	}
	return events
}

func TestParseEmail_MultipartCIDSpacersAndExtractors(t *testing.T) {
	// Build a synthetic multipart/related email with HTML, cid: inline PNG, links, phone numbers, dates, hex colors, and a giant spacer trap.
	rawEML := strings.Join([]string{
		"From: Support Team <support@sub.paypal.com>",
		"To: customer@example.org",
		"Subject: Account Statement 2026-10-14",
		"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass",
		"MIME-Version: 1.0",
		`Content-Type: multipart/related; boundary="BOUNDARY_REL"`,
		"",
		"--BOUNDARY_REL",
		`Content-Type: text/html; charset="UTF-8"`,
		"Content-Transfer-Encoding: quoted-printable",
		"",
		`<html><body>`,
		`<div style=3D"color:#123456; background-image: url('https://cdn.example.com/bg.png')">`,
		`<img src=3D"cid:brandlogo123" alt=3D"Logo" />`,
		`<p>Statement date: 14/10/2026. Need help? Call us on 020 7946 0958 or +44 800 123 4567.</p>`,
		`<p>Visit <a href=3D"https://www.paypal.com/myaccount">My Account</a> or <a href=3D"mailto:help@paypal.com">Email Us</a>.</p>`,
		`</div>`,
		`<div style=3D"height: 5000px">&nbsp;</div>`,
		`<p>Trailing hidden text below giant 5000px phishing spacer</p>`,
		`</body></html>`,
		"",
		"--BOUNDARY_REL",
		`Content-Type: image/png; name="logo.png"`,
		"Content-Transfer-Encoding: base64",
		"Content-ID: <brandlogo123>",
		`Content-Disposition: inline; filename="logo.png"`,
		"",
		tinyPNGBase64,
		"--BOUNDARY_REL--",
		"",
	}, "\r\n")

	sandbox := t.TempDir()
	emlPath := filepath.Join(sandbox, "synthetic.eml")
	if err := os.WriteFile(emlPath, []byte(rawEML), 0644); err != nil {
		t.Fatalf("write synthetic eml: %v", err)
	}

	env, _, email, err := parseEmail(emlPath, sandbox)
	if err != nil {
		t.Fatalf("parseEmail failed: %v", err)
	}

	if email.Domain != "paypal.com" {
		t.Errorf("expected registered Domain=paypal.com, got %q", email.Domain)
	}
	if email.subDomain != "sub.paypal.com" {
		t.Errorf("expected subDomain=sub.paypal.com, got %q", email.subDomain)
	}
	if strings.Contains(email.HTML, "Trailing hidden text below giant 5000px") {
		t.Errorf("expected cutHTML to trim trailing content below >3000px fixed-height spacer div")
	}

	// HTML link & CSS background extraction
	links := extractLinksFromHTML(email.HTML)
	if len(links) != 2 {
		t.Fatalf("expected 2 anchor links, got %d: %+v", len(links), links)
	}
	if !isScannableURL(links[0].URL) {
		t.Errorf("expected https URL %q to be scannable", links[0].URL)
	}
	if isScannableURL(links[1].URL) {
		t.Errorf("expected mailto URL %q NOT to be scannable", links[1].URL)
	}
	for _, nonWeb := range []string{"", "#", "#section", "javascript:alert(1)", "tel:+442079460958", "data:text/html,hi", "cid:brandlogo123"} {
		if isScannableURL(nonWeb) {
			t.Errorf("expected %q NOT to be scannable", nonWeb)
		}
	}

	bgs := extractCSSBackgrounds(email.HTML)
	if len(bgs) != 1 || bgs[0] != "https://cdn.example.com/bg.png" {
		t.Errorf("expected CSS background URL extracted, got %v", bgs)
	}

	plainURLs := getURL("Check https://status.paypal.com/incidents and www.paypal.com/security today.")
	if len(plainURLs) != 2 {
		t.Errorf("expected 2 URLs from getURL, got %v", plainURLs)
	}

	// Phone extraction: must extract valid UK numbers while ignoring dates (14/10/2026) and hex (#123456)
	phones := extractPhoneNumbersFromEmail(email.HTML)
	if len(phones) < 2 {
		t.Errorf("expected 2 valid UK phone numbers extracted, got %v", phones)
	}

	// rewriteHTMLForRendering: must inject UTF-8 meta tag and rewrite cid:brandlogo123 to a saved local image file
	renderDir := t.TempDir()
	rewrittenHTML, err := rewriteHTMLForRendering(env, renderDir)
	if err != nil {
		t.Fatalf("rewriteHTMLForRendering failed: %v", err)
	}
	if strings.Contains(rewrittenHTML, "cid:brandlogo123") {
		t.Errorf("expected cid:brandlogo123 to be rewritten to a local file path, got:\n%s", rewrittenHTML)
	}
	if !strings.Contains(strings.ToLower(rewrittenHTML), `charset="utf-8"`) {
		t.Errorf("expected UTF-8 charset meta tag in rewritten HTML")
	}
}

func TestAnalyseForExecutables(t *testing.T) {
	buildMultipartAttachmentEML := func(filenames ...string) *enmime.Envelope {
		var b strings.Builder
		b.WriteString("From: sender@example.com\r\nTo: recv@example.com\r\nSubject: Files\r\nMIME-Version: 1.0\r\n")
		b.WriteString("Content-Type: multipart/mixed; boundary=\"MIX\"\r\n\r\n")
		b.WriteString("--MIX\r\nContent-Type: text/plain; charset=\"UTF-8\"\r\n\r\nSee attached.\r\n")
		for _, fn := range filenames {
			b.WriteString("--MIX\r\n")
			b.WriteString(fmt.Sprintf("Content-Type: application/octet-stream; name=%q\r\n", fn))
			b.WriteString("Content-Transfer-Encoding: base64\r\n")
			b.WriteString(fmt.Sprintf("Content-Disposition: attachment; filename=%q\r\n\r\n", fn))
			b.WriteString(tinyPNGBase64 + "\r\n")
		}
		b.WriteString("--MIX--\r\n")

		env, err := enmime.ReadEnvelope(strings.NewReader(b.String()))
		if err != nil {
			t.Fatalf("enmime.ReadEnvelope failed: %v", err)
		}
		return env
	}

	// 1. No attachments
	found, _, total := analyseForExecutables(buildMultipartAttachmentEML())
	if found || total != 0 {
		t.Errorf("expected no attachments (found=false, total=0), got found=%v total=%d", found, total)
	}

	// 2. Safe attachments (.pdf, .png)
	found, _, total = analyseForExecutables(buildMultipartAttachmentEML("receipt.pdf", "photo.png"))
	if found || total != 2 {
		t.Errorf("expected safe attachments (found=false, total=2), got found=%v total=%d", found, total)
	}

	// 3. Dangerous extensions (.exe, .bat, .js, .vbs, .mobileconfig, .dmg, .sh)
	for _, dangerous := range []string{"invoice.exe", "setup.BAT", "payload.js", "macro.vbs", "profile.mobileconfig", "installer.dmg", "run.sh"} {
		found, msg, total := analyseForExecutables(buildMultipartAttachmentEML("notes.pdf", dangerous))
		if !found || total != 2 || !strings.Contains(msg, dangerous) {
			t.Errorf("expected %s to be flagged as dangerous (found=%v total=%d msg=%q)", dangerous, found, total, msg)
		}
	}
}

func TestPerformDomainAnalysis_AllBranches(t *testing.T) {
	db := seedTestCompanyDB(t)
	defer db.Close()

	runDomainCheck := func(domain, subdomain string) DomainAnalysisResult {
		var wg sync.WaitGroup
		ch := make(chan CheckResult, 1)
		var dbTime int64
		wg.Add(1)
		performDomainAnalysis(&wg, ch, db, domain, subdomain, &dbTime)
		wg.Wait()
		res := <-ch
		return res.Payload.(DomainAnalysisResult)
	}

	// 1. Free mail provider
	freeRes := runDomainCheck("gmail.com", "gmail.com")
	if freeRes.Status != "freeMailMatch" || freeRes.ScoreImpact != 12 {
		t.Errorf("expected freeMailMatch (+12), got %+v", freeRes)
	}

	// 2. Appointment booking notification provider (email.ola.godaddy.com subdomain on godaddy.com)
	apptRes := runDomainCheck("godaddy.com", "email.ola.godaddy.com")
	if apptRes.Status != "AppointmentNotification" || apptRes.ScoreImpact != 0 {
		t.Errorf("expected AppointmentNotification (0), got %+v", apptRes)
	}

	// 3. Exact corporate domain match
	exactRes := runDomainCheck("paypal.com", "mail.paypal.com")
	if exactRes.Status != "DomainExactMatch" || exactRes.ScoreImpact != 30 {
		t.Errorf("expected DomainExactMatch (+30), got %+v", exactRes)
	}

	// 4. Look-alike impersonation domain
	spoofRes := runDomainCheck("paypa1.com", "security.paypa1.com")
	if spoofRes.Status != "DomainImpersonation" || spoofRes.ScoreImpact != 0 || spoofRes.MatchedDomain != "paypal" {
		t.Errorf("expected DomainImpersonation against paypal (0), got %+v", spoofRes)
	}

	// 5. Unknown independent domain
	unknownRes := runDomainCheck("local-artisan-roasters.co.uk", "local-artisan-roasters.co.uk")
	if unknownRes.Status != "DomainNoSimilarity" || unknownRes.ScoreImpact != 17 {
		t.Errorf("expected DomainNoSimilarity (+17), got %+v", unknownRes)
	}
}

func TestCalculateFinalScores_DynamicMaxScoreAndPercentages(t *testing.T) {
	allOn := map[string]bool{
		"checkDomain":           true,
		"checkEmailSpoofing":    true,
		"checkUrls":             true,
		"checkAttachments":      true,
		"checkTextAnalysis":     true,
		"checkRenderedAnalysis": true,
	}
	initialMax := MaxScoreFor(allOn) // 30 + 20 + 10 + 3 + (3 + 20 + 25 + 4) = 115

	// Case 1: Clean email with NO phone numbers, NO URLs, and NO attachments.
	// Max score must deduct phone (-4), URLs (-10), and attachments (-3) => 115 - 17 = 98, yielding 98/98 = 100%.
	cleanMinimalData := map[string]interface{}{
		"domainAnalysis":     DomainAnalysisResult{Status: "DomainExactMatch", ScoreImpact: 30},
		"emailSpoofAnalysis": EmailSpoofAnalysisResult{Status: "Authentic", ScoreImpact: 20},
		"urlAnalysis":        URLAnalysisResult{Status: "Clean", ScoreImpact: 0},
		"executableAnalysis": ExecutableAnalysisResult{Found: false, AttachmentCount: 0, ScoreImpact: 0},
		"textAnalysis": ContentAnalysisResult{
			CompanyIdentification: CompanyIdentificationResult{Identified: true, ScoreImpact: 3},
			CompanyVerification:   CompanyVerificationResult{Verified: true, ScoreImpact: 20},
			RealismAnalysis:       RealismAnalysisResult{IsRealistic: true, ScoreImpact: 25},
			ContactMethodAnalysis: ContactMethodResult{PhoneNumbers: nil, ScoreImpact: 0},
		},
		"renderedAnalysis": ContentAnalysisResult{
			CompanyIdentification: CompanyIdentificationResult{Identified: true, ScoreImpact: 3},
			CompanyVerification:   CompanyVerificationResult{Verified: true, ScoreImpact: 20},
			RealismAnalysis:       RealismAnalysisResult{IsRealistic: true, ScoreImpact: 25},
			ContactMethodAnalysis: ContactMethodResult{PhoneNumbers: nil, ScoreImpact: 0},
		},
	}

	scores := calculateFinalScores(cleanMinimalData, initialMax)
	if scores.MaxPossibleScore != 98 {
		t.Errorf("expected adjusted MaxPossibleScore=98, got %v", scores.MaxPossibleScore)
	}
	if scores.NormalPercentage != 100 || scores.RenderedPercentage != 100 {
		t.Errorf("expected 100%% normal & rendered scores, got normal=%v rendered=%v", scores.NormalPercentage, scores.RenderedPercentage)
	}

	// Case 2: High-risk phishing email with malicious URL and dangerous attachment (0/111 = 0%).
	phishData := map[string]interface{}{
		"domainAnalysis":     DomainAnalysisResult{Status: "DomainImpersonation", ScoreImpact: 0},
		"emailSpoofAnalysis": EmailSpoofAnalysisResult{Status: "Spoofed", ScoreImpact: 0},
		"urlAnalysis": URLAnalysisResult{
			Status:         "MaliciousURLsDetected",
			MaliciousCount: 1,
			UrlVerdicts:    []Verdict{{Score: 8, FinalDecision: true}},
			ScoreImpact:    0,
		},
		"executableAnalysis": ExecutableAnalysisResult{Found: true, AttachmentCount: 1, ScoreImpact: 0},
		"textAnalysis": ContentAnalysisResult{
			RealismAnalysis: RealismAnalysisResult{IsRealistic: false, ScoreImpact: 0},
		},
	}
	phishScores := calculateFinalScores(phishData, initialMax)
	if phishScores.FinalScoreNormal != 0 || phishScores.NormalPercentage != 0 {
		t.Errorf("expected 0 score for phishing email, got %+v", phishScores)
	}
}

func TestStreamEmailHandler_EndToEndSSE(t *testing.T) {
	// Set up an isolated temporary SQLite database for end-to-end handler execution.
	dbDir := t.TempDir()
	testDBFile := filepath.Join(dbDir, "e2e_wikidata.db")
	db, err := sql.Open("sqlite", testDBFile)
	if err != nil {
		t.Fatalf("open e2e sqlite db: %v", err)
	}
	_, err = db.Exec(`
		CREATE TABLE websites (item TEXT, item_label TEXT, website TEXT, type_label TEXT, domain TEXT, subdomain TEXT, PRIMARY KEY (item, website));
		CREATE TABLE allow_list (word TEXT PRIMARY KEY);
		CREATE TABLE protected_brands (sld TEXT PRIMARY KEY, sensitivity INTEGER DEFAULT 2);
		INSERT INTO websites VALUES ('Q2', 'PayPal', 'https://paypal.com', 'Company', 'paypal.com', NULL);
		INSERT INTO protected_brands VALUES ('paypal', 2);
	`)
	_ = db.Close()
	if err != nil {
		t.Fatalf("seed e2e sqlite db: %v", err)
	}

	// Local HTTP server acting as link target (so redirect resolution is 100% local and instant).
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer targetSrv.Close()

	cleanURL := targetSrv.URL + "/account-summary"
	maliciousURL := targetSrv.URL + "/steal-credentials"
	sensitiveResetURL := targetSrv.URL + "/auth/reset-password?token=one-time-secret"

	encClean := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString([]byte(cleanURL))
	encMal := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString([]byte(maliciousURL))
	var vtScannedPaths []string
	var vtMu sync.Mutex

	mockVT := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vtMu.Lock()
		vtScannedPaths = append(vtScannedPaths, r.URL.Path)
		vtMu.Unlock()

		switch {
		case strings.HasSuffix(r.URL.Path, "/urls/"+encClean):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"attributes": map[string]interface{}{
						"last_analysis_stats":   map[string]int{"harmless": 70, "malicious": 0, "suspicious": 0, "undetected": 10},
						"last_analysis_results": map[string]interface{}{},
					},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/urls/"+encMal):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"attributes": map[string]interface{}{
						"last_analysis_stats": map[string]int{"harmless": 5, "malicious": 9, "suspicious": 2, "undetected": 10},
						"last_analysis_results": map[string]interface{}{
							"PhishTank": map[string]string{"category": "malicious"},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockVT.Close()

	origDBPath, origVTBase, origVTKey, origURLScanOn := companyDBPath, vtAPIBaseURL, VTotalAPIKey, isURLScanEnabled
	companyDBPath = testDBFile
	vtAPIBaseURL = mockVT.URL
	VTotalAPIKey = "test-vt-key"
	isURLScanEnabled = true
	defer func() {
		companyDBPath = origDBPath
		vtAPIBaseURL = origVTBase
		VTotalAPIKey = origVTKey
		isURLScanEnabled = origURLScanOn
	}()

	postEML := func(query string, rawEML string) (*httptest.ResponseRecorder, map[string][]json.RawMessage) {
		b64 := base64.StdEncoding.EncodeToString([]byte(rawEML))
		req := httptest.NewRequest(http.MethodPost, "/process-eml-stream?"+query, bytes.NewBufferString(b64))
		req.RemoteAddr = "127.0.0.1:54321"
		rec := httptest.NewRecorder()
		streamEmailHandler(rec, req)
		return rec, parseSSEStream(t, rec.Body.String())
	}

	// --- Scenario A: Legitimate Authenticated Brand Email -> 100% Safe ---
	legitEML := strings.Join([]string{
		"From: PayPal Service <service@paypal.com>",
		"To: user@example.org",
		"Subject: Your monthly statement is ready",
		"Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=paypal.com; dkim=pass header.i=@paypal.com; dmarc=pass",
		"MIME-Version: 1.0",
		`Content-Type: multipart/mixed; boundary="LEGIT_MIX"`,
		"",
		"--LEGIT_MIX",
		`Content-Type: text/html; charset="UTF-8"`,
		"",
		fmt.Sprintf(`<html><body><p>View your statement at <a href=%q>Account Summary</a>.</p></body></html>`, cleanURL),
		"--LEGIT_MIX",
		`Content-Type: application/pdf; name="statement.pdf"`,
		"Content-Transfer-Encoding: base64",
		`Content-Disposition: attachment; filename="statement.pdf"`,
		"",
		tinyPNGBase64,
		"--LEGIT_MIX--",
		"",
	}, "\r\n")

	recLegit, evLegit := postEML("checkTextAnalysis=false&checkRenderedAnalysis=false&rerun=true", legitEML)
	if ct := recLegit.Header().Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("expected Content-Type text/event-stream, got %q", ct)
	}
	for _, requiredEvent := range []string{"maxScore", "domainAnalysis", "emailSpoofAnalysis", "urlScanStarted", "urlScanResult", "urlAnalysis", "executableAnalysis", "requestedActionAnalysis", "finalScores"} {
		if len(evLegit[requiredEvent]) == 0 {
			t.Errorf("Scenario A missing expected SSE event %q", requiredEvent)
		}
	}
	var legitFinal ScoreResult
	if err := json.Unmarshal(evLegit["finalScores"][0], &legitFinal); err != nil {
		t.Fatalf("unmarshal legit finalScores: %v", err)
	}
	if legitFinal.NormalPercentage != 100 {
		t.Errorf("expected 100%% score for legitimate authenticated email, got %.1f%% (%+v)", legitFinal.NormalPercentage, legitFinal)
	}

	// --- Scenario B: Spoofed Phishing Email with Malicious Link & .exe Attachment -> 0% High Risk ---
	phishEML := strings.Join([]string{
		"From: PayPal Security <security@paypa1.com>",
		"To: victim@example.org",
		"Subject: Urgent: Account Suspended",
		"Authentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail",
		"MIME-Version: 1.0",
		`Content-Type: multipart/mixed; boundary="PHISH_MIX"`,
		"",
		"--PHISH_MIX",
		`Content-Type: text/html; charset="UTF-8"`,
		"",
		fmt.Sprintf(`<html><body><p>Log in immediately: <a href=%q>Restore Access</a></p></body></html>`, maliciousURL),
		"--PHISH_MIX",
		`Content-Type: application/octet-stream; name="SecurityUpdate.exe"`,
		"Content-Transfer-Encoding: base64",
		`Content-Disposition: attachment; filename="SecurityUpdate.exe"`,
		"",
		tinyPNGBase64,
		"--PHISH_MIX--",
		"",
	}, "\r\n")

	_, evPhish := postEML("checkTextAnalysis=false&checkRenderedAnalysis=false&rerun=true", phishEML)
	var phishDomain DomainAnalysisResult
	_ = json.Unmarshal(evPhish["domainAnalysis"][0], &phishDomain)
	if phishDomain.Status != "DomainImpersonation" {
		t.Errorf("expected DomainImpersonation on paypa1.com, got %+v", phishDomain)
	}
	var phishURL URLAnalysisResult
	_ = json.Unmarshal(evPhish["urlAnalysis"][0], &phishURL)
	if phishURL.Status != "MaliciousURLsDetected" || phishURL.MaliciousCount != 1 {
		t.Errorf("expected MaliciousURLsDetected (count=1), got %+v", phishURL)
	}
	var phishExec ExecutableAnalysisResult
	_ = json.Unmarshal(evPhish["executableAnalysis"][0], &phishExec)
	if !phishExec.Found {
		t.Errorf("expected SecurityUpdate.exe to be flagged, got %+v", phishExec)
	}
	var phishFinal ScoreResult
	_ = json.Unmarshal(evPhish["finalScores"][0], &phishFinal)
	if phishFinal.NormalPercentage != 0 {
		t.Errorf("expected 0%% score for phishing email, got %.1f%%", phishFinal.NormalPercentage)
	}

	// --- Scenario C: Transactional Password-Reset Email -> Sensitive Link Skipped (Never Detonated on VT) ---
	vtMu.Lock()
	vtScannedPaths = nil
	vtMu.Unlock()

	resetEML := strings.Join([]string{
		"From: PayPal Accounts <noreply@paypal.com>",
		"To: user@example.org",
		"Subject: Reset your password",
		"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass",
		"MIME-Version: 1.0",
		`Content-Type: text/html; charset="UTF-8"`,
		"",
		fmt.Sprintf(`<html><body><p><a href=%q>Reset your password</a></p></body></html>`, sensitiveResetURL),
		"",
	}, "\r\n")

	_, evReset := postEML("checkTextAnalysis=false&checkRenderedAnalysis=false&rerun=true", resetEML)
	var resetURLRes URLAnalysisResult
	_ = json.Unmarshal(evReset["urlAnalysis"][0], &resetURLRes)
	if resetURLRes.SkippedSensitiveCount != 1 || len(resetURLRes.SkippedURLs) != 1 {
		t.Errorf("expected 1 skipped sensitive password-reset link, got %+v", resetURLRes)
	}
	vtMu.Lock()
	scannedDuringReset := len(vtScannedPaths)
	vtMu.Unlock()
	if scannedDuringReset != 0 {
		t.Errorf("expected sensitive password-reset link NOT to be sent to VirusTotal, but VT received %d requests", scannedDuringReset)
	}
	var resetAction RequestedActionAnalysisResult
	_ = json.Unmarshal(evReset["requestedActionAnalysis"][0], &resetAction)
	if !resetAction.IsRequestedAction || resetAction.Category != "password reset" {
		t.Errorf("expected requestedActionAnalysis password reset, got %+v", resetAction)
	}

	// --- Scenario D: Query Toggles Disable Selected Checks ---
	_, evToggled := postEML("checkDomain=false&checkUrls=false&checkAttachments=false&checkTextAnalysis=false&checkRenderedAnalysis=false", resetEML)
	for _, disabledEvent := range []string{"domainAnalysis", "urlAnalysis", "executableAnalysis"} {
		if len(evToggled[disabledEvent]) != 0 {
			t.Errorf("expected disabled event %q not to be emitted", disabledEvent)
		}
	}
	if len(evToggled["emailSpoofAnalysis"]) != 1 {
		t.Errorf("expected enabled emailSpoofAnalysis to still run")
	}
}
