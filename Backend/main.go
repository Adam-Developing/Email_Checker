package main

import (
	"bufio"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jhillyerd/enmime"
	"golang.org/x/net/context"
	"golang.org/x/net/html"
	"golang.org/x/term"

	_ "github.com/glebarez/sqlite"
	"github.com/joho/godotenv"
)

type URLScanUpdate struct {
	URL           string `json:"url"`
	FinalDecision bool   `json:"finalDecision"`
	Report        string `json:"report"`
	Error         string `json:"error,omitempty"`
}

type URLScanStartInfo struct {
	Total       int          `json:"total"`
	Urls        []string     `json:"urls,omitempty"`
	SkippedURLs []SkippedURL `json:"skippedURLs,omitempty"`
}

type DomainAnalysisResult struct {
	Status           string `json:"status"`
	Message          string `json:"message"`
	MatchedDomain    string `json:"matchedDomain"`
	ScoreImpact      int    `json:"scoreImpact"`
	SuspectSubdomain string `json:"suspectSubdomain"` // Added for context
}
type SkippedURL struct {
	URL      string `json:"url"`
	Category string `json:"category"`
}

type URLAnalysisResult struct {
	Status                  string       `json:"status"`
	Message                 string       `json:"message"`
	MaliciousCount          int          `json:"maliciousCount"`
	ScoreImpact             int          `json:"scoreImpact"`
	UrlVerdicts             []Verdict    `json:"urlVerdicts"` // Embed verdicts
	SkippedSensitiveCount   int          `json:"skippedSensitiveCount,omitempty"`
	SkippedSensitiveReasons []string     `json:"skippedSensitiveReasons,omitempty"`
	SkippedURLs             []SkippedURL `json:"skippedURLs,omitempty"`
}
type ExecutableAnalysisResult struct {
	Found           bool   `json:"found"`
	Message         string `json:"message"`
	ScoreImpact     int    `json:"scoreImpact"`
	AttachmentCount int    `json:"attachmentCount"`
}
type EmailSpoofAnalysisResult struct {
	Status         string `json:"status"`
	Message        string `json:"message"`
	ScoreImpact    int    `json:"scoreImpact"`
	SPF            string `json:"spf,omitempty"`
	DKIM           string `json:"dkim,omitempty"`
	DMARC          string `json:"dmarc,omitempty"`
	CompAuth       string `json:"compAuth,omitempty"`
	DMARCPolicy    string `json:"dmarcPolicy,omitempty"`
	HasSPFRecord   bool   `json:"hasSpfRecord"`
	HasDMARCRecord bool   `json:"hasDmarcRecord"`
	SenderDomain   string `json:"senderDomain,omitempty"`
	AuthenticMTA   string `json:"authenticMta,omitempty"`
}
type CompanyIdentificationResult struct {
	Identified  bool   `json:"identified"`
	Name        string `json:"name,omitempty"`
	ScoreImpact int    `json:"scoreImpact"`
}
type CompanyVerificationResult struct {
	Verified    bool   `json:"verified"`
	Message     string `json:"message"`
	ScoreImpact int    `json:"scoreImpact"`
}
type ActionAnalysisResult struct {
	ActionRequired bool   `json:"actionRequired"`
	Action         string `json:"action"`
}
type RealismAnalysisResult struct {
	IsRealistic bool   `json:"isRealistic"`
	Reason      string `json:"reason"`
	ScoreImpact int    `json:"scoreImpact"`
}
type PhoneNumbersValidation struct {
	PhoneNumber string `json:"phoneNumber"`
	IsValid     bool   `json:"isValid"`
}
type ContactMethodResult struct {
	PhoneNumbers []PhoneNumbersValidation `json:"phoneNumbers"`
	ScoreImpact  int                      `json:"scoreImpact"`
}
type ContentAnalysisResult struct {
	CompanyIdentification CompanyIdentificationResult `json:"companyIdentification"`
	CompanyVerification   CompanyVerificationResult   `json:"companyVerification"`
	ActionAnalysis        ActionAnalysisResult        `json:"actionAnalysis"`
	Summary               string                      `json:"summary"`
	RealismAnalysis       RealismAnalysisResult       `json:"realismAnalysis"`
	ContactMethodAnalysis ContactMethodResult         `json:"contactMethodAnalysis"`
	OverallAssessment     string                      `json:"overallAssessment,omitempty"`
	Error                 string                      `json:"error,omitempty"`
}

type ScoreResult struct {
	BaseScore          int                            `json:"baseScore"`
	FinalScoreNormal   int                            `json:"finalScoreNormal"`
	FinalScoreRendered int                            `json:"finalScoreRendered"`
	MaxPossibleScore   float64                        `json:"maxPossibleScore"`
	NormalPercentage   float64                        `json:"normalPercentage"`
	RenderedPercentage float64                        `json:"renderedPercentage"`
	EnabledChecks      map[string]bool                `json:"enabledChecks,omitempty"`
	RequestedAction    *RequestedActionAnalysisResult `json:"requestedAction,omitempty"`
}

// Struct for streaming individual check results
type CheckResult struct {
	EventName string      `json:"eventName"`
	Payload   interface{} `json:"payload"`
}

// --- Global Variables & Existing Functions ---

type headerRoundTripper struct {
	headers  http.Header
	delegate http.RoundTripper
}

func (h *headerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	for k, v := range h.headers {
		if req.Header.Get(k) == "" {
			req.Header[k] = v
		}
	}
	return h.delegate.RoundTrip(req)
}

const defaultAIModel = "gemini-2.5-flash-lite"

func init() {
	setupDependencies()
	if err := godotenv.Load(); err != nil {
		log.Printf(".env file not found: %v\n", err)
	}
	geminiKey = os.Getenv("GEMINI_API_KEY")
	aiModel = strings.TrimSpace(os.Getenv("AI_MODEL"))
	if aiModel == "" {
		aiModel = defaultAIModel
	}
	googleSearchAPIKey = os.Getenv("GOOGLE_SEARCH_API_KEY")
	googleSearchCX = os.Getenv("GOOGLE_SEARCH_CX")
	mainPrompt = os.Getenv("MAIN_PROMPT")
	if strings.TrimSpace(mainPrompt) == "" {
		mainPrompt = "Please identify the claimed organization (or UNKNOWN if none), and summarize what the sender wants in one short sentence. Evaluate whether the email looks authentic using plain, simple, and unambiguous language. Do not penalize or flag emails for using third-party services, auth providers, or redirect/tracking links (e.g. Supabase, Firebase, Auth0, click trackers), as these are common industry practice. Keep all reasons very short and concise (under 15 words). Provide realisticReason explaining the presentation and branding, and provide overallAssessment giving a general, short and concise safety evaluation for the whole email (under 15 words), rather than focusing on a single category."
	}
	URLScanAPIKey = os.Getenv("URLSCAN_API_KEY")
	VTotalAPIKey = os.Getenv("VTotal_API_KEY")
	// Enabled by default; set URLSCAN_ENABLED=FALSE in .env to disable URL scanning.
	isURLScanEnabled = !strings.EqualFold(strings.TrimSpace(os.Getenv("URLSCAN_ENABLED")), "FALSE")
}

func askForConfirmation(question string) bool {
	// If an environment variable explicitly requests automatic installs, honor it.
	if strings.ToLower(strings.TrimSpace(os.Getenv("AUTO_INSTALL_DEPS"))) == "true" {
		log.Printf("AUTO_INSTALL_DEPS=true - auto-confirming: %s", question)
		return true
	}

	// If not running interactively, do not block; default to not installing.
	if !isInteractive() {
		log.Printf("Non-interactive environment - skipping prompt for: %s", question)
		return false
	}

	reader := bufio.NewReader(os.Stdin)
	fmt.Printf("%s [y/N]: ", question)

	response, err := reader.ReadString('\n')
	if err != nil {
		return false
	}

	response = strings.ToLower(strings.TrimSpace(response))
	return response == "y" || response == "yes"
}

// isInteractive reports whether stdin is a terminal. If false, prompts should not be used.
func isInteractive() bool {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return true
	}
	return false
}

var (
	geminiKey          string
	aiModel            string
	googleSearchAPIKey string
	googleSearchCX     string
	mainPrompt         string
	URLScanAPIKey      string
	VTotalAPIKey       string
	isURLScanEnabled   bool
)

var emailPath = "TestEmails"

// appointmentDomains is a slice of sender domains that are known to send
// appointment/booking notifications. Add domains here to update behavior.
var appointmentDomains = []string{
	"email.ola.godaddy.com",
}

// appointmentMessage is shown when an email is from one of the appointmentDomains.
const appointmentMessage = "This email is designed for recipients who have booked an appointment on a website. If you have not made an appointment or booking, please be cautious when clicking links or opening attachments."

// domainInList is a small helper to check if a domain exists in a slice (case-insensitive)
func domainInList(domain string, list []string) bool {
	domain = strings.TrimSpace(strings.ToLower(domain))
	for _, d := range list {
		if strings.ToLower(strings.TrimSpace(d)) == domain {
			return true
		}
	}
	return false
}

const sqliteMagicHeader = "SQLite format 3\x00"

func isGitLFSPointer(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	var buf [64]byte
	n, _ := io.ReadFull(f, buf[:])
	return strings.HasPrefix(string(buf[:n]), "version https://git-lfs.github.com/spec/")
}

func isValidSQLiteDatabase(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() < 4096 {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	var header [16]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return false
	}
	return string(header[:]) == sqliteMagicHeader
}

func findWorkingPython3() (string, []string, error) {
	candidates := []struct {
		bin  string
		args []string
	}{
		{"python3", nil},
		{"python", nil},
		{"py", []string{"-3"}},
	}
	for _, c := range candidates {
		if _, err := exec.LookPath(c.bin); err != nil {
			continue
		}
		probeArgs := append([]string{}, c.args...)
		probeArgs = append(probeArgs, "-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)")
		if err := exec.Command(c.bin, probeArgs...).Run(); err == nil {
			return c.bin, c.args, nil
		}
	}
	return "", nil, fmt.Errorf("Python 3.8+ was not found in PATH")
}

func ensureCompanyDatabase(dbPath string) error {
	if isValidSQLiteDatabase(dbPath) {
		return nil
	}

	if isGitLFSPointer(dbPath) {
		log.Printf("%s is a 134-byte Git LFS pointer (likely from a GitHub ZIP download). Automatically building full SQLite database via Build_Database.py...", dbPath)
	} else if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		log.Printf("%s is missing. Automatically building full SQLite database via Build_Database.py...", dbPath)
	} else {
		log.Printf("%s is not a valid SQLite database. Automatically rebuilding via Build_Database.py...", dbPath)
	}

	scriptPath := "Build_Database.py"
	if _, err := os.Stat(scriptPath); err != nil {
		if exePath, exeErr := os.Executable(); exeErr == nil {
			alt := filepath.Join(filepath.Dir(exePath), "Build_Database.py")
			if _, altErr := os.Stat(alt); altErr == nil {
				scriptPath = alt
			}
		}
	}
	if _, err := os.Stat(scriptPath); err != nil {
		return fmt.Errorf("%s is missing or a Git LFS pointer, and %s could not be found to regenerate it (run 'git lfs pull' or place %s in Backend/)", dbPath, scriptPath, dbPath)
	}

	pyBin, pyBaseArgs, err := findWorkingPython3()
	if err != nil {
		return fmt.Errorf("%s needs to be generated (missing or Git LFS pointer), but %v — install Python 3 and run 'python Build_Database.py', or run 'git lfs pull'", dbPath, err)
	}

	cmdArgs := append([]string{}, pyBaseArgs...)
	cmdArgs = append(cmdArgs, "-B", scriptPath, dbPath)
	cmd := exec.Command(pyBin, cmdArgs...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("automatic database generation via %s failed: %w", scriptPath, err)
	}
	if !isValidSQLiteDatabase(dbPath) {
		return fmt.Errorf("%s finished, but %s is still not a valid SQLite database", scriptPath, dbPath)
	}
	return nil
}

func verifyStartupRequirements() error {
	var issues []string

	if err := ensureCompanyDatabase("wikidata_websites4.db"); err != nil {
		issues = append(issues, err.Error())
	} else if !isValidSQLiteDatabase("wikidata_websites4.db") {
		issues = append(issues, "wikidata_websites4.db is missing or invalid (primary company/domain database)")
	}

	requiredEnv := []struct {
		value  string
		name   string
		reason string
	}{
		{geminiKey, "GEMINI_API_KEY", "Gemini content analysis"},
		{googleSearchAPIKey, "GOOGLE_SEARCH_API_KEY", "Google Custom Search"},
		{googleSearchCX, "GOOGLE_SEARCH_CX", "Google Custom Search CX"},
		{mainPrompt, "MAIN_PROMPT", "AI prompt instructions"},
	}
	for _, envVar := range requiredEnv {
		if strings.TrimSpace(envVar.value) == "" {
			issues = append(issues, fmt.Sprintf("environment variable %s is not set (%s)", envVar.name, envVar.reason))
		}
	}
	if isURLScanEnabled && strings.TrimSpace(VTotalAPIKey) == "" {
		issues = append(issues, "environment variable VTotal_API_KEY is not set (required when URLSCAN_ENABLED is TRUE)")
	}

	magickAliases := []string{"magick.exe"}
	if runtime.GOOS != "windows" {
		magickAliases = append(magickAliases, "convert")
	}

	requiredBinaries := []struct {
		name   string
		alias  []string
		reason string
	}{
		{"tesseract", []string{"tesseract.exe"}, "Tesseract OCR"},
		{"magick", magickAliases, "ImageMagick"},
		//{"chrome", []string{"google-chrome", "chromium", "msedge", "chrome.exe", "msedge.exe"}, "Chromium-based browser for chromedp"},
	}
	for _, bin := range requiredBinaries {
		if !commandExists(append([]string{bin.name}, bin.alias...)...) {
			issues = append(issues, fmt.Sprintf("missing executable for %s (tried %v)", bin.reason, append([]string{bin.name}, bin.alias...)))
		}
	}

	if len(issues) > 0 {
		return fmt.Errorf("startup requirements check failed:\n - %s", strings.Join(issues, "\n - "))
	}
	return nil
}

func commandExists(names ...string) bool {
	for _, name := range names {
		// 1. Check system PATH
		if _, err := exec.LookPath(name); err == nil {
			return true
		}

		// 2. Check current working directory explicitly
		if _, err := os.Stat(name); err == nil {
			return true
		}
	}
	return false
}

// --- Main Application Logic ---
func main() {
	if err := verifyStartupRequirements(); err != nil {
		log.Fatalf("%v", err)
	}
	requiredDirs := []string{emailPath, "attachments", "screenshots"}
	for _, dir := range requiredDirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			log.Fatalf("Failed to create essential directory %s: %v", dir, err)
		}
	}

	http.Handle("/process-eml-stream", enableCORS(http.HandlerFunc(streamEmailHandler)))
	port := "8080"
	log.Printf("Starting server on port %s...\n", port)
	if err := http.ListenAndServe(":"+port, nil); err != nil {
		log.Printf("Error starting server: %s\n", err)
	}
}

func enableCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Force-Rerun, X-Beta-VT-Threshold, Cache-Control")
		if r.Method == "OPTIONS" {
			return
		}
		next.ServeHTTP(w, r)
	})
}

var companyDBPath = "wikidata_websites4.db"

func isRerunRequest(r *http.Request) bool {
	return r.URL.Query().Get("rerun") == "true" ||
		r.URL.Query().Get("forceRerun") == "true" ||
		r.Header.Get("X-Force-Rerun") == "true" ||
		strings.Contains(r.Header.Get("Cache-Control"), "no-cache")
}

func streamEmailHandler(w http.ResponseWriter, r *http.Request) {
	// 1. Set headers for SSE
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported!", http.StatusInternalServerError)
		return
	}

	// Support beta VT threshold request override via header or query parameter
	reqCtx := r.Context()
	if betaHeader := r.Header.Get("X-Beta-VT-Threshold"); betaHeader != "" {
		reqCtx = WithVTBetaThreshold(reqCtx, strings.ToLower(betaHeader) == "true" || betaHeader == "1")
	} else if betaQuery := r.URL.Query().Get("beta_vt_threshold"); betaQuery != "" {
		reqCtx = WithVTBetaThreshold(reqCtx, strings.ToLower(betaQuery) == "true" || betaQuery == "1")
	} else if betaQuery := r.URL.Query().Get("betaThreshold"); betaQuery != "" {
		reqCtx = WithVTBetaThreshold(reqCtx, strings.ToLower(betaQuery) == "true" || betaQuery == "1")
	}
	r = r.WithContext(reqCtx)

	// 2. Initial file processing
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			log.Printf("Error closing request body: %v", err)
		}
	}(r.Body)

	base64Data, err := io.ReadAll(r.Body)
	if err != nil {
		log.Printf("Error reading request body: %v", err)
		return
	}
	// Create a unique sandbox directory for this entire request.
	sandboxDir, err := os.MkdirTemp("", "email-checker-*")
	if err != nil {
		http.Error(w, "Failed to create sandbox directory", http.StatusInternalServerError)
		log.Printf("Error creating sandbox dir: %v", err)
		return
	}
	// defer to GUARANTEE the entire sandbox is deleted when the handler finishes.
	defer func(path string) {
		err := os.RemoveAll(path)
		if err != nil {
			log.Printf("Error removing sandbox dir: %v", err)
		}
	}(sandboxDir)

	emlData, err := base64.StdEncoding.DecodeString(string(base64Data))
	if err != nil {
		log.Printf("Error decoding base64 data: %v", err)
		return
	}
	fileName := filepath.Join(sandboxDir, "original.eml")
	if err := os.WriteFile(fileName, emlData, 0644); err != nil {
		log.Printf("Error writing temp eml file: %v", err)
		return
	}

	env, fileName, Email, err := parseEmail(fileName, sandboxDir)
	if err != nil {
		log.Printf("Error parsing email: %v", err)
		http.Error(w, "failed to parse email", http.StatusBadRequest)
		return
	}

	// Channel for final results from each main analysis function
	resultsChan := make(chan CheckResult)
	// This channel will safely handle all messages sent to the client.
	eventChan := make(chan CheckResult)

	// Start a single "writer" goroutine. It safely listens on eventChan and writes to the client.
	// 1. Create a WaitGroup specifically for the writer goroutine.
	var writerWg sync.WaitGroup
	writerWg.Add(1) // We have one writer goroutine to wait for.

	go func() {
		// 2. Ensure Done is called when this goroutine exits.
		defer writerWg.Done()

		for event := range eventChan {
			jsonData, err := json.Marshal(event.Payload)
			if err != nil {
				log.Printf("Error marshalling event data for %s: %v", event.EventName, err)
				continue
			}
			_, err = fmt.Fprintf(w, "event: %s\n", event.EventName)
			if err != nil {
				log.Printf("Error writing event name for %s: %v", event.EventName, err)
			}
			_, err = fmt.Fprintf(w, "data: %s\n\n", jsonData)
			if err != nil {
				log.Printf("Error writing event data for %s: %v", event.EventName, err)
			}
			flusher.Flush()
		}
	}()

	enabledChecks := map[string]bool{
		"checkDomain":           r.URL.Query().Get("checkDomain") != "false",
		"checkEmailSpoofing":    r.URL.Query().Get("checkEmailSpoofing") != "false",
		"checkUrls":             r.URL.Query().Get("checkUrls") != "false",
		"checkAttachments":      r.URL.Query().Get("checkAttachments") != "false",
		"checkTextAnalysis":     r.URL.Query().Get("checkTextAnalysis") != "false",
		"checkRenderedAnalysis": r.URL.Query().Get("checkRenderedAnalysis") != "false",
	}

	isRerun := isRerunRequest(r)

	if isRerun {
		log.Println("Rerun requested by client. Bypassing cached results.")
	}

	maxScore := MaxScoreFor(enabledChecks)
	eventChan <- CheckResult{
		EventName: "maxScore",
		Payload:   map[string]interface{}{"maxScore": maxScore, "enabledChecks": enabledChecks},
	}

	db, err := sql.Open("sqlite", companyDBPath)
	if err != nil {
		log.Printf("Database connection failed: %v", err)
		close(resultsChan)
		close(eventChan)
		return
	}
	defer func(db *sql.DB) {
		err := db.Close()
		if err != nil {
			log.Printf("Error closing database connection: %v", err)
		}
	}(db)

	var totalDatabaseReadTimeNanos int64
	// Legacy fields kept for backward compatibility
	userIP := getIPAddress(r)
	countryCode, err := getCountryCodeFromIP(userIP)
	if err != nil {
		log.Printf("Could not determine country for IP %s: %v. Proceeding without localization.", userIP, err)
		countryCode = "gb"
	}

	var analysisWg sync.WaitGroup
	activeChecks := 0
	if enabledChecks["checkDomain"] {
		analysisWg.Add(1)
		activeChecks++
		go performDomainAnalysis(&analysisWg, resultsChan, db, Email.Domain, Email.subDomain, &totalDatabaseReadTimeNanos)
	}
	if enabledChecks["checkEmailSpoofing"] {
		analysisWg.Add(1)
		activeChecks++
		go performEmailSpoofAnalysis(&analysisWg, resultsChan, env, Email)
	}
	if enabledChecks["checkUrls"] {
		analysisWg.Add(1)
		activeChecks++
		go performURLAnalysis(&analysisWg, resultsChan, eventChan, r.Context(), Email, isRerun)
	}
	if enabledChecks["checkAttachments"] {
		analysisWg.Add(1)
		activeChecks++
		go performExecutableAnalysis(&analysisWg, resultsChan, env)
	}
	if enabledChecks["checkTextAnalysis"] {
		analysisWg.Add(1)
		activeChecks++
		go func() {
			err := performTextAnalysis(&analysisWg, resultsChan, fileName, db, &totalDatabaseReadTimeNanos, sandboxDir, countryCode, Email)
			if err != nil {
				log.Printf("Text analysis failed: %v", err)
			}
		}()
	}
	if enabledChecks["checkRenderedAnalysis"] {
		analysisWg.Add(1)
		activeChecks++
		go performRenderedAnalysis(&analysisWg, resultsChan, fileName, env, db, &totalDatabaseReadTimeNanos, sandboxDir, countryCode, Email)
	}
	analysisWg.Add(1)
	activeChecks++
	go performRequestedActionAnalysis(&analysisWg, resultsChan, Email)
	if activeChecks == 0 {
		close(resultsChan)
	} else {
		go func() {
			analysisWg.Wait()
			close(resultsChan)
		}()
	}

	allCheckData := make(map[string]interface{})
	for result := range resultsChan {
		allCheckData[result.EventName] = result.Payload
		eventChan <- result
	}

	scores := calculateFinalScores(allCheckData, maxScore)
	scores.EnabledChecks = enabledChecks
	eventChan <- CheckResult{EventName: "finalScores", Payload: scores}

	close(eventChan)

	// 3. Wait for the writer goroutine to finish before the handler returns.
	writerWg.Wait()

	log.Println("Streaming complete for request.")
}

// --- Analysis Functions (Refactored to send results to a channel) ---

func performDomainAnalysis(wg *sync.WaitGroup, ch chan<- CheckResult, db *sql.DB, domain, subdomain string, dbTime *int64) {
	defer wg.Done()
	trustedProviders := map[string]struct{}{
		"gmail.com":      {},
		"googlemail.com": {},
		"outlook.com":    {},
		"hotmail.com":    {},
		"yahoo.com":      {},
		"aol.com":        {},
		"icloud.com":     {},
		"protonmail.com": {},
		"zoho.com":       {},
		"mail.ru":        {},
		// note: email.ola.godaddy.com intentionally removed from this free-mail list
	}

	// Special handling for appointment/booking notification domains (matches either root domain or sender subdomain)
	if domainInList(domain, appointmentDomains) || domainInList(subdomain, appointmentDomains) {
		result := DomainAnalysisResult{
			Status:           "AppointmentNotification",
			Message:          appointmentMessage,
			MatchedDomain:    domain,
			ScoreImpact:      0,
			SuspectSubdomain: subdomain,
		}
		ch <- CheckResult{EventName: "domainAnalysis", Payload: result}
		return // Exit early, skipping the database check
	}

	if _, isTrusted := trustedProviders[domain]; isTrusted {
		// Find the freemail check to get its impact
		var freeMailCheck Check
		for _, c := range AllChecks {
			if c.Name == "freeMailMatch" {
				freeMailCheck = c
				break
			}
		}

		result := DomainAnalysisResult{
			Status:           "freeMailMatch",
			Message:          "Domain is from a free mail provider.",
			ScoreImpact:      freeMailCheck.Impact,
			MatchedDomain:    domain,
			SuspectSubdomain: subdomain,
		}
		ch <- CheckResult{EventName: "domainAnalysis", Payload: result}
		return // Exit early, skipping the database check
	}

	startDbRead := time.Now()
	domainReal, matchedDomain, err := checkDomainReal(db, domain)
	atomic.AddInt64(dbTime, time.Since(startDbRead).Nanoseconds())
	if err != nil {
		log.Printf("Domain analysis failed: %v", err)
		ch <- CheckResult{EventName: "domainAnalysis", Payload: DomainAnalysisResult{
			Status:           "Error",
			Message:          fmt.Sprintf("Domain analysis failed: %v", err),
			MatchedDomain:    "",
			ScoreImpact:      0,
			SuspectSubdomain: subdomain,
		}}
		return
	}

	result := DomainAnalysisResult{MatchedDomain: matchedDomain, SuspectSubdomain: subdomain}
	switch domainReal {
	case 0:
		result.Status = "DomainImpersonation"
		result.Message = fmt.Sprintf("A similar domain '%s' is in the known database.", matchedDomain)
		for _, c := range AllChecks {
			if c.Name == "DomainImpersonation" {
				result.ScoreImpact = c.Impact
				break
			}
		}
	case 1:
		result.Status = "DomainExactMatch"
		result.Message = "Domain is in the known database."
		for _, c := range AllChecks {
			if c.Name == "DomainExactMatch" {
				result.ScoreImpact = c.Impact
				break
			}
		}
	case 2:
		result.Status = "DomainNoSimilarity"
		result.Message = "Domain not in database, and no similarities found."
		for _, c := range AllChecks {
			if c.Name == "DomainNoSimilarity" {
				result.ScoreImpact = c.Impact
				break
			}
		}
	}
	ch <- CheckResult{EventName: "domainAnalysis", Payload: result}
}

func performURLAnalysis(wg *sync.WaitGroup, ch chan<- CheckResult, eventChan chan<- CheckResult, rCtx context.Context, Email EmailData, isRerun bool) {
	defer wg.Done()
	var check Check
	for _, c := range AllChecks {
		if c.Name == "MaliciousURLFound" {
			check = c
			break
		}
	}
	if !isURLScanEnabled {
		result := URLAnalysisResult{
			Status:      "Disabled",
			Message:     "Url analysis has been turned of by developer temporarily.",
			ScoreImpact: check.Impact, // No score impact when disabled
		}
		ch <- CheckResult{EventName: "urlAnalysis", Payload: result}
		return // Exit the function early
	}

	ctx, cancel := context.WithTimeout(rCtx, 3*time.Minute)
	defer cancel()
	// (URL extraction logic)
	uniqueURLs := make(map[string]struct{})
	ignoredExtensions := map[string]struct{}{
		".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".webp": {},
		".css": {}, ".svg": {}, ".woff": {}, ".woff2": {}, ".ttf": {}, ".js": {},
	}

	type skippedInfo struct {
		category string
	}
	skippedMap := make(map[string]skippedInfo)

	// 1. Process HTML Links (with anchor text)
	htmlLinks := extractLinksFromHTML(Email.HTML)
	for _, l := range htmlLinks {
		decodedURL := html.UnescapeString(strings.TrimSpace(l.URL))
		if !isScannableURL(decodedURL) {
			continue
		}
		if isSens, cat := checkSensitiveURL(decodedURL, l.Text); isSens {
			if _, exists := skippedMap[decodedURL]; !exists {
				skippedMap[decodedURL] = skippedInfo{category: cat}
			}
			continue // Skip sensitive links
		}
		if parsedURL, err := url.Parse(decodedURL); err == nil {
			if _, ignore := ignoredExtensions[strings.ToLower(filepath.Ext(parsedURL.Path))]; !ignore {
				uniqueURLs[decodedURL] = struct{}{}
			}
		}
	}

	// 2. Process Plain Text Links (no anchor text)
	textLinks := getURL(Email.Text)
	for _, u := range textLinks {
		decodedURL := html.UnescapeString(strings.TrimSpace(u))
		if !isScannableURL(decodedURL) {
			continue
		}
		if _, alreadySkipped := skippedMap[decodedURL]; alreadySkipped {
			continue
		}
		// Pass empty string for text, checking URL only
		if isSens, cat := checkSensitiveURL(decodedURL, ""); isSens {
			skippedMap[decodedURL] = skippedInfo{category: cat}
			continue
		}
		if parsedURL, err := url.Parse(decodedURL); err == nil {
			if _, ignore := ignoredExtensions[strings.ToLower(filepath.Ext(parsedURL.Path))]; !ignore {
				uniqueURLs[decodedURL] = struct{}{}
			}
		}
	}

	// Build deterministic list of skipped URLs and categories
	var skippedURLs []SkippedURL
	reasonSet := make(map[string]struct{})
	var skippedReasonsList []string

	for _, l := range htmlLinks {
		decodedURL := html.UnescapeString(strings.TrimSpace(l.URL))
		if info, ok := skippedMap[decodedURL]; ok {
			skippedURLs = append(skippedURLs, SkippedURL{URL: decodedURL, Category: info.category})
			if _, seen := reasonSet[info.category]; !seen && info.category != "" {
				reasonSet[info.category] = struct{}{}
				skippedReasonsList = append(skippedReasonsList, info.category)
			}
			delete(skippedMap, decodedURL)
		}
	}
	for _, u := range textLinks {
		decodedURL := html.UnescapeString(strings.TrimSpace(u))
		if info, ok := skippedMap[decodedURL]; ok {
			skippedURLs = append(skippedURLs, SkippedURL{URL: decodedURL, Category: info.category})
			if _, seen := reasonSet[info.category]; !seen && info.category != "" {
				reasonSet[info.category] = struct{}{}
				skippedReasonsList = append(skippedReasonsList, info.category)
			}
			delete(skippedMap, decodedURL)
		}
	}

	reasonsStr := strings.Join(skippedReasonsList, ", ")
	if reasonsStr == "" {
		reasonsStr = "sensitive action"
	}

	// Follow redirects concurrently for all unique URLs
	var finalURLsEmail []string
	finalUniqueURLs := make(map[string]struct{})
	var resolveMu sync.Mutex
	var resolveWg sync.WaitGroup

	for u := range uniqueURLs {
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

	for u := range finalUniqueURLs {
		finalURLsEmail = append(finalURLsEmail, u)
	}

	// Send urlScanStarted event to the central channel
	eventChan <- CheckResult{
		EventName: "urlScanStarted",
		Payload: URLScanStartInfo{
			Total:       len(finalURLsEmail),
			Urls:        finalURLsEmail,
			SkippedURLs: skippedURLs,
		},
	}
	var urlWg sync.WaitGroup
	verdictsChan := make(chan Verdict, len(finalURLsEmail))
	for _, u := range finalURLsEmail {
		urlWg.Add(1)
		go func(url string) {
			defer urlWg.Done()
			if v, err := checkURLsVTotal(ctx, url, isRerun); err == nil && v != nil {
				verdictsChan <- *v
				// Stream individual result back to the central event channel
				eventChan <- CheckResult{
					EventName: "urlScanResult",
					Payload:   URLScanUpdate{URL: url, FinalDecision: v.FinalDecision, Report: v.Report},
				}
			} else if err != nil {
				log.Printf("Error scanning URL %s: %v", url, err)
				// Stream error back to the central event channel
				eventChan <- CheckResult{
					EventName: "urlScanResult",
					Payload:   URLScanUpdate{URL: url, Error: err.Error()},
				}
			}
		}(u)
	}
	urlWg.Wait()
	close(verdictsChan)

	var verdicts []Verdict
	for v := range verdictsChan {
		verdicts = append(verdicts, v)
	}

	maliciousURLCount := 0
	for _, v := range verdicts {
		if v.FinalDecision {
			maliciousURLCount++
		}
	}

	result := URLAnalysisResult{
		UrlVerdicts:             verdicts,
		MaliciousCount:          maliciousURLCount,
		SkippedSensitiveCount:   len(skippedURLs),
		SkippedSensitiveReasons: skippedReasonsList,
		SkippedURLs:             skippedURLs,
	}
	if maliciousURLCount > 0 {
		result.Status = "MaliciousURLsDetected"
		result.ScoreImpact = 0 // No points if malicious URLs are found
		if len(skippedURLs) > 0 {
			result.Message = fmt.Sprintf("%d malicious URL(s) were detected. %d sensitive link(s) skipped (%s).", maliciousURLCount, len(skippedURLs), reasonsStr)
		} else {
			result.Message = fmt.Sprintf("%d malicious URL(s) were detected.", maliciousURLCount)
		}
	} else if len(verdicts) == 0 && len(skippedURLs) == 0 {
		result.Status = "Clean"
		result.ScoreImpact = 0
		result.Message = "No external links found in the email."
	} else {
		result.Status = "Clean"
		result.ScoreImpact = check.Impact
		if len(skippedURLs) > 0 {
			suffix := "to keep your link valid"
			if len(skippedURLs) > 1 {
				suffix = "to keep your links valid"
			}
			if len(verdicts) == 0 {
				if len(skippedURLs) == 1 {
					result.Message = fmt.Sprintf("1 sensitive link skipped (%s) %s.", reasonsStr, suffix)
				} else {
					result.Message = fmt.Sprintf("%d sensitive links skipped (%s) %s.", len(skippedURLs), reasonsStr, suffix)
				}
			} else {
				if len(skippedURLs) == 1 {
					result.Message = fmt.Sprintf("%d link(s) scanned clean. 1 sensitive link skipped (%s) %s.", len(verdicts), reasonsStr, suffix)
				} else {
					result.Message = fmt.Sprintf("%d link(s) scanned clean. %d sensitive links skipped (%s) %s.", len(verdicts), len(skippedURLs), reasonsStr, suffix)
				}
			}
		} else {
			result.Message = "No malicious URLs were found."
		}
	}
	ch <- CheckResult{EventName: "urlAnalysis", Payload: result}
}

func performExecutableAnalysis(wg *sync.WaitGroup, ch chan<- CheckResult, env *enmime.Envelope) {
	defer wg.Done()
	var check Check
	for _, c := range AllChecks {
		if c.Name == "ExecutableFileFound" {
			check = c
			break
		}
	}
	found, message, total := analyseForExecutables(env)
	result := ExecutableAnalysisResult{
		Found:           found,
		Message:         message,
		AttachmentCount: total,
	}
	if !found && total > 0 {
		result.ScoreImpact = check.Impact
	}
	ch <- CheckResult{EventName: "executableAnalysis", Payload: result}
}

func performEmailSpoofAnalysis(wg *sync.WaitGroup, ch chan<- CheckResult, env *enmime.Envelope, Email EmailData) {
	defer wg.Done()
	result := analyzeEmailSpoofing(env, Email)
	ch <- CheckResult{EventName: "emailSpoofAnalysis", Payload: result}
}

func performRequestedActionAnalysis(wg *sync.WaitGroup, ch chan<- CheckResult, Email EmailData) {
	defer wg.Done()
	result := analyzeRequestedAction(Email)
	ch <- CheckResult{EventName: "requestedActionAnalysis", Payload: result}
}

func performTextAnalysis(wg *sync.WaitGroup, ch chan<- CheckResult, fileName string, db *sql.DB, dbTime *int64, sandboxDir string, countryCode string, Email EmailData) (err error) {
	defer wg.Done()
	whoResult, err := whoTheyAre(true, fileName, sandboxDir, Email, "")
	if err != nil {
		log.Printf("Normal text analysis failed: %v", err)
		// Send an error payload instead of just returning
		ch <- CheckResult{
			EventName: "textAnalysis",
			Payload:   ContentAnalysisResult{Error: "Failed to analyse email content."},
		}
		return
	}
	var result ContentAnalysisResult
	populateContentAnalysis(&result, whoResult, db, dbTime, countryCode, Email)

	// Phone Number Validation (logic is the same as before)
	phoneNumbers := extractPhoneNumbersFromEmail(Email.Text + "\n" + Email.HTML)
	result.ContactMethodAnalysis.PhoneNumbers = []PhoneNumbersValidation{}
	if len(phoneNumbers) == 0 {
		result.ContactMethodAnalysis.ScoreImpact = 0
	} else {
		var scoreImpactApplied bool
		bannedWords := []string{"scam", "fraud", "warning"}
		for _, number := range phoneNumbers {
			isValid := false
			searchQuery := fmt.Sprintf("\"%s\"", number)
			if body, err := searchGoogle(searchQuery, countryCode); err == nil && string(body) != "" {
				var sr, sr2 GoogleSearchResult
				if json.Unmarshal(body, &sr) == nil && len(sr.Items) > 0 {
					if body2, err2 := searchGoogle(sr.Items[0].DisplayLink, countryCode); err2 == nil && string(body2) != "" {
						if json.Unmarshal(body2, &sr2) == nil && len(sr2.Items) > 0 {
							companyTitle := strings.ToLower(sr2.Items[0].Title)
							if whoResult.OrganizationName != "" && strings.Contains(companyTitle, strings.ToLower(whoResult.OrganizationName)) && !containsAny(companyTitle, bannedWords) {
								isValid = true
								if !scoreImpactApplied {
									for _, c := range AllChecks {
										if c.Name == "CorrectPhoneNumber" {
											result.ContactMethodAnalysis.ScoreImpact = c.Impact
											break
										}
									}
									scoreImpactApplied = true
								}
							}
						}
					}
				}
			}
			result.ContactMethodAnalysis.PhoneNumbers = append(result.ContactMethodAnalysis.PhoneNumbers, PhoneNumbersValidation{PhoneNumber: number, IsValid: isValid})
		}
	}

	ch <- CheckResult{EventName: "textAnalysis", Payload: result}
	return
}

func performRenderedAnalysis(wg *sync.WaitGroup, ch chan<- CheckResult, fileName string, env *enmime.Envelope, db *sql.DB, dbTime *int64, sandboxDir string, countryCode string, Email EmailData) {
	defer wg.Done()

	// Rendering logic
	fileNameImage, screenshotFileName := RenderEmailHTML(env, fileName, sandboxDir)
	renderEmailText := OCRImage(fileNameImage)

	var result ContentAnalysisResult
	if renderEmailText == "" {
		log.Println("No text extracted from rendered email.")
	} else {
		whoResult, err := whoTheyAre(false, fileName, sandboxDir, Email, screenshotFileName)
		if err != nil {
			log.Printf("Rendered text analysis failed: %v", err)
			ch <- CheckResult{
				EventName: "renderedAnalysis",
				Payload:   ContentAnalysisResult{Error: "Failed to analyse rendered email screenshot."},
			}
			return
		} else {
			populateContentAnalysis(&result, whoResult, db, dbTime, countryCode, Email)
			// Phone Number Validation (Rendered)
			phoneNumbers := extractPhoneNumbersFromEmail(renderEmailText)
			result.ContactMethodAnalysis.PhoneNumbers = []PhoneNumbersValidation{}
			if len(phoneNumbers) == 0 {
				result.ContactMethodAnalysis.ScoreImpact = 0
			} else {
				// (Same phone validation logic as text analysis)
				var scoreImpactApplied bool
				bannedWords := []string{"scam", "fraud", "warning"}
				for _, number := range phoneNumbers {
					isValid := false
					searchQuery := fmt.Sprintf("\"%s\"", number)
					if body, err := searchGoogle(searchQuery, countryCode); err == nil && string(body) != "" {
						var sr, sr2 GoogleSearchResult
						if json.Unmarshal(body, &sr) == nil && len(sr.Items) > 0 {
							if body2, err2 := searchGoogle(sr.Items[0].DisplayLink, countryCode); err2 == nil && string(body2) != "" {
								if json.Unmarshal(body2, &sr2) == nil && len(sr2.Items) > 0 {
									companyTitle := strings.ToLower(sr2.Items[0].Title)
									if whoResult.OrganizationName != "" && strings.Contains(companyTitle, strings.ToLower(whoResult.OrganizationName)) && !containsAny(companyTitle, bannedWords) {
										isValid = true
										if !scoreImpactApplied {
											for _, c := range AllChecks {
												if c.Name == "CorrectPhoneNumber" {
													result.ContactMethodAnalysis.ScoreImpact = c.Impact
													break
												}
											}
											scoreImpactApplied = true
										}
									}
								}
							}
						}
					}
					result.ContactMethodAnalysis.PhoneNumbers = append(result.ContactMethodAnalysis.PhoneNumbers, PhoneNumbersValidation{PhoneNumber: number, IsValid: isValid})
				}
			}
		}
	}
	ch <- CheckResult{EventName: "renderedAnalysis", Payload: result}
}

// Helper function remains the same
func populateContentAnalysis(result *ContentAnalysisResult, whoResult EmailAnalysis, db *sql.DB, dbTimeNanos *int64, countryCode string, Email EmailData) {
	normalizeRealismAnalysis(&whoResult)

	result.CompanyIdentification.Identified = whoResult.OrganizationFound
	result.CompanyIdentification.Name = whoResult.OrganizationName
	if whoResult.OrganizationFound {
		for _, c := range AllChecks {
			if c.Name == "CompanyIdentified" {
				result.CompanyIdentification.ScoreImpact = c.Impact
				break
			}
		}
		dbReadStart := time.Now()
		verified, err := verifyCompany(db, whoResult, countryCode, Email)
		atomic.AddInt64(dbTimeNanos, time.Since(dbReadStart).Nanoseconds())
		if err != nil {
			log.Printf("Error verifying company: %v", err)
		}
		result.CompanyVerification.Verified = verified
		if verified {
			for _, c := range AllChecks {
				if c.Name == "CompanyVerified" {
					result.CompanyVerification.ScoreImpact = c.Impact
					break
				}
			}
			result.CompanyVerification.Message = "The sender's domain aligns with the company they claim to be."
		} else {
			result.CompanyVerification.Message = "Could not verify the sender's domain against the identified company."
		}
	}

	result.ActionAnalysis.ActionRequired = whoResult.ActionRequired
	result.ActionAnalysis.Action = whoResult.Action
	result.Summary = whoResult.SummaryOfEmail

	result.RealismAnalysis.IsRealistic = whoResult.Realistic
	result.RealismAnalysis.Reason = whoResult.RealisticReason
	result.OverallAssessment = whoResult.OverallAssessment
	if whoResult.Realistic {
		for _, c := range AllChecks {
			if c.Name == "RealismCheck" {
				result.RealismAnalysis.ScoreImpact = c.Impact
				break
			}
		}
	}
}

// New function to calculate scores at the end
// main.go

func calculateFinalScores(data map[string]interface{}, maxScore float64) ScoreResult {
	var scores ScoreResult
	var baseScore int

	// Temporarily store the main analysis results to check for context
	var domainData DomainAnalysisResult
	var textData ContentAnalysisResult
	var renderedData ContentAnalysisResult

	// Track whether we actually have text / rendered results
	var hasTextData bool
	var hasRenderedData bool

	// Extract all the results from the data map first
	if d, ok := data["domainAnalysis"].(DomainAnalysisResult); ok {
		domainData = d
	}
	if d, ok := data["textAnalysis"].(ContentAnalysisResult); ok {
		textData = d
		hasTextData = true
	}
	if d, ok := data["renderedAnalysis"].(ContentAnalysisResult); ok {
		renderedData = d
		hasRenderedData = true
	}

	//isImpersonating := domainData.Status == "DomainNoSimilarity" && textData.CompanyIdentification.Identified && !textData.CompanyVerification.Verified
	//isImpersonatingRendered := domainData.Status == "DomainNoSimilarity" && renderedData.CompanyIdentification.Identified && !renderedData.CompanyVerification.Verified

	//if isImpersonating || isImpersonatingRendered {
	//	// If this pattern is found, the "benefit of the doubt" score for an unknown domain is revoked.
	//	domainData.ScoreImpact = 0
	//}

	// Calculate the base score using the other checks and the (potentially modified) domain score
	if execData, ok := data["executableAnalysis"].(ExecutableAnalysisResult); ok {
		baseScore += execData.ScoreImpact
	}
	if spoofData, ok := data["emailSpoofAnalysis"].(EmailSpoofAnalysisResult); ok {
		baseScore += spoofData.ScoreImpact
	}
	baseScore += domainData.ScoreImpact // This now uses the context-aware score
	if urlData, ok := data["urlAnalysis"].(URLAnalysisResult); ok {
		baseScore += urlData.ScoreImpact
	}
	if reqData, ok := data["requestedActionAnalysis"].(RequestedActionAnalysisResult); ok {
		scores.RequestedAction = &reqData
	}

	scores.BaseScore = baseScore
	finalScoreNormal := baseScore
	finalScoreRendered := baseScore

	// Add scores from the text analysis only if we actually have results
	if hasTextData {
		finalScoreNormal += textData.CompanyIdentification.ScoreImpact
		finalScoreNormal += textData.CompanyVerification.ScoreImpact
		finalScoreNormal += textData.RealismAnalysis.ScoreImpact
		finalScoreNormal += textData.ContactMethodAnalysis.ScoreImpact
	}

	// Add scores from the rendered analysis only if we actually have results
	if hasRenderedData {
		finalScoreRendered += renderedData.CompanyIdentification.ScoreImpact
		finalScoreRendered += renderedData.CompanyVerification.ScoreImpact
		finalScoreRendered += renderedData.RealismAnalysis.ScoreImpact
		finalScoreRendered += renderedData.ContactMethodAnalysis.ScoreImpact
	}

	// Finalize and calculate percentages
	scores.FinalScoreNormal = finalScoreNormal
	scores.FinalScoreRendered = finalScoreRendered
	maxScoreVal := maxScore

	// If no phone numbers found in content, deduct phone check from max score
	phoneCount := 0
	if hasTextData {
		phoneCount += len(textData.ContactMethodAnalysis.PhoneNumbers)
	}
	if hasRenderedData {
		phoneCount += len(renderedData.ContactMethodAnalysis.PhoneNumbers)
	}
	if (hasTextData || hasRenderedData) && phoneCount == 0 {
		maxScoreVal -= float64(positiveImpact("CorrectPhoneNumber"))
	}

	// If no URLs found in email, deduct URL check from max score
	if urlData, ok := data["urlAnalysis"].(URLAnalysisResult); ok {
		if len(urlData.UrlVerdicts) == 0 && len(urlData.SkippedURLs) == 0 {
			maxScoreVal -= float64(positiveImpact("MaliciousURLFound"))
		}
	}

	// If no attachments found in email, deduct attachments check from max score
	if execData, ok := data["executableAnalysis"].(ExecutableAnalysisResult); ok {
		if execData.AttachmentCount == 0 && !execData.Found {
			maxScoreVal -= float64(positiveImpact("ExecutableFileFound"))
		}
	}

	scores.MaxPossibleScore = maxScoreVal
	if maxScoreVal > 0 {
		scores.NormalPercentage = (float64(finalScoreNormal) / maxScoreVal) * 100
		scores.RenderedPercentage = (float64(finalScoreRendered) / maxScoreVal) * 100
	}

	return scores
}
