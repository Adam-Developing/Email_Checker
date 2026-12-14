package main

import (
	"bytes"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jaytaylor/html2text"
	"github.com/jhillyerd/enmime"
	"github.com/nyaruka/phonenumbers"
	"golang.org/x/net/context"
	"golang.org/x/net/html"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"google.golang.org/genai"
)

type EmailData struct {
	Subject   string
	From      string
	subDomain string
	Domain    string
	Text      string
	HTML      string
	Headers   map[string][]string
}

func newClientWithDefaultHeaders() *http.Client {
	defaultHeaders := http.Header{
		"User-Agent":      {"Adam Khattab's Spam Email Checker/1.0 (https://adamkhattab.co.uk)"},
		"Accept":          {"*/*"},
		"Accept-Encoding": {"json, deflate, br"},
		"Connection":      {"keep-alive"},
		// Add more if needed
	}
	return &http.Client{
		Transport: &headerRoundTripper{
			headers:  defaultHeaders,
			delegate: http.DefaultTransport,
		},
	}
}

type EmailAnalysis struct {
	OrganizationFound bool   `json:"organizationFound"`
	OrganizationName  string `json:"organizationName"`
	SummaryOfEmail    string `json:"summaryOfEmail"`
	ActionRequired    bool   `json:"actionRequired"`
	Action            string `json:"action"`
	Realistic         bool   `json:"realistic"`
	RealisticReason   string `json:"realisticReason"`
	OverallAssessment string `json:"overallAssessment"`
}

type GoogleSearchResult struct {
	Items []struct {
		Link        string `json:"link"`
		Title       string `json:"title"`
		DisplayLink string `json:"displayLink"`
	} `json:"items"`
}

type LinkData struct {
	URL  string
	Text string
}

// Verdict holds the processed result from a urlscan.io check
type Verdict struct {
	Score           int      `json:"score"`           // The raw overall score from urlscan (e.g., -100 to 100)
	Cats            []string `json:"categories"`      // Categories like "phishing"
	Report          string   `json:"report"`          // The human-readable report URL
	PlatformVerdict bool     `json:"platformVerdict"` // The raw "malicious: true/false" boolean from urlscan.io
	FinalDecision   bool     `json:"finalDecision"`   // The app's final "is this bad?" decision
}

// cutHTML trims everything at the first run of 40 empty <p/> or <div/> tags,
// or at a giant fixed-height div.
func cutHTML(src string) string {
	lc := strings.ToLower(src)

	// 1) huge fixed-height OR margin/padding/line-height div (MODIFIED CHECK)
	if m := regexp.MustCompile(`(?i)<div[^>]*\b(?:height|margin|margin-top|margin-bottom|padding|padding-top|line-height)\s*:\s*(\d+)px`).FindStringSubmatchIndex(lc); len(m) == 4 {
		if h, _ := strconv.Atoi(lc[m[2]:m[3]]); h > 3000 { // px threshold
			return src[:m[0]]
		}
	}

	// 2) ≥40 consecutive blank DIVS
	if m := regexp.MustCompile(`(?i)(?:<div[^>]*>\s*(?:&nbsp;)?\s*</div>[\s\r\n]*){40,}`).FindStringIndex(lc); len(m) == 2 {
		return src[:m[0]]
	}

	// 3) ≥40 consecutive blank PARAGRAPHS
	if m := regexp.MustCompile(`(?i)(?:<p[^>]*>\s*(?:&nbsp;)?\s*</p>[\s\r\n]*){40,}`).FindStringIndex(lc); len(m) == 2 {
		return src[:m[0]]
	}
	return src
}

// updateEMLUniversal correctly rebuilds any email, preserving its structure and attachments,
// while replacing the plain text and HTML content and ensuring images are base64 encoded.
func updateEMLUniversal(outPath string, env *enmime.Envelope, newPlain, newHTML string) error {
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	defer func(writer *multipart.Writer) {
		err := writer.Close()
		if err != nil {
			log.Printf("Error closing writer: %v", err)
		}
	}(writer)
	// --- Step 1: Gather all non-body parts ---
	inlines := env.Inlines
	attachments := env.Attachments
	otherParts := env.OtherParts
	allAttachments := append(attachments, otherParts...)

	// --- Step 2: Determine the correct top-level Content-Type ---
	var topLevelContentType string
	if len(inlines) > 0 {
		topLevelContentType = "multipart/related"
	} else if len(allAttachments) > 0 {
		topLevelContentType = "multipart/mixed"
	} else if newHTML != "" {
		topLevelContentType = "multipart/alternative"
	} else {
		topLevelContentType = "text/plain"
	}

	// --- Step 3: Write the main email headers ---
	writtenHeaders := map[string]bool{
		"from":                      true,
		"to":                        true,
		"subject":                   true,
		"date":                      true,
		"mime-version":              true,
		"content-type":              true,
		"content-transfer-encoding": true,
	}

	for _, h := range []string{"From", "To", "Subject", "Date"} {
		val := env.GetHeader(h)
		if val != "" {
			_, _ = fmt.Fprintf(&buf, "%s: %s\r\n", h, val)
		}
	}
	_, _ = fmt.Fprintf(&buf, "MIME-Version: 1.0\r\n")

	// Preserve other original headers (Authentication-Results, Received-SPF, DKIM-Signature, etc.)
	if env.Root != nil && env.Root.Header != nil {
		for key, vals := range env.Root.Header {
			if writtenHeaders[strings.ToLower(key)] {
				continue
			}
			for _, val := range vals {
				_, _ = fmt.Fprintf(&buf, "%s: %s\r\n", key, val)
			}
		}
	}

	// Handle the simple case of a single-part plain text email
	if !strings.HasPrefix(topLevelContentType, "multipart/") {
		_, _ = fmt.Fprintf(&buf, "Content-Type: text/plain; charset=utf-8\r\n")
		_, _ = fmt.Fprintf(&buf, "Content-Transfer-Encoding: quoted-printable\r\n\r\n")
		qp := quotedprintable.NewWriter(&buf)
		_, _ = qp.Write([]byte(newPlain))
		_ = qp.Close()
		return os.WriteFile(outPath, buf.Bytes(), 0o644)
	}

	_, _ = fmt.Fprintf(&buf, "Content-Type: %s; boundary=\"%s\"\r\n\r\n", topLevelContentType, writer.Boundary())

	// --- Step 4: Create the body part ---
	// This part creates a multipart/alternative section for the plain and HTML bodies.
	if len(inlines) > 0 || len(allAttachments) > 0 {
		bodyBuf := &bytes.Buffer{}
		nestedWriter := multipart.NewWriter(bodyBuf)
		h := make(textproto.MIMEHeader)
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Content-Transfer-Encoding", "quoted-printable")
		part, _ := nestedWriter.CreatePart(h)
		qp := quotedprintable.NewWriter(part)
		_, _ = qp.Write([]byte(newPlain))
		_ = qp.Close()
		if newHTML != "" {
			h.Set("Content-Type", "text/html; charset=utf-8")
			part, _ = nestedWriter.CreatePart(h)
			qp = quotedprintable.NewWriter(part)
			_, _ = qp.Write([]byte(newHTML))
			_ = qp.Close()
		}
		err := nestedWriter.Close()
		if err != nil {
			return fmt.Errorf("close nested writer: %w", err)
		}
		h.Set("Content-Type", "multipart/alternative; boundary=\""+nestedWriter.Boundary()+"\"")
		part, _ = writer.CreatePart(h)
		_, _ = part.Write(bodyBuf.Bytes())
	} else {
		// Case where there are no attachments, the alternative part is top-level.
		h := make(textproto.MIMEHeader)
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Content-Transfer-Encoding", "quoted-printable")
		part, _ := writer.CreatePart(h)
		qp := quotedprintable.NewWriter(part)
		_, _ = qp.Write([]byte(newPlain))
		_ = qp.Close()
		if newHTML != "" {
			h.Set("Content-Type", "text/html; charset=utf-8")
			part, _ = writer.CreatePart(h)
			qp = quotedprintable.NewWriter(part)
			_, _ = qp.Write([]byte(newHTML))
			_ = qp.Close()
		}
	}

	// --- Step 5: Copy all original attachments and inline parts ---
	allOtherParts := append(inlines, allAttachments...)
	for _, p := range allOtherParts {
		partHeader := make(textproto.MIMEHeader)
		for key, value := range p.Header {
			if strings.EqualFold(key, "Content-Transfer-Encoding") {
				continue
			}
			partHeader.Set(key, value[0])
		}

		// Check if the part is an image and force base64 encoding.
		if strings.HasPrefix(strings.ToLower(p.Header.Get("Content-Type")), "image/") {
			partHeader.Set("Content-Transfer-Encoding", "base64")
		}

		newPart, err := writer.CreatePart(partHeader)
		if err != nil {
			return err
		}
		// Write the DECODED content. The writer will re-encode it based on the header.
		_, err = newPart.Write([]byte(base64.StdEncoding.EncodeToString(p.Content)))
		if err != nil {
			return err
		}
	}

	err := writer.Close()
	if err != nil {
		log.Printf("Error closing writer: %v", err)
		return err
	}
	return os.WriteFile(outPath, buf.Bytes(), 0o644)
}

func imgSrcs(htmlStr string) []string {
	var list []string
	z := html.NewTokenizer(strings.NewReader(htmlStr))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return list
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			if string(name) != "img" || !hasAttr {
				continue
			}
			for {
				key, val, more := z.TagAttr()
				if string(key) == "src" {
					list = append(list, string(val))
					break
				}
				if !more {
					break
				}
			}
		default:
			continue
		}
	}
}

func parseEmail(fileName string, sandboxDir string) (*enmime.Envelope, string, EmailData, error) {
	var Email EmailData
	f, err := os.Open(fileName)
	if err != nil {
		return nil, "", EmailData{}, fmt.Errorf("open eml: %w", err)
	}
	defer func(f *os.File) {
		if cerr := f.Close(); cerr != nil {
			log.Printf("warning: closing eml failed: %v", cerr)
		}
	}(f)

	env, err := enmime.ReadEnvelope(f)
	if err != nil {
		return nil, "", EmailData{}, fmt.Errorf("read envelope: %w", err)
	}

	// Fallback if enmime couldn't extract any HTML or plain text (e.g. malformed Content-Transfer-Encoding
	// such as declaring base64 for raw HTML/text, or broken multipart boundaries)
	needBodyFallback := strings.TrimSpace(env.HTML) == "" && strings.TrimSpace(env.Text) == ""
	if !needBodyFallback && strings.TrimSpace(env.HTML) == "" {
		for _, e := range env.Errors {
			if strings.Contains(strings.ToLower(e.Error()), "base64") {
				needBodyFallback = true
				break
			}
		}
	}

	if needBodyFallback {
		if _, serr := f.Seek(0, io.SeekStart); serr == nil {
			rawParser := enmime.NewParser(enmime.RawContent(true))
			if rawEnv, rerr := rawParser.ReadEnvelope(f); rerr == nil {
				if strings.TrimSpace(rawEnv.HTML) != "" {
					env.HTML = rawEnv.HTML
				}
				if strings.TrimSpace(env.Text) == "" && strings.TrimSpace(rawEnv.Text) != "" {
					env.Text = rawEnv.Text
				}
			}
		}

		if strings.TrimSpace(env.HTML) == "" && strings.TrimSpace(env.Text) == "" {
			if _, serr := f.Seek(0, io.SeekStart); serr == nil {
				if msg, merr := mail.ReadMessage(f); merr == nil {
					bodyBytes, _ := io.ReadAll(msg.Body)
					rawBody := string(bodyBytes)
					if strings.TrimSpace(rawBody) != "" {
						lowerBody := strings.ToLower(rawBody)
						if strings.Contains(lowerBody, "<html") || strings.Contains(lowerBody, "<!doctype") || strings.Contains(lowerBody, "<body") {
							env.HTML = rawBody
						} else {
							env.Text = rawBody
						}
					}
				}
			}
		}
	}

	Email.Subject = env.GetHeader("Subject")
	Email.From = env.GetHeader("From")
	Email.Text = env.Text
	Email.HTML = env.HTML

	Email.Headers = make(map[string][]string)
	if env.Root != nil && env.Root.Header != nil {
		for k, v := range env.Root.Header {
			canonicalKey := textproto.CanonicalMIMEHeaderKey(k)
			Email.Headers[canonicalKey] = append(Email.Headers[canonicalKey], v...)
		}
	}

	/* ---------- truncate & clean ---------- */
	trimmedHTML := cutHTML(Email.HTML)
	Email.HTML = regexp.MustCompile(`(?is)<title.*?>.*?</title>`).ReplaceAllString(trimmedHTML, "")

	if strings.TrimSpace(Email.HTML) != "" {
		// If HTML is present, truncate it and convert it to plain text.
		Email.HTML = cutHTML(Email.HTML)
		txt, err := html2text.FromString(Email.HTML, html2text.Options{PrettyTables: false})
		if err != nil {
			return nil, "", EmailData{}, fmt.Errorf("convert html to text: %w", err)
		}
		Email.Text = txt // Overwrite text with the HTML-derived version.
	} else {
		// If no HTML is present, truncate the plain text at the first major line break.
		re := regexp.MustCompile(`\n{10,}`)
		loc := re.FindStringIndex(Email.Text)

		cleanedText := Email.Text
		if loc != nil {
			// If loads of newlines are found, take only the text before them.
			cleanedText = Email.Text[:loc[0]]
		}

		Email.Text = strings.TrimSpace(cleanedText)
		Email.HTML = "" // Ensure the HTML part is empty.

	}

	cleanFileName := strings.Replace(fileName, ".eml", "-clean.eml", 1)
	if err := updateEMLUniversal(cleanFileName, env, Email.Text, Email.HTML); err != nil {
		return nil, "", EmailData{}, fmt.Errorf("rewrite eml: %w", err)
	}
	fileName = cleanFileName

	rawFrom := Email.From
	if addr, err := mail.ParseAddress(rawFrom); err == nil {
		_, Email.subDomain, _ = strings.Cut(strings.ToLower(addr.Address), "@")
	} else {
		re := regexp.MustCompile(`[\w.\-+]+@([\w.\-]+)`)
		if m := re.FindStringSubmatch(rawFrom); len(m) > 1 {
			Email.subDomain = strings.ToLower(m[1])
		}
	}
	if Email.subDomain != "" {
		if md, err := publicsuffix.EffectiveTLDPlusOne(Email.subDomain); err == nil {
			Email.Domain = md
		} else {
			Email.Domain = Email.subDomain
		}
	}

	// Create the attachments directory inside the sandbox.
	attachmentsDir := filepath.Join(sandboxDir, "attachments")
	_ = os.RemoveAll(attachmentsDir) // Start fresh inside the sandbox
	_ = os.MkdirAll(attachmentsDir, 0o755)

	/* ---------- save inline & attached images ---------- */
	savePart := func(p *enmime.Part, prefix string, n int) {
		if !strings.HasPrefix(p.ContentType, "image/") {
			return
		}
		name := p.FileName
		if name == "" {
			if exts, _ := mime.ExtensionsByType(p.ContentType); len(exts) > 0 {
				name = fmt.Sprintf("%s-%d%s", prefix, n, exts[0])
			} else {
				name = fmt.Sprintf("%s-%d.bin", prefix, n)
			}
		}
		_ = os.WriteFile(filepath.Join(attachmentsDir, name), p.Content, 0o644)
	}
	for i, p := range env.Inlines {
		savePart(p, "inline", i)
	}
	for i, p := range env.Attachments {
		savePart(p, "attach", i)
	}
	for i, p := range env.OtherParts {
		// You could name it "other" to distinguish it during debugging
		savePart(p, "other", i)
	}

	/* ---------- save every image referenced in <img src="…"> ---------- */

	// Create a map to store inline parts by their Content-ID
	inlinePartsByCID := make(map[string]*enmime.Part)
	allParts := append(env.Inlines, env.Attachments...)
	allParts = append(allParts, env.OtherParts...) // Include other parts here too

	for _, p := range allParts {
		contentID := p.Header.Get("Content-ID")
		contentID = strings.TrimPrefix(contentID, "<")
		contentID = strings.TrimSuffix(contentID, ">")
		if contentID != "" {
			inlinePartsByCID[contentID] = p
		}
	}

	seen := make(map[string]struct{})
	for i, src := range imgSrcs(Email.HTML) {
		if _, dup := seen[src]; dup {
			continue
		}
		seen[src] = struct{}{}
		switch {
		case strings.HasPrefix(src, "cid:"):
			cid := strings.TrimPrefix(src, "cid:")
			if p, ok := inlinePartsByCID[cid]; ok {
				// Now you have the Part for the CID image, save it
				savePart(p, "cid-inline", i) // You might want a different prefix
			}
		case strings.HasPrefix(src, "data:image/"):
			if idx := strings.Index(src, "base64,"); idx != -1 {
				data, err := base64.StdEncoding.DecodeString(src[idx+7:])
				if err == nil {
					ext := ".img"
					if m := regexp.MustCompile(`data:image/([^;]+);`).FindStringSubmatch(src); len(m) == 2 {
						ext = "." + m[1]
					}
					fn := fmt.Sprintf("data-%d%s", i, ext)
					_ = os.WriteFile(filepath.Join(attachmentsDir, fn), data, 0o644)
				}
			}

		// //example.com/…  → add scheme
		case strings.HasPrefix(src, "//"):
			src = "https:" + src
			fallthrough
		case strings.HasPrefix(src, "http://"), strings.HasPrefix(src, "https://"):
			saveRemoteImage(src, i, attachmentsDir)
		}
	}
	for i, src := range extractCSSBackgrounds(Email.HTML) {
		if _, dup := seen[src]; dup {
			continue
		}
		seen[src] = struct{}{}
		switch {
		case strings.HasPrefix(src, "cid:"):
			cid := strings.TrimPrefix(src, "cid:")
			if p, ok := inlinePartsByCID[cid]; ok {
				savePart(p, "cid-cssbg", i+1000) // You might want a different prefix
			}
		case strings.HasPrefix(src, "data:image/"):
			// decode & save data URI
			if idx := strings.Index(src, "base64,"); idx != -1 {
				data, err := base64.StdEncoding.DecodeString(src[idx+7:])
				if err == nil {
					ext := ".img"
					if m := regexp.MustCompile(`data:image/([^;]+);`).FindStringSubmatch(src); len(m) == 2 {
						ext = "." + m[1]
					}
					fn := fmt.Sprintf("cssbg-%d%s", i, ext)
					err := os.WriteFile(filepath.Join(attachmentsDir, fn), data, 0o644)
					if err != nil {
						log.Printf("failed to save inline data uri: %v", err)
					}
				}
			}
		case strings.HasPrefix(src, "//"):
			src = "https:" + src
			fallthrough
		case strings.HasPrefix(src, "http://"), strings.HasPrefix(src, "https://"):
			saveRemoteImage(src, i+1000, attachmentsDir)
		}
	}
	// Image conversion logic
	if err := filepath.Walk(attachmentsDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".jpg" || ext == ".jpeg" || ext == ".png" || ext == ".webp" {
			return nil
		}
		if err := convertImageToJPG(path); err == nil {
			_ = os.Remove(path)
		} else {
			log.Printf("image conversion failed for %s: %v", path, err)
		}
		return nil
	}); err != nil {
		log.Printf("attachment walk failed: %v", err)
	}

	New, err := os.Open(fileName)
	if err != nil {
		return nil, "", EmailData{}, fmt.Errorf("reopen cleaned eml: %w", err)
	}
	defer func(New *os.File) {
		if cerr := New.Close(); cerr != nil {
			log.Printf("warning: closing cleaned eml failed: %v", cerr)
		}
	}(New)

	envNew, err := enmime.ReadEnvelope(New)
	if err != nil {
		return nil, "", EmailData{}, fmt.Errorf("read cleaned envelope: %w", err)
	}

	return envNew, fileName, Email, nil
}

func extractCSSBackgrounds(htmlStr string) []string {
	var urls []string
	// regex to capture url(...) patterns
	re := regexp.MustCompile(`(?i)url\(['"]?([^)'"\s]+)['"]?\)`)
	for _, matches := range re.FindAllStringSubmatch(htmlStr, -1) {
		if len(matches) == 2 {
			u := matches[1]
			urls = append(urls, u)
		}
	}
	return urls
}

// saveRemoteImage fetches an image from the given src URL.
func saveRemoteImage(src string, i int, attachmentsDir string) {
	var err error
	u, err := url.Parse(src)
	if err != nil {
		log.Println("Invalid URL:", err)
		// TODO handle error gracefully
		return
	}

	// Fetch the (possibly updated) image URL
	client := newClientWithDefaultHeaders()
	req, err := http.NewRequest("GET", src, nil)
	if err != nil {
		log.Println("Failed to create request:", err)
		// TODO handle error gracefully
		return
	}

	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return
	}
	defer func(Body io.ReadCloser) {
		if cerr := Body.Close(); cerr != nil {
			log.Printf("failed closing remote image body: %v", cerr)
		}
	}(resp.Body)

	ct := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "image/") {
		return
	}

	data, _ := io.ReadAll(resp.Body)
	name := path.Base(u.Path)
	if name == "" || name == "/" {
		exts, _ := mime.ExtensionsByType(ct)
		if len(exts) > 0 {
			name = fmt.Sprintf("remote-%d%s", i, exts[0])
		} else {
			name = fmt.Sprintf("remote-%d", i)
		}
	}

	if err := os.WriteFile(filepath.Join(attachmentsDir, name), data, 0o644); err != nil {
		log.Println("Failed to save remote image:", err)
		// TODO handle error gracefully
	}
}

// convertImageToJPG uses the ImageMagick 'magick' command-line tool to convert
// an image to JPG. This is the modern, robust method that avoids conflicts
// with other system tools and handles a wide variety of formats.

func resolveMagickBinary() string {
	if wd, err := os.Getwd(); err == nil {
		localExe := filepath.Join(wd, "magick.exe")
		if _, err := os.Stat(localExe); err == nil {
			return localExe
		}
		localBin := filepath.Join(wd, "magick")
		if _, err := os.Stat(localBin); err == nil {
			return localBin
		}
	}
	candidates := []string{"magick", "magick.exe"}
	if runtime.GOOS != "windows" {
		// Linux distros with ImageMagick 6 expose 'convert' rather than 'magick'
		// (never use 'convert' on Windows, where C:\Windows\System32\convert.exe is a disk utility).
		candidates = append(candidates, "convert")
	}
	for _, name := range candidates {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return "magick"
}

func convertImageToJPG(inputPath string) error {
	// Define the output path for the new JPG file.
	dir := filepath.Dir(inputPath)
	baseName := strings.TrimSuffix(filepath.Base(inputPath), filepath.Ext(inputPath))
	newFileName := fmt.Sprintf("%s.jpg", baseName)
	newFilePath := filepath.Join(dir, newFileName)

	// Prevent converting a file to itself if it's already a JPG.
	if strings.EqualFold(inputPath, newFilePath) {
		fmt.Printf("Skipping file '%s': It is already a JPG file.\n", inputPath)
		return nil
	}

	fmt.Printf("Converting '%s' using ImageMagick...\n", inputPath)

	magickPath := resolveMagickBinary()
	cmd := exec.Command(magickPath, inputPath, newFilePath)

	// Run the command and capture any output (including errors).
	output, err := cmd.CombinedOutput()
	if err != nil {
		// The command failed. We check if this is because 'magick' is not installed.
		if strings.Contains(err.Error(), "executable file not found") {
			// Provide a clear error message if ImageMagick is not installed.
			fmt.Println("--------------------------------------------------------------------")
			fmt.Println("ERROR: ImageMagick 'magick' command not found.")
			fmt.Println("Please install ImageMagick and ensure it is added to your system's PATH.")
			fmt.Println("You can download it from: https://imagemagick.org/script/download.php")
			fmt.Println("--------------------------------------------------------------------")
			// We return the original error but the user will see the helpful message above.
			return err
		}
		// The command was found, but it failed during the conversion process.
		return fmt.Errorf("ImageMagick failed to convert '%s'. Error: %s", inputPath, string(output))
	}

	fmt.Printf("Successfully converted '%s' to '%s'\n", inputPath, newFilePath)
	return nil
}

// normalizeVisualConfusables normalizes lookalike glyphs and homoglyphs:
// - Ligatures / multi-char: "rn" -> "m", "vv" -> "w", "cl" -> "d"
// - Single characters: '1', '!', '|' -> 'l'; '0' -> 'o'
// - Cyrillic homoglyphs: 'а', 'с', 'е', 'о', 'р', 'ѕ', 'х', 'у', 'і', 'ј', 'ԁ', 'ԛ' -> Latin equivalents
func normalizeVisualConfusables(s string) string {
	s = strings.ToLower(s)

	// Step 1: Multi-character visual ligatures
	s = strings.ReplaceAll(s, "rn", "m")
	s = strings.ReplaceAll(s, "vv", "w")
	s = strings.ReplaceAll(s, "cl", "d")

	// Step 2: Single-character visual lookalikes and homoglyphs
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		switch r {
		case '1', '!', '|':
			sb.WriteRune('l')
		case '0':
			sb.WriteRune('o')
		// Cyrillic homoglyphs
		case '\u0430': // Cyrillic 'а'
			sb.WriteRune('a')
		case '\u0441': // Cyrillic 'с'
			sb.WriteRune('c')
		case '\u0435': // Cyrillic 'е'
			sb.WriteRune('e')
		case '\u043e': // Cyrillic 'о'
			sb.WriteRune('o')
		case '\u0440': // Cyrillic 'р'
			sb.WriteRune('p')
		case '\u0455': // Cyrillic 'ѕ'
			sb.WriteRune('s')
		case '\u0445': // Cyrillic 'х'
			sb.WriteRune('x')
		case '\u0443': // Cyrillic 'у'
			sb.WriteRune('y')
		case '\u0456': // Cyrillic 'і'
			sb.WriteRune('i')
		case '\u0458': // Cyrillic 'ј'
			sb.WriteRune('j')
		case '\u0501': // Cyrillic 'ԁ'
			sb.WriteRune('d')
		case '\u051b': // Cyrillic 'ԛ'
			sb.WriteRune('q')
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// damerauLevenshteinDistance computes the restricted Damerau-Levenshtein distance
// (Optimal String Alignment) between two strings, counting adjacent transpositions as 1 edit.
func damerauLevenshteinDistance(s1, s2 string) int {
	r1 := []rune(s1)
	r2 := []rune(s2)
	len1 := len(r1)
	len2 := len(r2)

	if len1 == 0 {
		return len2
	}
	if len2 == 0 {
		return len1
	}

	d := make([][]int, len1+1)
	for i := range d {
		d[i] = make([]int, len2+1)
		d[i][0] = i
	}
	for j := 0; j <= len2; j++ {
		d[0][j] = j
	}

	for i := 1; i <= len1; i++ {
		for j := 1; j <= len2; j++ {
			cost := 0
			if r1[i-1] != r2[j-1] {
				cost = 1
			}

			minDist := d[i-1][j] + 1
			if ins := d[i][j-1] + 1; ins < minDist {
				minDist = ins
			}
			if sub := d[i-1][j-1] + cost; sub < minDist {
				minDist = sub
			}
			d[i][j] = minDist

			// Adjacent character transposition
			if i > 1 && j > 1 && r1[i-1] == r2[j-2] && r1[i-2] == r2[j-1] {
				if trans := d[i-2][j-2] + 1; trans < d[i][j] {
					d[i][j] = trans
				}
			}
		}
	}

	return d[len1][len2]
}

func checkDomainReal(db *sql.DB, rawInput string) (int, string, error) {
	// 0 = Phishing
	// 1 = Safe
	// 2 = Unknown

	// --- STEP 1: Normalisation ---
	rawInput = strings.TrimSpace(strings.ToLower(rawInput))

	asciiInput, err := idna.ToASCII(rawInput)
	if err != nil {
		asciiInput = rawInput
	}

	unicodeFull, _ := idna.ToUnicode(asciiInput)

	eTLD, _ := publicsuffix.EffectiveTLDPlusOne(asciiInput)
	if eTLD == "" {
		eTLD = asciiInput
	}
	asciiSLD := strings.Split(eTLD, ".")[0]
	unicodeSLD, _ := idna.ToUnicode(asciiSLD)
	normalizedSLD := normalizeVisualConfusables(unicodeSLD)
	normalizedFull := normalizeVisualConfusables(unicodeFull)

	// --- STEP 2: Allow List & Exact Match ---
	var exists string
	err = db.QueryRow(`
       SELECT domain FROM websites WHERE domain = ? 
       UNION 
       SELECT word FROM allow_list WHERE word = ?`,
		asciiInput, asciiSLD).Scan(&exists)

	if err == nil {
		return 1, exists, nil
	} else if err != sql.ErrNoRows {
		return 2, "", err
	}

	// --- STEP 3: Protected Brand Analysis ---

	// STRATEGY A: High-Confidence Token Match
	// Requirement: Brand + Suspicious Keyword must exist.
	// EXCEPTION: If a "Safe Context" keyword exists, we treat it as Unknown (2).

	suspiciousKeywords := []string{"login", "secure", "account", "update", "verify", "signin", "banking", "service"}
	safeContexts := []string{"review", "reviews", "blog", "news", "forum", "help", "guide", "fan", "community"}

	tokens := strings.FieldsFunc(normalizedFull, func(r rune) bool {
		return r == '.' || r == '-' || r == '_' || (r >= '0' && r <= '9')
	})

	hasSuspiciousKeyword := false
	hasSafeContext := false

	for _, t := range tokens {
		// Check for suspicious keywords
		if !hasSuspiciousKeyword {
			for _, kw := range suspiciousKeywords {
				if t == kw {
					hasSuspiciousKeyword = true
					break
				}
			}
		}
		// Check for safe contexts (to exonerate the domain)
		if !hasSafeContext {
			for _, safe := range safeContexts {
				if t == safe {
					hasSafeContext = true
					break
				}
			}
		}
	}

	// Only flag as Phishing if Suspicious KW is present AND Safe Context is NOT.
	if hasSuspiciousKeyword && !hasSafeContext {
		rows, err := db.Query("SELECT sld FROM protected_brands WHERE ? LIKE '%' || sld || '%'", normalizedFull)
		if err != nil {
			return 2, "", err
		}

		for rows.Next() {
			var brand string
			if err := rows.Scan(&brand); err != nil {
				continue
			}
			brandUni, _ := idna.ToUnicode(brand)

			for _, token := range tokens {
				// Don't match the suspicious keyword itself as the brand name
				isKw := false
				for _, kw := range suspiciousKeywords {
					if token == kw {
						isKw = true
						break
					}
				}
				if isKw {
					continue
				}

				if token == brandUni {
					_ = rows.Close()
					return 0, brand, nil // Phishing: Brand + Suspicious + No Safe Context
				}
			}
		}
		_ = rows.Close()
	}

	// STRATEGY B: Strict Typo & Lookalike Check (SLD Only)
	// Requirement: Distance <= 1 (via Damerau-Levenshtein and Confusable Normalization) AND Input is NOT a dictionary word.

	hasConfusableOrIDN := unicodeSLD != normalizedSLD ||
		strings.HasPrefix(asciiInput, "xn--") ||
		strings.Contains(asciiInput, ".xn--")

	inputLen := utf8.RuneCountInString(unicodeSLD)
	normLen := utf8.RuneCountInString(normalizedSLD)
	minLen := inputLen - 1
	if normLen-1 < minLen {
		minLen = normLen - 1
	}
	maxLen := inputLen + 1
	if normLen+1 > maxLen {
		maxLen = normLen + 1
	}
	if minLen < 1 {
		minLen = 1
	}

	rows, err := db.Query("SELECT sld FROM protected_brands WHERE LENGTH(sld) BETWEEN ? AND ?", minLen, maxLen)
	if err != nil {
		return 2, "", err
	}
	defer func(rows *sql.Rows) {
		if cerr := rows.Close(); cerr != nil {
			log.Printf("warning: closing protected brand rows failed: %v", cerr)
		}
	}(rows)

	var candidateBrand string

	for rows.Next() {
		var brand string
		if err := rows.Scan(&brand); err != nil {
			continue
		}

		brandUni, _ := idna.ToUnicode(brand)

		distRaw := damerauLevenshteinDistance(unicodeSLD, brandUni)
		distNorm := damerauLevenshteinDistance(normalizedSLD, brandUni)

		minDist := distRaw
		if distNorm < minDist {
			minDist = distNorm
		}

		if minDist == 0 {
			// Immediate exact match on visual clone / IDN homograph (e.g. paypa1, arnazon, g00gle, xn--pypal-4ve).
			// Plain-ASCII identical SLDs on a different TLD (e.g. halal.sh vs halal.org.ua) are NOT visual clones.
			if hasConfusableOrIDN {
				var isDictionaryWord string
				err := db.QueryRow("SELECT word FROM allow_list WHERE word = ?", unicodeSLD).Scan(&isDictionaryWord)
				if err == sql.ErrNoRows {
					return 0, brand, nil
				}
			}
		} else if minDist == 1 && candidateBrand == "" {
			// Typo, confusable+typo, or adjacent transposition (e.g. amzaon, pyapal, microsft).
			// Require length >= 6 for pure non-transposition ASCII edits so short <= 5-char words (e.g. halal)
			// do not collide with unrelated 3-5 letter SLDs across the Wikidata SLD table.
			if hasConfusableOrIDN || isAdjacentTransposition(unicodeSLD, brandUni) || inputLen >= 6 {
				var isDictionaryWord string
				err := db.QueryRow("SELECT word FROM allow_list WHERE word = ?", unicodeSLD).Scan(&isDictionaryWord)
				if err == sql.ErrNoRows {
					candidateBrand = brand
				}
			}
		}
	}

	if candidateBrand != "" {
		return 0, candidateBrand, nil
	}

	return 2, asciiInput, nil
}

func isAdjacentTransposition(s1, s2 string) bool {
	r1 := []rune(s1)
	r2 := []rune(s2)
	if len(r1) < 4 || len(r1) != len(r2) || s1 == s2 {
		return false
	}
	for i := 0; i < len(r1)-1; i++ {
		if r1[i] != r2[i] {
			if r1[i] == r2[i+1] && r1[i+1] == r2[i] {
				for j := i + 2; j < len(r1); j++ {
					if r1[j] != r2[j] {
						return false
					}
				}
				return true
			}
			return false
		}
	}
	return false
}

func whoTheyAre(initial bool, fileName string, sandboxDir string, Email EmailData, screenshotFileName string) (EmailAnalysis, error) {
	// Read raw EML

	f, err := os.Open(fileName)
	if err != nil {
		return EmailAnalysis{}, err
	}
	raw, err := io.ReadAll(f)
	err = f.Close()
	if err != nil {
		return EmailAnalysis{}, err
	}

	var prompt string
	if initial {
		// Build prompt
		prompt = "This is the full EML file:\n" + string(raw) +
			"\n" + mainPrompt
	} else {
		prompt = "This is the email subject: " + Email.Subject + "\n The from email address: " + Email.From +
			" \n There is a full screenshot of the email attached. " + mainPrompt
	}
	// Gather image attachments until size cap
	const maxReqBytes = 20 << 20 // 20 MiB
	used := len(prompt)
	var contents []*genai.Content

	if !initial && screenshotFileName != "" {
		filePath := filepath.Join(sandboxDir, "screenshots", screenshotFileName)
		b, err := os.ReadFile(filePath)
		if err == nil {
			if emailMime := http.DetectContentType(b); strings.HasPrefix(emailMime, "image/") {
				if used+len(b) <= maxReqBytes {
					contents = append(contents, genai.NewContentFromBytes(b, emailMime, "user"))
					used += len(b)
				}
			}
		}
	} else {

		attachmentsDir := filepath.Join(sandboxDir, "attachments")
		if items, err := os.ReadDir(attachmentsDir); err == nil {
			for _, it := range items {
				if it.IsDir() {
					continue
				}
				b, err := os.ReadFile(filepath.Join(attachmentsDir, it.Name()))
				if err != nil {
					continue
				}
				if emailMime := http.DetectContentType(b); strings.HasPrefix(emailMime, "image/") {
					if used+len(b) > maxReqBytes {
						break
					}
					contents = append(contents, genai.NewContentFromBytes(b, emailMime, "user"))

					used += len(b)
				}
			}
		}
	}
	contents = append(contents, genai.NewContentFromText(prompt, "user"))
	var method string
	if initial {
		method = "text"

	} else {
		method = "rendered"
	}
	log.Println("Asking AI for ", method)
	// Call Gemini with JSON schema
	ctx := context.Background()
	client, err := genai.NewClient(ctx, &genai.ClientConfig{
		APIKey:  geminiKey,
		Backend: genai.BackendGeminiAPI,
	})
	if err != nil {
		return EmailAnalysis{}, err
	}

	cfg := &genai.GenerateContentConfig{
		ResponseMIMEType: "application/json",
		ResponseSchema: &genai.Schema{
			Type: genai.TypeObject,
			Properties: map[string]*genai.Schema{
				"organizationFound": {Type: genai.TypeBoolean, Description: "Whether an organization or company is claimed"},
				"organizationName":  {Type: genai.TypeString, Description: "Name of the claimed organization or empty if none"},
				"summaryOfEmail":    {Type: genai.TypeString, Description: "One short sentence summarizing the sender request"},
				"actionRequired":    {Type: genai.TypeBoolean, Description: "Whether an action is requested from recipient"},
				"action":            {Type: genai.TypeString, Description: "Brief description of the requested action"},
				"realistic":         {Type: genai.TypeBoolean, Description: "Whether wording, tone, and presentation appear authentic. Do NOT mark false simply because links point to third-party services, auth providers (e.g., Supabase, Firebase, Auth0), redirects, or click tracking."},
				"realisticReason":   {Type: genai.TypeString, Description: "Very short, concise reason (under 15 words) explaining why wording or branding is authentic or suspicious in plain, simple language. Never flag third-party auth, redirects, subdomains, or tracking links as suspicious."},
				"overallAssessment": {Type: genai.TypeString, Description: "General, short and concise evaluation (under 15 words) for the whole email from a safety perspective, not focusing on any single category. Do not treat third-party auth or redirect links as suspicious."},
			},
			PropertyOrdering: []string{
				"organizationFound", "organizationName", "summaryOfEmail",
				"actionRequired", "action", "realistic", "realisticReason", "overallAssessment",
			},
		},
		SystemInstruction: genai.NewContentFromText(
			"You are an email security analyser that extracts structured information from emails. "+
				"You must evaluate emails as a human would see them. "+
				"CRITICAL RULES: "+
				"1. Use simple, direct, unambiguous language that any non-technical user can easily understand. Avoid vague phrasing or overly formal jargon. "+
				"2. Provide very short and concise reasoning (under 15 words per field). Never write long, complex, or rambling sentences. "+
				"3. For realisticReason: State clearly and concisely in one short sentence (under 15 words) why the wording, tone, or branding is authentic or suspicious (e.g. 'Generic message sent from a personal account with no company signature'). "+
				"4. THIRD-PARTY SERVICES & REDIRECTS: Do NOT penalize or mark an email as suspicious or unrealistic simply because links route to third-party services, backend auth providers (e.g. Supabase, Firebase, Auth0, Cognito, Okta), subdomains, or tracking/redirect services. Many legitimate companies use external services for redirects, link tracking, and account management. It does not pose risk or evidence of a scam. Base realism strictly on tone, presentation, and whether the text uses deceptive urgency, manipulation, or fake threats. "+
				"5. For overallAssessment: Generate a general, short and concise evaluation (under 15 words) for the whole email, rather than focusing on any specific single category (e.g. 'Unverified email asking for account actions with no sender identity' or 'Legitimate order confirmation with authentic sender details'). "+
				"Output ONLY valid JSON matching the schema.",
			"system",
		),
	}

	res, err := client.Models.GenerateContent(ctx, aiModel, contents, cfg)
	if err != nil {
		return EmailAnalysis{}, err
	}

	jsonOut := strings.TrimSpace(res.Text())
	var result EmailAnalysis
	if err := json.Unmarshal([]byte(jsonOut), &result); err != nil {
		return EmailAnalysis{}, fmt.Errorf("parse AI json: %w", err)
	}

	normalizeRealismAnalysis(&result)

	return result, nil
}

// isThirdPartyOrRedirectRealismReason checks if a realism reason or assessment is flagging
// legitimate third-party services, auth providers, redirects, subdomains, or tracking links
// rather than genuine phishing, deception, or malware.
func isThirdPartyOrRedirectRealismReason(reason string) bool {
	lower := strings.ToLower(reason)
	if strings.TrimSpace(lower) == "" {
		return false
	}

	// Genuine scam/fraud indicators - if any of these are present, do not override
	genuineScamIndicators := []string{
		"phish", "impersonat", "blackmail", "extort", "ransom",
		"malware", "trojan", "virus", "threat", "stolen", "steal",
		"credential harvest", "harvest credentials", "password theft",
		"wire transfer", "gift card", "crypto", "bitcoin", "lottery",
		"inheritance", "fake invoice", "fraudulent invoice",
		"urgent demand", "account suspension", "account locked",
	}
	for _, ind := range genuineScamIndicators {
		if strings.Contains(lower, ind) {
			return false
		}
	}

	// Known auth, ESP, cloud, and redirect providers
	providers := []string{
		"supabase", "firebase", "auth0", "cognito", "okta",
		"clerk", "stytch", "zendesk", "freshdesk", "salesforce",
		"hubspot", "sendgrid", "mailchimp", "mailgun", "postmark",
		"klaviyo", "marketo", "intercom", "clickmeter", "bitly",
		"tinyurl", "branch.io", "appsflyer", "adjust.com",
	}
	for _, p := range providers {
		if strings.Contains(lower, p) {
			return true
		}
	}

	// Phrases referencing third-party services, subdomains, redirects, tracking, or link destination mismatches
	phrases := []string{
		"third-party", "third party", "external service", "external provider",
		"external auth", "external host", "external platform", "external site",
		"external domain", "external url", "external link", "different domain",
		"another domain", "separate domain", "other domain", "different service",
		"another service", "other service", "redirect", "redirects",
		"redirecting", "redirection", "subdomain", "sub-domain", "tracking link",
		"tracked link", "click tracking", "link tracking", "click tracker",
		"link tracker", "click log", "link log", "click logging", "link logging",
		"link destination", "url destination", "destination domain",
		"link goes to", "links go to", "link points to", "links point to",
		"link leads to", "links lead to", "link directs to", "links direct to",
		"link routes to", "links route to", "link doesn't match", "link does not match",
		"links don't match", "links do not match", "mismatched link", "mismatched url",
		"mismatched domain", "hosted on", "hosted by",
	}
	for _, phr := range phrases {
		if strings.Contains(lower, phr) {
			return true
		}
	}

	return false
}

// normalizeRealismAnalysis ensures that emails are not penalized for using standard
// third-party authentication services, redirects, subdomains, or tracking links.
func normalizeRealismAnalysis(analysis *EmailAnalysis) {
	if analysis == nil {
		return
	}

	reasonTriggered := isThirdPartyOrRedirectRealismReason(analysis.RealisticReason)
	assessmentTriggered := isThirdPartyOrRedirectRealismReason(analysis.OverallAssessment)

	if !analysis.Realistic && (reasonTriggered || assessmentTriggered) {
		log.Printf("normalizeRealismAnalysis: overriding realistic=false due to third-party/redirect flag: reason=%q assessment=%q",
			analysis.RealisticReason, analysis.OverallAssessment)
		analysis.Realistic = true
		analysis.RealisticReason = "Wording, branding, and presentation appear authentic."
		if assessmentTriggered {
			analysis.OverallAssessment = "Legitimate presentation with standard external service links."
		}
	} else if analysis.Realistic {
		if reasonTriggered {
			analysis.RealisticReason = "Wording, branding, and presentation appear authentic."
		}
		if assessmentTriggered {
			analysis.OverallAssessment = "Legitimate presentation with standard external service links."
		}
	}
}

func verifyCompany(db *sql.DB, whoTheyAreResult EmailAnalysis, countryCode string, Email EmailData) (bool, error) {
	orgName := strings.TrimSpace(whoTheyAreResult.OrganizationName)
	senderDomain := strings.TrimSpace(strings.ToLower(Email.Domain))
	if orgName == "" || senderDomain == "" {
		return false, nil
	}

	orgCandidate := strings.ToLower(orgName)
	orgCandidate = strings.TrimPrefix(orgCandidate, "https://")
	orgCandidate = strings.TrimPrefix(orgCandidate, "http://")
	orgCandidate = strings.TrimPrefix(orgCandidate, "www.")
	orgCandidate = strings.TrimRight(orgCandidate, "/")
	isSelfDomainBrand := false
	if strings.Contains(orgCandidate, ".") && !strings.ContainsAny(orgCandidate, " \t\r\n") {
		if orgCandidate == senderDomain {
			isSelfDomainBrand = true
		} else if etld, e := publicsuffix.EffectiveTLDPlusOne(orgCandidate); e == nil && strings.EqualFold(etld, senderDomain) {
			isSelfDomainBrand = true
		}
	}

	/* ---- check DB ---- */
	if db != nil {
		if isSelfDomainBrand {
			var existing string
			if err := db.QueryRow(`SELECT domain FROM websites WHERE domain = ? LIMIT 1`, senderDomain).Scan(&existing); err == nil {
				return true, nil
			}
		}
		q, err := db.Query(
			`SELECT domain FROM websites WHERE item_label = ? COLLATE NOCASE OR (domain = ? AND item_label LIKE ? || ' %' COLLATE NOCASE)`,
			orgName, senderDomain, orgName,
		)
		if err != nil {
			return false, err
		}
		defer func(q *sql.Rows) {
			if closeErr := q.Close(); closeErr != nil {
				log.Printf("Error closing websites query rows: %v", closeErr)
			}
		}(q)
		for q.Next() {
			var d string
			if scanErr := q.Scan(&d); scanErr != nil {
				continue
			}
			d = strings.TrimSpace(strings.ToLower(d))
			if d == senderDomain {
				return true, nil
			}
			if etld, e := publicsuffix.EffectiveTLDPlusOne(d); e == nil && strings.EqualFold(etld, senderDomain) {
				return true, nil
			}
		}
	}

	/* ---- Offline self-domain fallback when Google Search API credentials are not configured ---- */
	if strings.TrimSpace(googleSearchAPIKey) == "" || strings.TrimSpace(googleSearchCX) == "" {
		if isSelfDomainBrand {
			return true, nil
		}
		return false, nil
	}

	/* ---- Google fallback ---- */
	query := orgName + " " + senderDomain
	if isSelfDomainBrand {
		query = senderDomain
	}
	body, err := searchGoogle(query, countryCode)
	if err != nil {
		return false, err
	}
	var sr GoogleSearchResult
	if err := json.Unmarshal(body, &sr); err != nil {
		return false, err
	}
	if len(sr.Items) == 0 {
		return false, nil
	}
	linkDomain, err := extractDomain(sr.Items[0].Link)
	if err != nil {
		return false, err
	}
	if domain, err := publicsuffix.EffectiveTLDPlusOne(linkDomain); err == nil {
		linkDomain = domain
	}

	return strings.EqualFold(linkDomain, senderDomain), nil
}

type GeoIPResponse struct {
	CountryCode string `json:"countryCode"`
	Status      string `json:"status"`
}

func getCountryCodeFromIP(ip string) (string, error) {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" || trimmed == "127.0.0.1" || trimmed == "::1" {
		return "gb", nil
	}
	if parsed := net.ParseIP(trimmed); parsed == nil || parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() {
		return "gb", nil
	}

	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Get("http://ip-api.com/json/" + trimmed + "?fields=status,countryCode")
	if err != nil {
		return "", err
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			log.Printf("Error closing response body: %v", err)
		}
	}(resp.Body)

	var geoResponse GeoIPResponse
	if err := json.NewDecoder(resp.Body).Decode(&geoResponse); err != nil {
		return "", err
	}

	if geoResponse.Status != "success" {
		return "", fmt.Errorf("GeoIP API failed for IP %s", ip)
	}

	return strings.ToLower(geoResponse.CountryCode), nil
}

func getIPAddress(r *http.Request) string {
	// Check the X-Forwarded-For header first
	ip := r.Header.Get("X-Forwarded-For")
	if ip != "" {
		// This header can contain a comma-separated list of IPs; the first one is the client's.
		return strings.Split(ip, ",")[0]
	}
	// Fallback to RemoteAddr
	ip, _, _ = net.SplitHostPort(r.RemoteAddr)
	return ip
}
func searchGoogle(searchTerm string, countryCode string) ([]byte, error) {
	escaped := url.QueryEscape(searchTerm)
	req, err := http.NewRequest("GET",
		"https://www.googleapis.com/customsearch/v1?key="+googleSearchAPIKey+
			"&cx="+googleSearchCX+
			"&q="+escaped+"&gl="+countryCode, nil)
	if err != nil {
		return []byte(""), err
	}
	client := newClientWithDefaultHeaders()
	resp, err := client.Do(req)
	if err != nil {
		return []byte(""), err
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			log.Printf("Error closing response body: %v", err)
		}
	}(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return []byte(""), fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return []byte(""), err
	}
	return body, nil
}

// Function to extract domain from a URL
func extractDomain(rawURL string) (string, error) {
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	host := parsedURL.Host
	if strings.HasPrefix(host, "www.") {
		host = strings.TrimPrefix(host, "www.")
	}
	return host, nil
}

// extractPhoneNumbersFromEmail finds and validates all phone numbers in email content.
func extractPhoneNumbersFromEmail(text string) []string {
	// Step 1: Clean HTML attributes from all tags.
	// This regex finds a tag name and its attributes.
	tagRegex := regexp.MustCompile(`<([a-zA-Z0-9]+)([^>]*)>`)
	// This regex finds the style attribute within the attributes string.
	styleAttrRegex := regexp.MustCompile(`style\s*=\s*['"][^"]*['"]`)

	textWithAttrsCleaned := tagRegex.ReplaceAllStringFunc(text, func(tag string) string {
		// Extract tag name (e.g., "p", "img") and attributes string.
		matches := tagRegex.FindStringSubmatch(tag)
		if len(matches) < 2 {
			return tag // Should not happen, but safe fallback.
		}
		tagName := matches[1]
		attrs := matches[2]

		// Find the style attribute, if it exists.
		styleAttr := styleAttrRegex.FindString(attrs)
		// If the style attribute exists AND contains the word "content", preserve it.
		if styleAttr != "" && strings.Contains(styleAttr, "content") {
			return "<" + tagName + " " + styleAttr + ">"
		}

		// Otherwise, return the tag with all attributes stripped.
		return "<" + tagName + ">"
	})

	// Step 2: Clean the CSS inside <style> blocks.
	styleBlockRegex := regexp.MustCompile(`(?s)<style.*?</style>`)
	contentRegex := regexp.MustCompile(`content\s*:\s*['"](.*?)['"]`)
	textWithCssCleaned := styleBlockRegex.ReplaceAllStringFunc(textWithAttrsCleaned, func(styleBlock string) string {
		contentMatches := contentRegex.FindAllStringSubmatch(styleBlock, -1)
		var preservedContents []string
		for _, match := range contentMatches {
			if len(match) > 1 {
				preservedContents = append(preservedContents, match[1])
			}
		}
		return strings.Join(preservedContents, " ")
	})

	// Step 3: Remove hex codes.
	hexRegex := regexp.MustCompile(`#\b[0-9a-fA-F]{3,6}\b`)
	textWithoutHex := hexRegex.ReplaceAllString(textWithCssCleaned, " ")

	// Step 4: Remove date patterns.
	dateRegex := regexp.MustCompile(`\b(?:\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4}|\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{4})\b`)
	textWithoutDates := dateRegex.ReplaceAllString(textWithoutHex, " ")

	// Step 5: Proceed with phone number extraction.
	phoneRegex := regexp.MustCompile(`(?:^|\s|[^a-zA-Z\d])(\+?(?:\d{2,}|\(\d{2,}\))(?:[\s\-–—]?\d{2,})+)`)
	matches := phoneRegex.FindAllStringSubmatch(textWithoutDates, -1)

	unique := make(map[string]struct{})
	var result []string
	//regionsToTry := []string{"US", "GB", "DE", "AU", "FR", "IN"}
	regionsToTry := []string{"GB"}

	for _, match := range matches {
		if len(match) > 1 {
			candidate := match[1]
			cleanCandidate := strings.TrimSpace(candidate)

			for _, region := range regionsToTry {
				num, err := phonenumbers.Parse(cleanCandidate, region)
				if err == nil && phonenumbers.IsValidNumber(num) {
					formattedNum := phonenumbers.Format(num, phonenumbers.NATIONAL)
					if _, exists := unique[formattedNum]; !exists {
						unique[formattedNum] = struct{}{}
						result = append(result, formattedNum)
					}
					break
				}
			}
		}
	}
	return result
}

// Helper function to check if a string contains any substring from a list
func containsAny(s string, substrs []string) bool {
	for _, substr := range substrs {
		if strings.Contains(s, substr) {
			return true // Found a banned word
		}
	}
	return false // No banned words were found
}

func getURL(emailText string) []string {
	xmlnsRegex := regexp.MustCompile(`\sxmlns(?::\w+)?\s*=\s*['"][^'"]*['"]`)

	// Remove the  reference structure attributes from the input text.
	cleanedText := xmlnsRegex.ReplaceAllString(emailText, "")

	// Compile the regular expression for finding URLs.
	re := regexp.MustCompile(`(?i)\b((?:https?://|www\d{0,3}[.]|[a-z0-9.\-]+[.][a-z]{2,4}/)(?:[^\s()<>]+|\(([^\s()<>]+|(\([^\s()<>]+\)))*\))+(?:\(([^\s()<>]+|(\([^\s()<>]+\)))*\)|[^\s` + "`" + `!()\[\]{};:'".,<>?«»“”‘’]))`)

	// Find all URLs in the given text.
	urls := re.FindAllString(cleanedText, -1)

	// Print the found URLs.
	for _, emailURL := range urls {
		fmt.Println(emailURL)
	}
	return urls
}

func getFinalURL(ctx context.Context, start string) (string, error) {
	redirectCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(redirectCtx, http.MethodGet, start, nil)
	if err != nil {
		return start, err
	}

	// Use client with default headers and sane timeout
	client := newClientWithDefaultHeaders()
	client.Timeout = 6 * time.Second

	resp, err := client.Do(req)
	if err != nil {
		return start, err
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			log.Printf("Error closing response body: %v", err)
		}
	}(resp.Body)

	// Discard up to 2KB to allow connection reuse without downloading entire payload
	_, _ = io.CopyN(io.Discard, resp.Body, 2048)

	// After redirects, this is the final URL
	if final := resp.Request.URL.String(); final != "" {
		return final, nil
	}
	return start, nil
}

// Check URLs using URLScan.io API
// Deprecated: Use checkURLsVTotal instead as VT has better and more accurate results
func checkURLs(ctx context.Context, u string, bypassCache bool) (*Verdict, error) {

	if URLScanAPIKey == "" {
		return nil, fmt.Errorf("URLSCAN_API_KEY not set")
	}

	c := newClientWithDefaultHeaders()
	c.Timeout = 20 * time.Second

	// --- 1. Search for an Existing Recent Scan First (skipped on rerun / cache bypass) ---
	if !bypassCache {
		log.Printf("Searching for existing scan of %s...", u)
		q := url.QueryEscape(fmt.Sprintf(`page.url:"%s" AND date:>now-7d`, u))
		searchReq, err := http.NewRequestWithContext(ctx, "GET", "https://urlscan.io/api/v1/search/?size=1&q="+q, nil)
		if err != nil {
			return nil, fmt.Errorf("create search req: %w", err)
		}

		searchResp, err := c.Do(searchReq)
		if err != nil {
			return nil, fmt.Errorf("execute search: %w", err)
		}
		defer func(Body io.ReadCloser) {
			err := Body.Close()
			if err != nil {
				log.Printf("Error closing response body: %v", err)
			}
		}(searchResp.Body)

		if searchResp.StatusCode == http.StatusOK {
			var searchResult struct {
				Results []struct {
					Result   string `json:"result"`
					Verdicts struct {
						Overall struct {
							Score      int      `json:"score"`
							Categories []string `json:"categories"`
							Malicious  bool     `json:"malicious"`
						} `json:"overall"`
					} `json:"verdicts"`
				} `json:"results"`
			}

			if err := json.NewDecoder(searchResp.Body).Decode(&searchResult); err == nil && len(searchResult.Results) > 0 {
				r0 := searchResult.Results[0]
				log.Printf("Found recent scan for %s. Using cached result.", u)

				var finalAppDecision bool = false
				if r0.Verdicts.Overall.Malicious || r0.Verdicts.Overall.Score > 0 {
					finalAppDecision = true
				} else {
					for _, cat := range r0.Verdicts.Overall.Categories {
						if cat == "phishing" || cat == "malware" {
							finalAppDecision = true
							break
						}
					}
				}

				return &Verdict{
					Score:           r0.Verdicts.Overall.Score,
					Cats:            r0.Verdicts.Overall.Categories,
					Report:          r0.Result,
					PlatformVerdict: r0.Verdicts.Overall.Malicious,
					FinalDecision:   finalAppDecision,
				}, nil
			}
		}
	} else {
		log.Printf("Rerun requested for %s. Bypassing cached urlscan.io search.", u)
	}

	// --- 2. If No Recent Scan Found or Rerun Requested, Submit a New One ---
	log.Printf("Submitting scan for %s to urlscan.io.", u)

	// This is the polling logic from before
	reqBody := strings.NewReader(`{"url":"` + u + `","visibility":"unlisted"}`)
	req, err := http.NewRequestWithContext(ctx, "POST", "https://urlscan.io/api/v1/scan/", reqBody)
	if err != nil {
		return nil, fmt.Errorf("create submit req: %w", err)
	}
	req.Header.Set("API-Key", URLScanAPIKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("submit scan: %w", err)
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			log.Printf("Error closing response body: %v", err)
		}
	}(resp.Body)

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read submit body: %w", err)
	}

	if resp.StatusCode == 400 {
		s := string(bodyBytes)
		if strings.Contains(s, "Scan prevented") || strings.Contains(s, "blocked from scanning") {
			return nil, fmt.Errorf("blocked by urlscan and no prior public scans found for %s", u)
		}
		return nil, fmt.Errorf("submit error: %s: %s", resp.Status, s)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("submit error: %s: %s", resp.Status, string(bodyBytes))
	}

	var submitResp struct {
		APIResultURL string `json:"api"`
		ResultURL    string `json:"result"`
		Message      string `json:"message"`
	}
	if err := json.Unmarshal(bodyBytes, &submitResp); err != nil {
		return nil, fmt.Errorf("decode submit resp: %w: %s", err, string(bodyBytes))
	}

	if submitResp.APIResultURL == "" {
		return nil, fmt.Errorf("submit response OK but no API result URL: %s", string(bodyBytes))
	}
	log.Printf("Scan submitted OK: %s. Polling %s...", submitResp.Message, submitResp.APIResultURL)

	pollTicker := time.NewTicker(5 * time.Second)
	defer pollTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("polling cancelled: %w", ctx.Err())
		case <-pollTicker.C:
			pollReq, err := http.NewRequestWithContext(ctx, "GET", submitResp.APIResultURL, nil)
			if err != nil {
				return nil, fmt.Errorf("failed to create poll request: %w", err)
			}
			pollResp, err := c.Do(pollReq)
			if err != nil {
				log.Printf("Poll request failed (%s), retrying: %v", submitResp.APIResultURL, err)
				continue
			}

			if pollResp.StatusCode == http.StatusNotFound {
				log.Printf("Scan for %s not ready, will poll again...", u)
				err := pollResp.Body.Close()
				if err != nil {
					return nil, err
				}
				continue
			}

			if pollResp.StatusCode != http.StatusOK {
				errBody, err := io.ReadAll(pollResp.Body)
				if err != nil {
					log.Printf("Failed to read error response body: %v", err)
					errBody = []byte("(unable to read error body)")
				}
				err = pollResp.Body.Close()
				if err != nil {
					return nil, err
				}
				return nil, fmt.Errorf("poll error: %s: %s", pollResp.Status, string(errBody))
			}

			var result struct {
				Verdicts struct {
					Overall struct {
						Score      int      `json:"score"`
						Categories []string `json:"categories"`
						Malicious  bool     `json:"malicious"`
					} `json:"overall"`
				} `json:"verdicts"`
			}
			if err := json.NewDecoder(pollResp.Body).Decode(&result); err != nil {
				err := pollResp.Body.Close()
				if err != nil {
					return nil, err
				}
				return nil, fmt.Errorf("decode final result: %w", err)
			}
			err = pollResp.Body.Close()
			if err != nil {
				return nil, err
			}

			log.Printf("Scan complete for %s. Score: %d. Platform Malicious: %t", u, result.Verdicts.Overall.Score, result.Verdicts.Overall.Malicious)

			var finalAppDecision bool = false
			if result.Verdicts.Overall.Malicious || result.Verdicts.Overall.Score > 0 {
				finalAppDecision = true
			} else {
				for _, cat := range result.Verdicts.Overall.Categories {
					if cat == "phishing" || cat == "malware" {
						finalAppDecision = true
						break
					}
				}
			}

			return &Verdict{
				Score:           result.Verdicts.Overall.Score,
				Cats:            result.Verdicts.Overall.Categories,
				Report:          submitResp.ResultURL,
				PlatformVerdict: result.Verdicts.Overall.Malicious,
				FinalDecision:   finalAppDecision,
			}, nil
		}
	}
}

type DomainVTStats struct {
	Harmless   int
	Malicious  int
	Suspicious int
	Undetected int
}

type vtCacheEntry struct {
	verdict     *Verdict
	domainStats *DomainVTStats
	timestamp   time.Time
}

var (
	vtCacheMu sync.RWMutex
	vtCache   = make(map[string]vtCacheEntry)
)

const vtCacheTTL = 6 * time.Hour

func getFromVTCache(key string) (*Verdict, *DomainVTStats, bool) {
	vtCacheMu.RLock()
	defer vtCacheMu.RUnlock()
	entry, exists := vtCache[key]
	if !exists {
		return nil, nil, false
	}
	if time.Since(entry.timestamp) > vtCacheTTL {
		return nil, nil, false
	}
	return entry.verdict, entry.domainStats, true
}

func setInVTCache(key string, v *Verdict, stats *DomainVTStats) {
	vtCacheMu.Lock()
	defer vtCacheMu.Unlock()
	vtCache[key] = vtCacheEntry{
		verdict:     v,
		domainStats: stats,
		timestamp:   time.Now(),
	}
}

//go:embed shared_hosting_domains.txt
var defaultSharedHostingDomains string

var (
	sharedHostingDomainsMu sync.RWMutex
	sharedHostingDomains   = make(map[string]struct{})

	vtBetaThresholdMu  sync.RWMutex
	vtBetaThresholdSet bool
	vtBetaThresholdVal bool
)

type contextKey string

const vtBetaThresholdContextKey contextKey = "vt_beta_threshold"

// SetVTBetaThreshold allows enabling or disabling the relaxed VirusTotal suspicious threshold at runtime.
func SetVTBetaThreshold(enabled bool) {
	vtBetaThresholdMu.Lock()
	defer vtBetaThresholdMu.Unlock()
	vtBetaThresholdSet = true
	vtBetaThresholdVal = enabled
}

// ResetVTBetaThreshold clears any runtime override and reverts to environment variables.
func ResetVTBetaThreshold() {
	vtBetaThresholdMu.Lock()
	defer vtBetaThresholdMu.Unlock()
	vtBetaThresholdSet = false
	vtBetaThresholdVal = false
}

// WithVTBetaThreshold returns a child context carrying the beta threshold setting.
func WithVTBetaThreshold(ctx context.Context, enabled bool) context.Context {
	return context.WithValue(ctx, vtBetaThresholdContextKey, enabled)
}

// IsVTBetaThresholdEnabled returns true if the relaxed VirusTotal threshold is enabled.
// It checks the provided context first (if any), then the runtime toggle, then environment variables.
func IsVTBetaThresholdEnabled(ctx ...context.Context) bool {
	if len(ctx) > 0 && ctx[0] != nil {
		if val, ok := ctx[0].Value(vtBetaThresholdContextKey).(bool); ok {
			return val
		}
	}

	vtBetaThresholdMu.RLock()
	isSet := vtBetaThresholdSet
	val := vtBetaThresholdVal
	vtBetaThresholdMu.RUnlock()
	if isSet {
		return val
	}

	for _, k := range []string{"BETA_VT_THRESHOLD", "VT_BETA_THRESHOLD", "BETA_SUSPICIOUS_THRESHOLD"} {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
		if v == "true" || v == "1" || v == "yes" {
			return true
		}
	}
	return false
}

func loadVTBetaThreshold() {
	for _, k := range []string{"BETA_VT_THRESHOLD", "VT_BETA_THRESHOLD", "BETA_SUSPICIOUS_THRESHOLD"} {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
		if v == "true" || v == "1" || v == "yes" {
			log.Println("Beta VT threshold enabled via environment (requires >=1 malicious or >=2 suspicious engines).")
			return
		}
	}
}

func init() {
	loadSharedHostingDomains()
	loadVTBetaThreshold()
}

func parseSharedHostingDomains(content string) map[string]struct{} {
	m := make(map[string]struct{})
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, "#"); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}
		if line != "" {
			m[strings.ToLower(line)] = struct{}{}
		}
	}
	return m
}

func findSharedHostingFile() string {
	if envPath := strings.TrimSpace(os.Getenv("SHARED_HOSTING_DOMAINS_FILE")); envPath != "" {
		if _, err := os.Stat(envPath); err == nil {
			return envPath
		}
	}

	candidates := []string{
		"shared_hosting_domains.txt",
		filepath.Join("Backend", "shared_hosting_domains.txt"),
		filepath.Join("..", "shared_hosting_domains.txt"),
	}

	if exePath, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exePath)
		candidates = append(candidates,
			filepath.Join(exeDir, "shared_hosting_domains.txt"),
			filepath.Join(exeDir, "Backend", "shared_hosting_domains.txt"),
		)
	}

	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func loadSharedHostingDomains() {
	sharedHostingDomainsMu.Lock()
	defer sharedHostingDomainsMu.Unlock()

	filePath := findSharedHostingFile()
	if filePath != "" {
		if data, err := os.ReadFile(filePath); err == nil && len(data) > 0 {
			sharedHostingDomains = parseSharedHostingDomains(string(data))
			log.Printf("Loaded %d shared hosting domains from %s", len(sharedHostingDomains), filePath)
			return
		}
	}

	if defaultSharedHostingDomains != "" {
		sharedHostingDomains = parseSharedHostingDomains(defaultSharedHostingDomains)
		log.Printf("Loaded %d default shared hosting domains from embedded configuration", len(sharedHostingDomains))
	}
}

func isSharedHostingDomain(d string) bool {
	sharedHostingDomainsMu.RLock()
	defer sharedHostingDomainsMu.RUnlock()

	d = strings.ToLower(strings.TrimSpace(d))
	if d == "" {
		return false
	}

	if _, ok := sharedHostingDomains[d]; ok {
		return true
	}

	for shared := range sharedHostingDomains {
		if strings.HasSuffix(d, "."+shared) {
			return true
		}
	}

	return false
}

func submitURLInBackground(u string) {
	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		submitURL := "https://www.virustotal.com/api/v3/urls"
		form := url.Values{}
		form.Add("url", u)
		body := strings.NewReader(form.Encode())

		submitReq, err := http.NewRequestWithContext(bgCtx, "POST", submitURL, body)
		if err != nil {
			return
		}
		submitReq.Header.Set("x-apikey", VTotalAPIKey)
		submitReq.Header.Set("content-type", "application/x-www-form-urlencoded")

		client := &http.Client{Timeout: 10 * time.Second}
		submitRes, err := client.Do(submitReq)
		if err != nil {
			return
		}
		defer func(Body io.ReadCloser) {
			_ = Body.Close()
		}(submitRes.Body)
		_, _ = io.CopyN(io.Discard, submitRes.Body, 1024)
	}()
}

func checkDomainVTotal(ctx context.Context, domain string) (*Verdict, *DomainVTStats, int, error) {
	if VTotalAPIKey == "" {
		return nil, nil, 0, fmt.Errorf("VTotal_API_KEY not set")
	}

	cleanDomain := strings.ToLower(strings.TrimSpace(domain))
	if cleanDomain == "" {
		return nil, nil, 0, fmt.Errorf("empty domain")
	}

	cacheKey := "domain:" + cleanDomain
	if IsVTBetaThresholdEnabled(ctx) {
		cacheKey = "domain:beta:" + cleanDomain
	}
	if v, stats, ok := getFromVTCache(cacheKey); ok {
		return v, stats, http.StatusOK, nil
	}

	queryCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	apiURL := fmt.Sprintf("https://www.virustotal.com/api/v3/domains/%s", url.PathEscape(cleanDomain))
	req, err := http.NewRequestWithContext(queryCtx, "GET", apiURL, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	req.Header.Set("x-apikey", VTotalAPIKey)
	req.Header.Set("accept", "application/json")

	client := &http.Client{Timeout: 8 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to query VT domain: %w", err)
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(res.Body)

	if res.StatusCode != http.StatusOK {
		return nil, nil, res.StatusCode, nil
	}

	var result struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Harmless   int `json:"harmless"`
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
					Undetected int `json:"undetected"`
				} `json:"last_analysis_stats"`
				Categories map[string]string `json:"categories"`
				Reputation int               `json:"reputation"`
			} `json:"attributes"`
		} `json:"data"`
	}

	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		return nil, nil, res.StatusCode, fmt.Errorf("decode VT domain result: %w", err)
	}

	stats := result.Data.Attributes.LastAnalysisStats
	score := stats.Malicious + stats.Suspicious
	malicious := stats.Malicious > 0
	var finalDecision bool
	if IsVTBetaThresholdEnabled(queryCtx) {
		finalDecision = malicious || stats.Suspicious >= 2
	} else {
		finalDecision = malicious || score > 0
	}

	cats := []string{}
	for _, c := range result.Data.Attributes.Categories {
		if c != "" {
			cats = append(cats, c)
		}
	}

	reportURL := fmt.Sprintf("https://www.virustotal.com/gui/domain/%s", cleanDomain)
	verdict := &Verdict{
		Score:           score,
		Cats:            cats,
		Report:          reportURL,
		PlatformVerdict: malicious,
		FinalDecision:   finalDecision,
	}

	domainStats := &DomainVTStats{
		Harmless:   stats.Harmless,
		Malicious:  stats.Malicious,
		Suspicious: stats.Suspicious,
		Undetected: stats.Undetected,
	}

	setInVTCache(cacheKey, verdict, domainStats)
	return verdict, domainStats, http.StatusOK, nil
}

func checkURLsVTotal(ctx context.Context, u string, bypassCacheOpt ...bool) (*Verdict, error) {
	if !isScannableURL(u) {
		return nil, fmt.Errorf("invalid or non-web URL scheme: %s", u)
	}
	if VTotalAPIKey == "" {
		return nil, fmt.Errorf("VTotal_API_KEY not set")
	}

	bypassCache := false
	if len(bypassCacheOpt) > 0 {
		bypassCache = bypassCacheOpt[0]
	}

	cacheKey := "url:" + u
	if IsVTBetaThresholdEnabled(ctx) {
		cacheKey = "url:beta:" + u
	}
	if !bypassCache {
		if cached, _, ok := getFromVTCache(cacheKey); ok {
			log.Printf("Found in-memory cached scan for %s. Using cached result.", u)
			return cached, nil
		}
	}

	client := &http.Client{Timeout: 10 * time.Second}

	// 1. Encode the URL in base64 (VT format requirement, no padding)
	encodedURL := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString([]byte(u))

	// Helper to submit a fresh scan to VT and poll for results (bounded by timeout)
	submitAndPoll := func() (*Verdict, error) {
		log.Printf("Submitting new scan to VirusTotal for %s...", u)
		submitURL := "https://www.virustotal.com/api/v3/urls"
		form := url.Values{}
		form.Add("url", u)
		body := strings.NewReader(form.Encode())

		submitReq, err := http.NewRequestWithContext(ctx, "POST", submitURL, body)
		if err != nil {
			return nil, err
		}
		submitReq.Header.Set("x-apikey", VTotalAPIKey)
		submitReq.Header.Set("content-type", "application/x-www-form-urlencoded")

		submitRes, err := client.Do(submitReq)
		if err != nil {
			return nil, fmt.Errorf("failed to submit URL: %w", err)
		}
		defer func(Body io.ReadCloser) {
			_ = Body.Close()
		}(submitRes.Body)

		if submitRes.StatusCode != http.StatusOK && submitRes.StatusCode != http.StatusCreated {
			b, _ := io.ReadAll(submitRes.Body)
			return nil, fmt.Errorf("submit error: %s: %s", submitRes.Status, string(b))
		}

		var submitData struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.NewDecoder(submitRes.Body).Decode(&submitData); err != nil {
			return nil, fmt.Errorf("decode submit response: %w", err)
		}

		analysisID := submitData.Data.ID
		log.Printf("Scan submitted. Polling Analysis ID: %s...", analysisID)

		pollURL := fmt.Sprintf("https://www.virustotal.com/api/v3/analyses/%s", analysisID)
		pollCtx, cancelPoll := context.WithTimeout(ctx, 10*time.Second)
		defer cancelPoll()

		// Initial check after 1.5s
		select {
		case <-pollCtx.Done():
			reportURL := fmt.Sprintf("https://www.virustotal.com/gui/url/%s/detection", encodedURL)
			return &Verdict{
				Score:           0,
				Cats:            []string{},
				Report:          reportURL,
				PlatformVerdict: false,
				FinalDecision:   false,
			}, nil
		case <-time.After(1500 * time.Millisecond):
		}

		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

		for {
			pollReq, err := http.NewRequestWithContext(pollCtx, "GET", pollURL, nil)
			if err != nil {
				return nil, err
			}
			pollReq.Header.Set("x-apikey", VTotalAPIKey)

			pollRes, err := client.Do(pollReq)
			if err != nil {
				log.Printf("poll failed, retrying: %v", err)
				select {
				case <-pollCtx.Done():
					reportURL := fmt.Sprintf("https://www.virustotal.com/gui/url/%s/detection", encodedURL)
					return &Verdict{
						Score:           0,
						Cats:            []string{},
						Report:          reportURL,
						PlatformVerdict: false,
						FinalDecision:   false,
					}, nil
				case <-ticker.C:
					continue
				}
			}

			bodyBytes, err := io.ReadAll(pollRes.Body)
			_ = pollRes.Body.Close()
			if err != nil {
				log.Printf("Failed to read poll response body: %v", err)
				select {
				case <-pollCtx.Done():
					reportURL := fmt.Sprintf("https://www.virustotal.com/gui/url/%s/detection", encodedURL)
					return &Verdict{
						Score:           0,
						Cats:            []string{},
						Report:          reportURL,
						PlatformVerdict: false,
						FinalDecision:   false,
					}, nil
				case <-ticker.C:
					continue
				}
			}

			if pollRes.StatusCode == http.StatusNotFound {
				log.Printf("analysis not ready, retrying...")
				select {
				case <-pollCtx.Done():
					reportURL := fmt.Sprintf("https://www.virustotal.com/gui/url/%s/detection", encodedURL)
					return &Verdict{
						Score:           0,
						Cats:            []string{},
						Report:          reportURL,
						PlatformVerdict: false,
						FinalDecision:   false,
					}, nil
				case <-ticker.C:
					continue
				}
			}

			if pollRes.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("poll error: %s", string(bodyBytes))
			}

			var result struct {
				Data struct {
					Attributes struct {
						Status string `json:"status"`
						Stats  struct {
							Harmless   int `json:"harmless"`
							Malicious  int `json:"malicious"`
							Suspicious int `json:"suspicious"`
							Undetected int `json:"undetected"`
						} `json:"stats"`
						Results map[string]struct {
							Category string `json:"category"`
						} `json:"results"`
					} `json:"attributes"`
				} `json:"data"`
			}

			if err := json.Unmarshal(bodyBytes, &result); err != nil {
				return nil, fmt.Errorf("decode result: %w", err)
			}

			if result.Data.Attributes.Status != "completed" {
				log.Printf("scan for %s still running, waiting...", u)
				select {
				case <-pollCtx.Done():
					log.Printf("VirusTotal analysis for %s timed out after 10s. Returning pending status.", u)
					reportURL := fmt.Sprintf("https://www.virustotal.com/gui/url/%s/detection", encodedURL)
					return &Verdict{
						Score:           0,
						Cats:            []string{},
						Report:          reportURL,
						PlatformVerdict: false,
						FinalDecision:   false,
					}, nil
				case <-ticker.C:
					continue
				}
			}

			// Build final verdict
			score := result.Data.Attributes.Stats.Malicious + result.Data.Attributes.Stats.Suspicious
			cats := []string{}
			for _, r := range result.Data.Attributes.Results {
				if r.Category != "undetected" && r.Category != "" {
					cats = append(cats, r.Category)
				}
			}

			malicious := result.Data.Attributes.Stats.Malicious > 0
			var finalDecision bool
			if IsVTBetaThresholdEnabled(pollCtx) {
				finalDecision = malicious || result.Data.Attributes.Stats.Suspicious >= 2
			} else {
				finalDecision = malicious || score > 0
			}
			reportURL := fmt.Sprintf("https://www.virustotal.com/gui/url/%s/detection", encodedURL)

			v := &Verdict{
				Score:           score,
				Cats:            cats,
				Report:          reportURL,
				PlatformVerdict: malicious,
				FinalDecision:   finalDecision,
			}
			setInVTCache(cacheKey, v, nil)
			return v, nil
		}
	}

	// Helper to fetch an existing cached report from VT
	getExistingReport := func(targetEncoded string) (*Verdict, int, error) {
		queryCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()

		apiURL := fmt.Sprintf("https://www.virustotal.com/api/v3/urls/%s", targetEncoded)
		req, err := http.NewRequestWithContext(queryCtx, "GET", apiURL, nil)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("x-apikey", VTotalAPIKey)
		req.Header.Set("accept", "application/json")

		res, err := client.Do(req)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to query VT: %w", err)
		}
		defer func(Body io.ReadCloser) {
			_ = Body.Close()
		}(res.Body)

		if res.StatusCode == http.StatusOK {
			var result struct {
				Data struct {
					Attributes struct {
						LastAnalysisStats struct {
							Harmless   int `json:"harmless"`
							Malicious  int `json:"malicious"`
							Suspicious int `json:"suspicious"`
							Undetected int `json:"undetected"`
						} `json:"last_analysis_stats"`
						LastAnalysisResults map[string]struct {
							Category string `json:"category"`
						} `json:"last_analysis_results"`
					} `json:"attributes"`
				} `json:"data"`
			}

			if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
				return nil, res.StatusCode, fmt.Errorf("decode existing result: %w", err)
			}

			score := result.Data.Attributes.LastAnalysisStats.Malicious + result.Data.Attributes.LastAnalysisStats.Suspicious
			cats := []string{}
			for _, r := range result.Data.Attributes.LastAnalysisResults {
				if r.Category != "undetected" && r.Category != "" {
					cats = append(cats, r.Category)
				}
			}

			malicious := result.Data.Attributes.LastAnalysisStats.Malicious > 0
			var finalDecision bool
			if IsVTBetaThresholdEnabled(queryCtx) {
				finalDecision = malicious || result.Data.Attributes.LastAnalysisStats.Suspicious >= 2
			} else {
				finalDecision = malicious || score > 0
			}
			reportURL := fmt.Sprintf("https://www.virustotal.com/gui/url/%s/detection", targetEncoded)

			return &Verdict{
				Score:           score,
				Cats:            cats,
				Report:          reportURL,
				PlatformVerdict: malicious,
				FinalDecision:   finalDecision,
			}, res.StatusCode, nil
		}

		return nil, res.StatusCode, nil
	}

	// 2. Check for an existing report for the full URL
	verdict, statusCode, err := getExistingReport(encodedURL)
	if err != nil {
		log.Printf("Querying existing VT scan for %s: %v", u, err)
	}
	if statusCode == http.StatusOK && verdict != nil {
		log.Printf("Found existing scan for %s on VirusTotal. Using cached result.", u)
		setInVTCache(cacheKey, verdict, nil)
		return verdict, nil
	}

	// 3. If exact URL not found (404), check if base URL or domain reputation can resolve it quickly
	if statusCode == http.StatusNotFound {
		parsed, parseErr := url.Parse(u)
		var host, rootDomain string
		if parseErr == nil {
			host = strings.ToLower(parsed.Hostname())
			if rDomain, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
				rootDomain = strings.ToLower(rDomain)
			} else {
				rootDomain = host
			}

			// Check base URL if query parameters exist
			if parsed.RawQuery != "" || parsed.Fragment != "" {
				baseURLStr := fmt.Sprintf("%s://%s%s", parsed.Scheme, parsed.Host, parsed.Path)
				if baseURLStr != u {
					baseEncoded := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString([]byte(baseURLStr))
					if baseVerdict, baseStatus, _ := getExistingReport(baseEncoded); baseStatus == http.StatusOK && baseVerdict != nil {
						log.Printf("Found existing scan for base URL %s on VirusTotal. Using result for %s.", baseURLStr, u)
						baseVerdict.Report = fmt.Sprintf("https://www.virustotal.com/gui/url/%s/detection", baseEncoded)
						setInVTCache(cacheKey, baseVerdict, nil)
						return baseVerdict, nil
					}
				}
			}
		}

		// Check if host / root domain is a shared hosting or dynamic tunnel service
		isSharedHosting := false
		if host != "" {
			if isSharedHostingDomain(host) || isSharedHostingDomain(rootDomain) {
				isSharedHosting = true
			}
		}

		// Fast path: Domain reputation check for standard corporate/organizational domains
		if host != "" && !isSharedHosting {
			domainVerdict, domainStats, domainStatus, _ := checkDomainVTotal(ctx, host)
			// If subdomain not found on VT or has 0 votes, try root domain
			if (domainStatus != http.StatusOK || (domainStats != nil && domainStats.Harmless == 0 && domainStats.Malicious == 0)) && rootDomain != "" && rootDomain != host {
				if rVerdict, rStats, rStatus, _ := checkDomainVTotal(ctx, rootDomain); rStatus == http.StatusOK && rVerdict != nil {
					domainVerdict = rVerdict
					domainStats = rStats
					domainStatus = rStatus
				}
			}

			if domainStatus == http.StatusOK && domainVerdict != nil && domainStats != nil {
				// If domain is clean and established on VirusTotal (at least 1 harmless vote, 0 malicious, 0 suspicious or <2 if beta enabled)
				cleanSuspiciousMax := 0
				if IsVTBetaThresholdEnabled(ctx) {
					cleanSuspiciousMax = 1
				}
				if domainStats.Harmless >= 1 && domainStats.Malicious == 0 && domainStats.Suspicious <= cleanSuspiciousMax {
					log.Printf("Domain %s is verified clean on VirusTotal (%d harmless engines). Using domain reputation and queuing background scan for %s.", host, domainStats.Harmless, u)
					submitURLInBackground(u)

					cleanVerdict := &Verdict{
						Score:           0,
						Cats:            domainVerdict.Cats,
						Report:          fmt.Sprintf("https://www.virustotal.com/gui/url/%s/detection", encodedURL),
						PlatformVerdict: false,
						FinalDecision:   false,
					}
					setInVTCache(cacheKey, cleanVerdict, nil)
					return cleanVerdict, nil
				}

				// If domain has malicious or suspicious flags on VirusTotal, the full URL is checked fully.
				domainHasFlags := domainVerdict.FinalDecision || domainStats.Malicious > 0 || domainStats.Suspicious > 0
				if IsVTBetaThresholdEnabled(ctx) {
					domainHasFlags = domainVerdict.FinalDecision || domainStats.Malicious > 0 || domainStats.Suspicious >= 2
				}
				if domainHasFlags {
					log.Printf("Domain %s has malicious/suspicious flags on VirusTotal (malicious: %d, suspicious: %d) — checking full URL %s fully...", host, domainStats.Malicious, domainStats.Suspicious, u)
					// Fall through to submitAndPoll() so the full URL is checked fully!
				}
			}
		}

		// If domain is shared hosting, has flags, or has 0 reputation on VT (brand new / unknown):
		// Submit live scan and poll the full URL fully (with 10-second bounded timeout)
		log.Printf("Checking full URL on VirusTotal for %s...", u)
		verdict, err := submitAndPoll()
		if err == nil && verdict != nil {
			return verdict, nil
		}

		// Fallback check
		if fallbackVerdict, _, fallbackErr := getExistingReport(encodedURL); fallbackErr == nil && fallbackVerdict != nil {
			log.Printf("Successfully fell back to existing VirusTotal report for %s.", u)
			setInVTCache(cacheKey, fallbackVerdict, nil)
			return fallbackVerdict, nil
		}
		return nil, err
	}

	return nil, fmt.Errorf("unexpected VT status code: %d", statusCode)
}

// In main.go (can be a new function)

func analyseForExecutables(env *enmime.Envelope) (found bool, message string, total int) {
	dangerousExtensions := map[string]struct{}{
		".mobileconfig": {},
		".exe":          {},
		".dmg":          {},
		".sh":           {},
		".bat":          {},
		".js":           {},
		".vbs":          {},
	}

	allAttachments := append(env.Attachments, env.OtherParts...)
	total = len(allAttachments)
	if total == 0 {
		return false, "No attachments found in the email.", 0
	}
	for _, attachment := range allAttachments {
		ext := strings.ToLower(filepath.Ext(attachment.FileName))
		if _, found := dangerousExtensions[ext]; found {
			message = fmt.Sprintf("Found dangerous attachment: %s", attachment.FileName)
			return true, message, total
		}
	}
	return false, "No dangerous attachments found.", total
}

func isScannableURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "#" {
		return false
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "mailto:") ||
		strings.HasPrefix(lower, "tel:") ||
		strings.HasPrefix(lower, "sms:") ||
		strings.HasPrefix(lower, "callto:") ||
		strings.HasPrefix(lower, "javascript:") ||
		strings.HasPrefix(lower, "data:") ||
		strings.HasPrefix(lower, "cid:") ||
		strings.HasPrefix(lower, "#") {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if parsed.Scheme != "" && parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	if parsed.Scheme == "" {
		if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "www.") {
			return false
		}
	}
	return true
}

type SensitiveKeywordGroup struct {
	Category string
	Keywords []string
}

var SensitiveKeywordGroups = []SensitiveKeywordGroup{
	{
		Category: "account activation",
		Keywords: []string{"activate", "activation"},
	},
	{
		Category: "account confirmation",
		Keywords: []string{"confirm", "confirmation", "verify", "verification"},
	},
	{
		Category: "password reset",
		Keywords: []string{"reset password", "password reset", "reset-password", "password-reset", "change password", "change-password", "forgot password", "forgot-password", "recover account", "unlock"},
	},
	{
		Category: "one-time login",
		Keywords: []string{"magic link", "instant login", "auto-login", "one-time", "magic-link", "verification code", "security code", "passcode"},
	},
	{
		Category: "unsubscribe",
		Keywords: []string{"unsubscribe", "opt-out", "optout", "opt-in", "subscription", "preferences"},
	},
	{
		Category: "workflow approval",
		Keywords: []string{"approve", "reject", "accept", "decline", "authorize", "consent"},
	},
	{
		Category: "invitation",
		Keywords: []string{"invitation", "join team"},
	},
	{
		Category: "account action",
		Keywords: []string{"delete", "cancel", "remove", "terminate", "downgrade"},
	},
	{
		Category: "payment",
		Keywords: []string{"pay now", "invoice", "checkout", "billing", "purchase"},
	},
}

// checkSensitiveURL checks if a link URL or text contains sensitive keywords (tokens, verification, etc.)
// and returns whether it is sensitive along with a human-readable category.
func checkSensitiveURL(linkUrl, linkText string) (bool, string) {
	combined := strings.ToLower(linkUrl + " " + linkText)
	normalized := strings.ReplaceAll(combined, "-", " ")
	normalized = strings.ReplaceAll(normalized, "_", " ")
	normalized = strings.ReplaceAll(normalized, "/", " ")

	// Explicit check for password reset/change phrases
	if (strings.Contains(combined, "reset") || strings.Contains(combined, "change")) && strings.Contains(combined, "password") {
		fmt.Printf("Sensitive URL detected (password reset): %s %s\n", linkUrl, linkText)
		return true, "password reset"
	}

	for _, group := range SensitiveKeywordGroups {
		for _, kw := range group.Keywords {
			if strings.Contains(combined, kw) || strings.Contains(normalized, kw) {
				fmt.Printf("Sensitive URL detected (%s): %s %s\n", group.Category, linkUrl, linkText)
				return true, group.Category
			}
		}
	}
	return false, ""
}

func isSensitiveURL(linkUrl, linkText string) bool {
	isSens, _ := checkSensitiveURL(linkUrl, linkText)
	return isSens
}

// Add this function to extract URLs + Anchor Text
func extractLinksFromHTML(htmlStr string) []LinkData {
	var links []LinkData
	doc, err := html.Parse(strings.NewReader(htmlStr))
	if err != nil {
		return links
	}
	var f func(*html.Node)
	f = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "a" {
			var href string
			for _, a := range n.Attr {
				if a.Key == "href" {
					href = a.Val
					break
				}
			}
			if href != "" {
				text := ""
				// Basic text extraction from the anchor tag
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					if c.Type == html.TextNode {
						text += c.Data
					}
				}
				links = append(links, LinkData{URL: href, Text: strings.TrimSpace(text)})
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			f(c)
		}
	}
	f(doc)
	return links
}

func lookupTXTWithTimeout(host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupTXT(ctx, host)
}

func getHeaderValues(emailHeaders map[string][]string, env *enmime.Envelope, name string) []string {
	var results []string
	canonical := textproto.CanonicalMIMEHeaderKey(name)
	if emailHeaders != nil {
		if vals, ok := emailHeaders[canonical]; ok {
			results = append(results, vals...)
		} else {
			for k, v := range emailHeaders {
				if strings.EqualFold(k, name) {
					results = append(results, v...)
				}
			}
		}
	}
	if len(results) == 0 && env != nil && env.Root != nil && env.Root.Header != nil {
		for k, v := range env.Root.Header {
			if strings.EqualFold(k, name) {
				results = append(results, v...)
			}
		}
	}
	return results
}

func analyzeEmailSpoofing(env *enmime.Envelope, Email EmailData) EmailSpoofAnalysisResult {
	domain := Email.Domain
	if domain == "" {
		domain = Email.subDomain
	}

	arHeaders := getHeaderValues(Email.Headers, env, "Authentication-Results")
	arcHeaders := getHeaderValues(Email.Headers, env, "ARC-Authentication-Results")
	recSPFHeaders := getHeaderValues(Email.Headers, env, "Received-SPF")
	dkimSigHeaders := getHeaderValues(Email.Headers, env, "DKIM-Signature")
	hasDKIMSignature := len(dkimSigHeaders) > 0

	reSPF := regexp.MustCompile(`(?i)\bspf\s*=\s*([a-z]+)`)
	reDKIM := regexp.MustCompile(`(?i)\bdkim\s*=\s*([a-z]+)`)
	reDMARC := regexp.MustCompile(`(?i)\bdmarc\s*=\s*([a-z]+)`)
	reCompAuth := regexp.MustCompile(`(?i)\bcompauth\s*=\s*([a-z]+)`)
	reRecSPF := regexp.MustCompile(`(?i)\b(pass|fail|softfail|neutral|none|permerror|temperror)\b`)

	var (
		spfStatus      string
		dkimStatus     string
		dmarcStatus    string
		compAuthStatus string
		authenticMTA   string
	)

	allAuthHeaders := append(arHeaders, arcHeaders...)
	for _, ar := range allAuthHeaders {
		clean := strings.ReplaceAll(strings.ReplaceAll(ar, "\r\n", " "), "\n", " ")
		parts := strings.SplitN(clean, ";", 2)
		if authenticMTA == "" && len(parts) > 0 {
			mtaCandidate := strings.TrimSpace(parts[0])
			if !strings.Contains(mtaCandidate, "=") && mtaCandidate != "" {
				authenticMTA = mtaCandidate
			}
		}
		if m := reSPF.FindStringSubmatch(clean); len(m) > 1 {
			val := strings.ToLower(m[1])
			if spfStatus == "" || spfStatus == "none" || spfStatus == "neutral" || val == "fail" {
				spfStatus = val
			}
		}
		if m := reDKIM.FindStringSubmatch(clean); len(m) > 1 {
			val := strings.ToLower(m[1])
			if dkimStatus == "" || dkimStatus == "none" || dkimStatus == "neutral" || val == "fail" {
				dkimStatus = val
			}
		}
		if m := reDMARC.FindStringSubmatch(clean); len(m) > 1 {
			val := strings.ToLower(m[1])
			if dmarcStatus == "" || dmarcStatus == "none" || val == "fail" {
				dmarcStatus = val
			}
		}
		if m := reCompAuth.FindStringSubmatch(clean); len(m) > 1 {
			val := strings.ToLower(m[1])
			if compAuthStatus == "" || val == "fail" {
				compAuthStatus = val
			}
		}
	}

	for _, recSPF := range recSPFHeaders {
		clean := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(recSPF, "\r\n", " "), "\n", " "))
		if m := reRecSPF.FindStringSubmatch(clean); len(m) > 1 {
			val := strings.ToLower(m[1])
			if spfStatus == "" || spfStatus == "none" || spfStatus == "neutral" || val == "fail" {
				spfStatus = val
			}
		}
	}

	var (
		hasDmarcRecord bool
		dmarcPolicy    string
		hasSpfRecord   bool
	)

	if domain != "" {
		if txts, err := lookupTXTWithTimeout("_dmarc." + domain); err == nil {
			for _, txt := range txts {
				if strings.Contains(strings.ToUpper(txt), "V=DMARC1") {
					hasDmarcRecord = true
					reP := regexp.MustCompile(`(?i)\bp\s*=\s*(reject|quarantine|none)`)
					if pm := reP.FindStringSubmatch(txt); len(pm) > 1 {
						dmarcPolicy = strings.ToLower(pm[1])
					}
					break
				}
			}
		}
		if txts, err := lookupTXTWithTimeout(domain); err == nil {
			for _, txt := range txts {
				if strings.Contains(strings.ToLower(txt), "v=spf1") {
					hasSpfRecord = true
					break
				}
			}
		}
	}

	maxImpact := positiveImpact("EmailSpoofDetection")
	if maxImpact <= 0 {
		maxImpact = 20
	}
	unverifiedImpact := 10

	var (
		status      string
		scoreImpact int
		message     string
	)

	isSpoofed := false
	if dmarcStatus == "fail" {
		isSpoofed = true
		message = "Failed DMARC authentication. The domain owner specifies this email is unauthorized."
	} else if compAuthStatus == "fail" {
		isSpoofed = true
		message = "Email provider flagged sender composite authentication as failed (spoofing detected)."
	} else if spfStatus == "fail" && dkimStatus == "fail" {
		isSpoofed = true
		message = "Failed both SPF and DKIM authentication. Sender server is not authorized for this domain."
	} else if spfStatus == "fail" && (dkimStatus == "none" || dkimStatus == "" && !hasDKIMSignature) {
		isSpoofed = true
		message = "Failed SPF authentication. The sending server is not authorized by the sender domain."
	} else if dkimStatus == "fail" && (spfStatus == "fail" || spfStatus == "softfail" || spfStatus == "none" || spfStatus == "") {
		isSpoofed = true
		message = "Failed DKIM verification. The email digital signature did not verify or was altered."
	} else if spfStatus == "softfail" && dmarcPolicy == "reject" && dkimStatus != "pass" {
		isSpoofed = true
		message = "Failed SPF authorization (softfail) on a domain requiring strict DMARC rejection."
	} else if hasDmarcRecord && dmarcPolicy == "reject" && (spfStatus == "fail" || (spfStatus == "softfail" && dkimStatus != "pass")) {
		isSpoofed = true
		message = "Sender domain has strict DMARC protection (p=reject) and message failed authentication."
	}

	if isSpoofed {
		status = "Spoofed"
		scoreImpact = 0
	} else {
		isAuthentic := false
		if dmarcStatus == "pass" || dmarcStatus == "bestguesspass" {
			isAuthentic = true
			message = "Passed DMARC, SPF, and DKIM authentication. Sender identity is confirmed authentic."
		} else if dkimStatus == "pass" && spfStatus == "pass" {
			isAuthentic = true
			message = "Passed SPF and DKIM authentication. Sender server and digital signature verified."
		} else if dkimStatus == "pass" && spfStatus != "fail" && compAuthStatus != "fail" {
			isAuthentic = true
			message = "Digital signature verified (DKIM pass). Sender is authenticated."
		} else if spfStatus == "pass" && dkimStatus != "fail" && dmarcStatus != "fail" && compAuthStatus != "fail" {
			isAuthentic = true
			message = "Sending server authorized by domain SPF record (SPF pass). Sender is authenticated."
		} else if compAuthStatus == "pass" && spfStatus != "fail" && dkimStatus != "fail" {
			isAuthentic = true
			message = "Passed email provider composite authentication. Sender is authenticated."
		}

		if isAuthentic {
			status = "Authentic"
			scoreImpact = maxImpact
		} else {
			status = "Unverified"
			scoreImpact = unverifiedImpact
			if domain != "" && (hasDmarcRecord || hasSpfRecord) {
				message = fmt.Sprintf("Domain '%s' publishes email security records, but email lacks provider authentication headers.", domain)
			} else {
				message = "No email provider authentication headers (SPF/DKIM) found. Sender identity could not be confirmed."
			}
		}
	}

	return EmailSpoofAnalysisResult{
		Status:         status,
		Message:        message,
		ScoreImpact:    scoreImpact,
		SPF:            spfStatus,
		DKIM:           dkimStatus,
		DMARC:          dmarcStatus,
		CompAuth:       compAuthStatus,
		DMARCPolicy:    dmarcPolicy,
		HasSPFRecord:   hasSpfRecord,
		HasDMARCRecord: hasDmarcRecord,
		SenderDomain:   domain,
		AuthenticMTA:   authenticMTA,
	}
}

type RequestedActionAnalysisResult struct {
	IsRequestedAction bool   `json:"isRequestedAction"`
	Category          string `json:"category,omitempty"`
	WarningTitle      string `json:"warningTitle,omitempty"`
	WarningMessage    string `json:"warningMessage,omitempty"`
}

func isRequestedCategory(cat string) bool {
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case "password reset", "account activation", "account confirmation", "one-time login", "verification code":
		return true
	default:
		return false
	}
}

func buildRequestedActionResult(category string) RequestedActionAnalysisResult {
	cat := strings.ToLower(strings.TrimSpace(category))
	var title, msg string
	switch cat {
	case "password reset":
		title = "Password Reset Request"
		msg = "Password reset emails should only arrive if you requested them. If you did not make this request, someone else may be attempting to access your account or it could be a phishing attempt."
	case "account activation":
		title = "Account Activation Request"
		msg = "Account activation emails should only arrive if you recently registered. If you did not create an account or request this, someone else may be attempting to use your email or it could be a phishing attempt."
	case "account confirmation":
		title = "Account Confirmation Request"
		msg = "Account confirmation emails should only arrive if you recently signed up or updated your account. If you did not make this request, treat this email with caution."
	case "one-time login", "verification code":
		title = "Login / Verification Code"
		msg = "Login and verification codes should only arrive if you are actively attempting to sign in. If you did not request this code, do not share or enter it anywhere."
	default:
		title = "User-Requested Action"
		msg = "This email involves an action that typically only arrives when requested. If you did not make this request, be cautious and do not click links or share verification codes."
	}
	return RequestedActionAnalysisResult{
		IsRequestedAction: true,
		Category:          cat,
		WarningTitle:      title,
		WarningMessage:    msg,
	}
}

func analyzeRequestedAction(Email EmailData) RequestedActionAnalysisResult {
	// 1. Check extracted links from HTML
	if strings.TrimSpace(Email.HTML) != "" {
		htmlLinks := extractLinksFromHTML(Email.HTML)
		for _, l := range htmlLinks {
			decodedURL := html.UnescapeString(strings.TrimSpace(l.URL))
			if isSens, cat := checkSensitiveURL(decodedURL, l.Text); isSens {
				if isRequestedCategory(cat) {
					return buildRequestedActionResult(cat)
				}
			}
		}
	}

	// 2. Check plain text links
	if strings.TrimSpace(Email.Text) != "" {
		textLinks := getURL(Email.Text)
		for _, u := range textLinks {
			decodedURL := html.UnescapeString(strings.TrimSpace(u))
			if isSens, cat := checkSensitiveURL(decodedURL, ""); isSens {
				if isRequestedCategory(cat) {
					return buildRequestedActionResult(cat)
				}
			}
		}
	}

	// 3. Check Subject and content text for requested actions
	content := strings.ToLower(Email.Subject + "\n" + Email.Text)
	subjectLower := strings.ToLower(Email.Subject)

	// Password reset patterns
	rePasswordReset := regexp.MustCompile(`(?i)\b(reset\s*(your\s*)?password|password\s*reset|change\s*(your\s*)?password|forgot\s*(your\s*)?password|password\s*recovery|recover\s*(your\s*)?account|unlock\s*(your\s*)?account|temporary\s*password)\b`)
	if rePasswordReset.MatchString(subjectLower) || rePasswordReset.MatchString(content) {
		return buildRequestedActionResult("password reset")
	}

	// Account activation patterns
	reAccountActivation := regexp.MustCompile(`(?i)\b(activate\s*(your\s*)?account|account\s*activation|activate\s*(your\s*)?registration)\b`)
	if reAccountActivation.MatchString(subjectLower) || reAccountActivation.MatchString(content) {
		return buildRequestedActionResult("account activation")
	}

	// Account confirmation / email verification patterns
	reAccountConfirmation := regexp.MustCompile(`(?i)\b(confirm\s*(your\s*)?(email|account)|verify\s*(your\s*)?(email|account)|email\s*verification|account\s*verification|confirm\s*registration|complete\s*(your\s*)?registration)\b`)
	if reAccountConfirmation.MatchString(subjectLower) || reAccountConfirmation.MatchString(content) {
		return buildRequestedActionResult("account confirmation")
	}

	// One-time login / verification code patterns
	reVerificationCode := regexp.MustCompile(`(?i)\b(one-time\s*(passcode|password)|verification\s*code|security\s*code|login\s*code|magic\s*link|sign-in\s*code|2fa\s*code|two-factor\s*authentication|access\s*code|single-use\s*code)\b`)
	if reVerificationCode.MatchString(subjectLower) || reVerificationCode.MatchString(content) {
		return buildRequestedActionResult("one-time login")
	}

	return RequestedActionAnalysisResult{
		IsRequestedAction: false,
	}
}
