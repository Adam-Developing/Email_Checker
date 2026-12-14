package main

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "github.com/glebarez/sqlite"
)

func seedTestCompanyDB(t *testing.T) *sql.DB {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test_wikidata.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open test sqlite db: %v", err)
	}
	schema := `
		CREATE TABLE websites (
			item TEXT,
			item_label TEXT,
			website TEXT,
			type_label TEXT,
			domain TEXT,
			subdomain TEXT,
			PRIMARY KEY (item, website)
		);
		CREATE TABLE allow_list (word TEXT PRIMARY KEY);
		CREATE TABLE protected_brands (sld TEXT PRIMARY KEY, sensitivity INTEGER DEFAULT 2);
	`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		t.Fatalf("create schema: %v", err)
	}

	websites := [][3]string{
		{"Q1", "Amazon", "amazon.com"},
		{"Q1", "Amazon", "amazon.co.uk"},
		{"Q2", "PayPal", "paypal.com"},
		{"Q3", "Google", "google.com"},
		{"Q4", "WordPress", "wordpress.com"},
		{"Q5", "Dropbox", "dropbox.com"},
		{"Q6", "Microsoft", "microsoft.com"},
		{"Q7", "Halal Org", "halal.org.ua"},
		{"Q8", "Haval", "haval.com"},
		{"Q9", "Acme Solutions Ltd", "acme-example.co.uk"},
	}
	for _, w := range websites {
		if _, err := db.Exec(`INSERT INTO websites (item, item_label, website, type_label, domain) VALUES (?, ?, ?, 'Company', ?)`, w[0], w[1], "https://"+w[2], w[2]); err != nil {
			_ = db.Close()
			t.Fatalf("insert website %v: %v", w, err)
		}
	}

	brands := []string{"amazon", "paypal", "google", "wordpress", "dropbox", "microsoft", "halal", "haval"}
	for _, b := range brands {
		if _, err := db.Exec(`INSERT INTO protected_brands (sld) VALUES (?)`, b); err != nil {
			_ = db.Close()
			t.Fatalf("insert brand %s: %v", b, err)
		}
	}

	for _, word := range []string{"the", "and", "apple"} {
		_, _ = db.Exec(`INSERT INTO allow_list (word) VALUES (?)`, word)
	}
	return db
}

func TestVerifyCompany_UsesOrganizationName(t *testing.T) {
	db := seedTestCompanyDB(t)
	defer db.Close()

	// Temporarily clear Google Search credentials to guarantee DB-only verification without network calls.
	origKey, origCX := googleSearchAPIKey, googleSearchCX
	googleSearchAPIKey, googleSearchCX = "", ""
	defer func() {
		googleSearchAPIKey, googleSearchCX = origKey, origCX
	}()

	// 1. Case-insensitive match by OrganizationName
	ok, err := verifyCompany(db, EmailAnalysis{OrganizationFound: true, OrganizationName: "paypal"}, "gb", EmailData{Domain: "paypal.com"})
	if err != nil || !ok {
		t.Errorf("expected PayPal + paypal.com to verify via DB, got ok=%v err=%v", ok, err)
	}

	// 2. Prefix match ("Acme" matching "Acme Solutions Ltd" for acme-example.co.uk)
	ok, err = verifyCompany(db, EmailAnalysis{OrganizationFound: true, OrganizationName: "Acme"}, "gb", EmailData{Domain: "acme-example.co.uk"})
	if err != nil || !ok {
		t.Errorf("expected Acme + acme-example.co.uk to verify via prefix match, got ok=%v err=%v", ok, err)
	}

	// 3. Impersonation mismatch (claims PayPal from evil-domain.com)
	ok, err = verifyCompany(db, EmailAnalysis{OrganizationFound: true, OrganizationName: "PayPal"}, "gb", EmailData{Domain: "evil-domain.com"})
	if err != nil || ok {
		t.Errorf("expected PayPal + evil-domain.com to fail verification, got ok=%v err=%v", ok, err)
	}

	// 4. Self-domain brand ("reasonera.com" sent from "reasonera.com")
	ok, err = verifyCompany(db, EmailAnalysis{OrganizationFound: true, OrganizationName: "reasonera.com"}, "gb", EmailData{Domain: "reasonera.com"})
	if err != nil || !ok {
		t.Errorf("expected self-domain brand reasonera.com to verify, got ok=%v err=%v", ok, err)
	}
}

func TestCheckDomainReal_EnhancedAndFalsePositiveScenarios(t *testing.T) {
	db := seedTestCompanyDB(t)
	defer db.Close()

	tests := []struct {
		domain         string
		expectedStatus int
		description    string
	}{
		{"amzaon.com", 0, "Transposition (Damerau-Levenshtein distance 1)"},
		{"paypa1.com", 0, "1 -> l visual confusable"},
		{"arnazon.com", 0, "rn -> m visual confusable"},
		{"g00gle.com", 0, "0 -> o visual confusable"},
		{"vvordpress.com", 0, "vv -> w visual confusable"},
		{"clropbox.com", 0, "cl -> d visual confusable"},
		{"xn--pypal-4ve.com", 0, "Punycode for Cyrillic 'а' lookalike"},
		{"paypa!-login.com", 0, "Token match with ! -> l and keyword"},
		{"microsft.com", 0, "6+ char pure deletion typo"},
		{"paypal.com", 1, "Legitimate exact match"},
		{"amazon.co.uk", 1, "Legitimate exact match"},
		{"halal.sh", 2, "Plain-ASCII short SLD on .sh (must not false-positive against halal.org.ua or haval)"},
		{"quhgfaktc.commun-platform.podesreiergmy.me", 2, "Random domain (no similarity)"},
	}

	for _, tc := range tests {
		status, matched, err := checkDomainReal(db, tc.domain)
		if err != nil {
			t.Errorf("[%s] unexpected error: %v", tc.domain, err)
			continue
		}
		if status != tc.expectedStatus {
			t.Errorf("[%s - %s] expected status %d, got %d (matched: %q)", tc.domain, tc.description, tc.expectedStatus, status, matched)
		}
	}
}
