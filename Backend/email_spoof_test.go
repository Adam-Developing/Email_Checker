package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMaxScoreForWithEmailSpoofing(t *testing.T) {
	allEnabled := map[string]bool{
		"checkDomain":           true,
		"checkEmailSpoofing":    true,
		"checkUrls":             true,
		"checkAttachments":      true,
		"checkTextAnalysis":     true,
		"checkRenderedAnalysis": true,
	}
	scoreWithSpoof := MaxScoreFor(allEnabled)

	spoofDisabled := map[string]bool{
		"checkDomain":           true,
		"checkEmailSpoofing":    false,
		"checkUrls":             true,
		"checkAttachments":      true,
		"checkTextAnalysis":     true,
		"checkRenderedAnalysis": true,
	}
	scoreWithoutSpoof := MaxScoreFor(spoofDisabled)

	diff := scoreWithSpoof - scoreWithoutSpoof
	if diff != 20.0 {
		t.Errorf("Expected MaxScoreFor difference with checkEmailSpoofing to be 20, got %v (with: %v, without: %v)", diff, scoreWithSpoof, scoreWithoutSpoof)
	}
}

func TestAnalyzeEmailSpoofing_Cases(t *testing.T) {
	tests := []struct {
		name           string
		email          EmailData
		expectedStatus string
		expectedScore  int
	}{
		{
			name: "All pass in Authentication-Results",
			email: EmailData{
				Domain:    "legitcorp.com",
				subDomain: "mail.legitcorp.com",
				Headers: map[string][]string{
					"Authentication-Results": {
						"mx.google.com; dkim=pass header.i=@legitcorp.com; spf=pass (google.com: domain of sender@legitcorp.com designates 1.2.3.4 as permitted sender); dmarc=pass (p=REJECT)",
					},
				},
			},
			expectedStatus: "Authentic",
			expectedScore:  20,
		},
		{
			name: "DKIM pass alone",
			email: EmailData{
				Domain:    "company.com",
				subDomain: "company.com",
				Headers: map[string][]string{
					"Authentication-Results": {
						"protection.outlook.com; dkim=pass (signature was verified) header.d=company.com; spf=none",
					},
				},
			},
			expectedStatus: "Authentic",
			expectedScore:  20,
		},
		{
			name: "Received-SPF pass",
			email: EmailData{
				Domain:    "service.com",
				subDomain: "service.com",
				Headers: map[string][]string{
					"Received-Spf": {
						"pass (protection.outlook.com: domain of service.com designates 5.6.7.8 as permitted sender)",
					},
				},
			},
			expectedStatus: "Authentic",
			expectedScore:  20,
		},
		{
			name: "DMARC fail (Spoofed)",
			email: EmailData{
				Domain:    "bank.com",
				subDomain: "bank.com",
				Headers: map[string][]string{
					"Authentication-Results": {
						"mx.google.com; dmarc=fail action=reject header.from=bank.com; spf=fail; dkim=fail",
					},
				},
			},
			expectedStatus: "Spoofed",
			expectedScore:  0,
		},
		{
			name: "CompAuth fail (Microsoft Outlook Spoofed)",
			email: EmailData{
				Domain:    "rewards.com",
				subDomain: "rewards.com",
				Headers: map[string][]string{
					"Authentication-Results": {
						"spf=none smtp.mailfrom=rewards.com; dkim=none; dmarc=none; compauth=fail reason=001",
					},
				},
			},
			expectedStatus: "Spoofed",
			expectedScore:  0,
		},
		{
			name: "SPF fail and DKIM fail (Spoofed)",
			email: EmailData{
				Domain:    "figma.com",
				subDomain: "figma.com",
				Headers: map[string][]string{
					"Authentication-Results": {
						"spf=fail (sender IP is 91.220.42.227) smtp.mailfrom=email.figma.com; dkim=fail (body hash did not verify)",
					},
				},
			},
			expectedStatus: "Spoofed",
			expectedScore:  0,
		},
		{
			name: "SPF fail with no DKIM (Spoofed)",
			email: EmailData{
				Domain:    "target.com",
				subDomain: "target.com",
				Headers: map[string][]string{
					"Received-Spf": {
						"fail (google.com: domain of target.com does not designate 10.0.0.1 as permitted sender)",
					},
				},
			},
			expectedStatus: "Spoofed",
			expectedScore:  0,
		},
		{
			name: "DKIM signature fail (Spoofed)",
			email: EmailData{
				Domain:    "secure.com",
				subDomain: "secure.com",
				Headers: map[string][]string{
					"Authentication-Results": {
						"protection.outlook.com; dkim=fail (body hash did not verify); spf=none",
					},
				},
			},
			expectedStatus: "Spoofed",
			expectedScore:  0,
		},
		{
			name: "No headers on neutral domain (Unverified)",
			email: EmailData{
				Domain:    "nonexistent-test-domain-1234567.xyz",
				subDomain: "nonexistent-test-domain-1234567.xyz",
				Headers:   map[string][]string{},
			},
			expectedStatus: "Unverified",
			expectedScore:  10,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := analyzeEmailSpoofing(nil, tc.email)
			if res.Status != tc.expectedStatus {
				t.Errorf("%s: expected status %q, got %q (message: %s)", tc.name, tc.expectedStatus, res.Status, res.Message)
			}
			if res.ScoreImpact != tc.expectedScore {
				t.Errorf("%s: expected score %d, got %d", tc.name, tc.expectedScore, res.ScoreImpact)
			}
		})
	}
}

func TestAnalyzeEmailSpoofing_SyntheticEMLParsing(t *testing.T) {
	cases := []struct {
		name           string
		rawEML         string
		expectedStatus string
		expectedScore  int
	}{
		{
			name: "Spoofed corporate domain (SPF and DKIM fail)",
			rawEML: "From: Billing Team <billing@example-corp.com>\r\n" +
				"To: victim@example.org\r\n" +
				"Subject: Urgent Invoice\r\n" +
				"Authentication-Results: mx.google.com; spf=fail (sender IP is 203.0.113.9) smtp.mailfrom=example-corp.com; dkim=fail\r\n" +
				"MIME-Version: 1.0\r\n" +
				"Content-Type: text/plain; charset=\"UTF-8\"\r\n\r\n" +
				"Please pay immediately.\r\n",
			expectedStatus: "Spoofed",
			expectedScore:  0,
		},
		{
			name: "Spoofed retail brand (DMARC and CompAuth fail)",
			rawEML: "From: Rewards <promo@retail-brand.example>\r\n" +
				"To: victim@example.org\r\n" +
				"Subject: You won a gift card\r\n" +
				"Authentication-Results: spf=none smtp.mailfrom=retail-brand.example; dkim=none; dmarc=fail; compauth=fail reason=001\r\n" +
				"MIME-Version: 1.0\r\n" +
				"Content-Type: text/plain; charset=\"UTF-8\"\r\n\r\n" +
				"Claim your prize.\r\n",
			expectedStatus: "Spoofed",
			expectedScore:  0,
		},
		{
			name: "Authentic university notification (SPF, DKIM, DMARC pass)",
			rawEML: "From: Portal <noreply@university.example.edu>\r\n" +
				"To: student@university.example.edu\r\n" +
				"Subject: Assignment Posted\r\n" +
				"Authentication-Results: mx.google.com; dkim=pass header.i=@university.example.edu; spf=pass smtp.mailfrom=university.example.edu; dmarc=pass\r\n" +
				"MIME-Version: 1.0\r\n" +
				"Content-Type: text/plain; charset=\"UTF-8\"\r\n\r\n" +
				"A new assignment has been posted.\r\n",
			expectedStatus: "Authentic",
			expectedScore:  20,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sandbox := t.TempDir()
			emlPath := filepath.Join(sandbox, "message.eml")
			if err := os.WriteFile(emlPath, []byte(tc.rawEML), 0644); err != nil {
				t.Fatalf("write synthetic eml: %v", err)
			}
			env, _, email, err := parseEmail(emlPath, sandbox)
			if err != nil {
				t.Fatalf("parseEmail failed: %v", err)
			}
			res := analyzeEmailSpoofing(env, email)
			if res.Status != tc.expectedStatus {
				t.Errorf("expected status %q, got %q (msg: %s)", tc.expectedStatus, res.Status, res.Message)
			}
			if res.ScoreImpact != tc.expectedScore {
				t.Errorf("expected score %d, got %d", tc.expectedScore, res.ScoreImpact)
			}
		})
	}
}
