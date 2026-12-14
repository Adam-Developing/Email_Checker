package main

import "testing"

func TestIsThirdPartyOrRedirectRealismReason(t *testing.T) {
	tests := []struct {
		name     string
		reason   string
		expected bool
	}{
		{
			name:     "User reported Supabase subdomain case",
			reason:   "The password reset link goes to a Supabase subdomain, not ReasonEra.",
			expected: true,
		},
		{
			name:     "Firebase auth link",
			reason:   "Verification link leads to firebaseapp.com instead of domain.",
			expected: true,
		},
		{
			name:     "Auth0 login redirect",
			reason:   "Action link directs to an auth0 authentication provider.",
			expected: true,
		},
		{
			name:     "Generic third-party service",
			reason:   "The email uses a third-party service for the reset link.",
			expected: true,
		},
		{
			name:     "Click tracking redirect",
			reason:   "Links redirect through a click tracking service.",
			expected: true,
		},
		{
			name:     "Sendgrid link tracking",
			reason:   "Links point to sendgrid tracking servers.",
			expected: true,
		},
		{
			name:     "Subdomain mismatch",
			reason:   "The link points to a subdomain rather than the root website.",
			expected: true,
		},
		{
			name:     "Link destination doesn't match",
			reason:   "The link destination doesn't match the sender domain.",
			expected: true,
		},
		{
			name:     "Mismatched link url",
			reason:   "Mismatched link pointing to an external domain.",
			expected: true,
		},
		{
			name:     "Genuine phishing attempt",
			reason:   "Phishing scam impersonating PayPal to steal login credentials.",
			expected: false,
		},
		{
			name:     "Urgent threat of account suspension",
			reason:   "Urgent demand threatening immediate account suspension.",
			expected: false,
		},
		{
			name:     "Blackmail extortion",
			reason:   "Blackmail message demanding cryptocurrency or bitcoin payment.",
			expected: false,
		},
		{
			name:     "Generic poor presentation",
			reason:   "Generic message sent from a personal account with no company signature.",
			expected: false,
		},
		{
			name:     "Empty reason",
			reason:   "",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isThirdPartyOrRedirectRealismReason(tt.reason)
			if got != tt.expected {
				t.Errorf("isThirdPartyOrRedirectRealismReason(%q) = %v; want %v", tt.reason, got, tt.expected)
			}
		})
	}
}

func TestNormalizeRealismAnalysis(t *testing.T) {
	// 1. Supabase false-positive override
	analysis := EmailAnalysis{
		Realistic:         false,
		RealisticReason:   "The password reset link goes to a Supabase subdomain, not ReasonEra.",
		OverallAssessment: "Suspicious email due to Supabase redirect link.",
	}
	normalizeRealismAnalysis(&analysis)
	if !analysis.Realistic {
		t.Errorf("expected Realistic to be true, got false")
	}
	if analysis.RealisticReason != "Wording, branding, and presentation appear authentic." {
		t.Errorf("unexpected RealisticReason: %q", analysis.RealisticReason)
	}
	if analysis.OverallAssessment != "Legitimate presentation with standard external service links." {
		t.Errorf("unexpected OverallAssessment: %q", analysis.OverallAssessment)
	}

	// 2. Phishing should NOT be overridden
	phishingAnalysis := EmailAnalysis{
		Realistic:         false,
		RealisticReason:   "Phishing email impersonating Bank of America to harvest credentials.",
		OverallAssessment: "Dangerous phishing attack.",
	}
	normalizeRealismAnalysis(&phishingAnalysis)
	if phishingAnalysis.Realistic {
		t.Errorf("expected Realistic to remain false for phishing")
	}
	if phishingAnalysis.RealisticReason != "Phishing email impersonating Bank of America to harvest credentials." {
		t.Errorf("expected RealisticReason to remain unchanged for phishing, got %q", phishingAnalysis.RealisticReason)
	}

	// 3. Nil analysis should not panic
	normalizeRealismAnalysis(nil)
}
