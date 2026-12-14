package main

import "testing"

func TestAnalyzeRequestedAction(t *testing.T) {
	tests := []struct {
		name             string
		email            EmailData
		expectedAction   bool
		expectedCategory string
	}{
		{
			name: "Password reset via HTML link",
			email: EmailData{
				Subject: "Account Update",
				Text:    "Please see your account update.",
				HTML:    `<p>To reset your credentials: <a href="https://example.com/reset-password?token=abc">Reset your password</a></p>`,
			},
			expectedAction:   true,
			expectedCategory: "password reset",
		},
		{
			name: "Password reset via Subject line",
			email: EmailData{
				Subject: "Reset your password",
				Text:    "Someone requested a password reset for your account.",
			},
			expectedAction:   true,
			expectedCategory: "password reset",
		},
		{
			name: "Forgot password in body",
			email: EmailData{
				Subject: "Security Notice",
				Text:    "Forgot your password? Click here to choose a new password.",
			},
			expectedAction:   true,
			expectedCategory: "password reset",
		},
		{
			name: "Account activation via link",
			email: EmailData{
				Subject: "Welcome to Our Platform",
				HTML:    `<a href="https://example.com/activate/98765">Activate your account</a>`,
			},
			expectedAction:   true,
			expectedCategory: "account activation",
		},
		{
			name: "Account activation in Subject",
			email: EmailData{
				Subject: "Activate your account to get started",
				Text:    "Thank you for registering.",
			},
			expectedAction:   true,
			expectedCategory: "account activation",
		},
		{
			name: "Account confirmation via link",
			email: EmailData{
				Subject: "Verify Email",
				HTML:    `<a href="https://example.com/verify?token=xyz">Confirm your email</a>`,
			},
			expectedAction:   true,
			expectedCategory: "account confirmation",
		},
		{
			name: "Verification code in body",
			email: EmailData{
				Subject: "Your login code",
				Text:    "Your one-time passcode is 482910. Do not share this code.",
			},
			expectedAction:   true,
			expectedCategory: "one-time login",
		},
		{
			name: "Regular newsletter without requested action",
			email: EmailData{
				Subject: "Weekly Tech Digest #42",
				Text:    "Here are the top stories of the week. Read more on our blog.",
				HTML:    `<p>Read more: <a href="https://example.com/blog/news">Latest News</a></p>`,
			},
			expectedAction:   false,
			expectedCategory: "",
		},
		{
			name: "Standard purchase confirmation",
			email: EmailData{
				Subject: "Order #12345 Confirmation",
				Text:    "Thank you for your purchase of headphones. Tracking info attached.",
			},
			expectedAction:   false,
			expectedCategory: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := analyzeRequestedAction(tc.email)
			if result.IsRequestedAction != tc.expectedAction {
				t.Errorf("%s: expected IsRequestedAction=%v, got %v", tc.name, tc.expectedAction, result.IsRequestedAction)
			}
			if tc.expectedAction && result.Category != tc.expectedCategory {
				t.Errorf("%s: expected Category=%q, got %q", tc.name, tc.expectedCategory, result.Category)
			}
			if tc.expectedAction && (result.WarningTitle == "" || result.WarningMessage == "") {
				t.Errorf("%s: expected non-empty warning title and message", tc.name)
			}
		})
	}
}
