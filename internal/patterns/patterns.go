package patterns

import "regexp"

// Pattern represents a secret detection pattern
type Pattern struct {
	Name        string
	Regex       *regexp.Regexp
	Description string
	Entropy     float64 // Minimum entropy threshold (0 = no entropy check)
}

// DefaultPatterns returns the built-in secret detection patterns
func DefaultPatterns() []Pattern {
	return []Pattern{
		{
			Name:        "AWS Access Key",
			Regex:       regexp.MustCompile(`(?i)(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}`),
			Description: "AWS Access Key ID",
			Entropy:     0,
		},
		{
			Name:        "AWS Secret Key",
			Regex:       regexp.MustCompile(`(?i)aws(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]`),
			Description: "AWS Secret Access Key",
			Entropy:     0,
		},
		{
			Name:        "GitHub Token",
			Regex:       regexp.MustCompile(`(?i)github[_\-]?token[_\-]?[:=]\s*['\"]?([a-zA-Z0-9_]{35,40})['\"]?`),
			Description: "GitHub Personal Access Token",
			Entropy:     0,
		},
		{
			Name:        "GitHub OAuth",
			Regex:       regexp.MustCompile(`(?i)ghp_[0-9a-zA-Z]{36}`),
			Description: "GitHub OAuth Access Token",
			Entropy:     0,
		},
		{
			Name:        "Generic API Key",
			Regex:       regexp.MustCompile(`(?i)(api[_\-]?key|apikey)[_\-]?[:=]\s*['\"]?([a-zA-Z0-9_\-]{20,})['\"]?`),
			Description: "Generic API Key",
			Entropy:     3.5,
		},
		{
			Name:        "Generic Secret",
			Regex:       regexp.MustCompile(`(?i)(secret|password|passwd|pwd)[_\-]?[:=]\s*['\"]?([^\s'\"]{8,})['\"]?`),
			Description: "Generic Secret or Password",
			Entropy:     3.0,
		},
		{
			Name:        "Slack Token",
			Regex:       regexp.MustCompile(`xox[baprs]-[0-9a-zA-Z]{10,72}`),
			Description: "Slack Token",
			Entropy:     0,
		},
		{
			Name:        "Google API Key",
			Regex:       regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`),
			Description: "Google API Key",
			Entropy:     0,
		},
		{
			Name:        "Google OAuth",
			Regex:       regexp.MustCompile(`[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com`),
			Description: "Google OAuth Client ID",
			Entropy:     0,
		},
		{
			Name:        "Heroku API Key",
			Regex:       regexp.MustCompile(`(?i)heroku(.{0,20})?['\"]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['\"]?`),
			Description: "Heroku API Key",
			Entropy:     0,
		},
		{
			Name:        "Stripe API Key",
			Regex:       regexp.MustCompile(`(?i)(sk|pk)_(test|live)_[0-9a-zA-Z]{24,}`),
			Description: "Stripe API Key",
			Entropy:     0,
		},
		{
			Name:        "Slack Webhook",
			Regex:       regexp.MustCompile(`https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}`),
			Description: "Slack Webhook URL",
			Entropy:     0,
		},
		{
			Name:        "Twilio API Key",
			Regex:       regexp.MustCompile(`SK[a-z0-9]{32}`),
			Description: "Twilio API Key",
			Entropy:     0,
		},
		{
			Name:        "JWT Token",
			Regex:       regexp.MustCompile(`eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*`),
			Description: "JSON Web Token",
			Entropy:     0,
		},
		{
			Name:        "RSA Private Key",
			Regex:       regexp.MustCompile(`-----BEGIN (RSA|OPENSSH|DSA|EC|PGP) PRIVATE KEY-----`),
			Description: "Private Key",
			Entropy:     0,
		},
		{
			Name:        "SSH Private Key",
			Regex:       regexp.MustCompile(`-----BEGIN PRIVATE KEY-----`),
			Description: "SSH Private Key",
			Entropy:     0,
		},
		{
			Name:        "Docker Auth",
			Regex:       regexp.MustCompile(`(?i)docker(.{0,20})?['\"]?[a-zA-Z0-9_\-]{40,}['\"]?`),
			Description: "Docker Authentication Token",
			Entropy:     4.0,
		},
		{
			Name:        "NPM Token",
			Regex:       regexp.MustCompile(`npm_[a-zA-Z0-9]{36}`),
			Description: "NPM Access Token",
			Entropy:     0,
		},
		{
			Name:        "PyPI Token",
			Regex:       regexp.MustCompile(`pypi-[A-Za-z0-9-_]{40,}`),
			Description: "PyPI Upload Token",
			Entropy:     0,
		},
		{
			Name:        "MailChimp API Key",
			Regex:       regexp.MustCompile(`[0-9a-f]{32}-us[0-9]{1,2}`),
			Description: "MailChimp API Key",
			Entropy:     0,
		},
		{
			Name:        "MailGun API Key",
			Regex:       regexp.MustCompile(`key-[0-9a-zA-Z]{32}`),
			Description: "MailGun API Key",
			Entropy:     0,
		},
		{
			Name:        "Azure Client Secret",
			Regex:       regexp.MustCompile(`(?i)azure[_\-]?client[_\-]?secret[_\-]?[:=]\s*['\"]?([a-zA-Z0-9~._-]{34,})['\"]?`),
			Description: "Azure Client Secret",
			Entropy:     0,
		},
		{
			Name:        "Generic Token",
			Regex:       regexp.MustCompile(`(?i)token[_\-]?[:=]\s*['\"]?([a-zA-Z0-9_\-]{20,})['\"]?`),
			Description: "Generic Token",
			Entropy:     4.5,
		},
	}
}
