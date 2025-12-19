package detector

import (
	"testing"

	"github.com/BaseMax/go-secret-hunter/internal/patterns"
)

func TestDetectorScanContent(t *testing.T) {
	det := NewDetector()

	testCases := []struct {
		name          string
		content       string
		expectedCount int
		expectedTypes []string
	}{
		{
			name:          "no secrets",
			content:       "This is a normal file\nwith no secrets",
			expectedCount: 0,
			expectedTypes: []string{},
		},
		{
			name:          "AWS access key",
			content:       `awsKey := "AKIAIOSFODNN7EXAMPLE"`,
			expectedCount: 1,
			expectedTypes: []string{"AWS Access Key"},
		},
		{
			name: "multiple secrets",
			content: `
awsKey1 := "AKIAIOSFODNN7EXAMPLE"
awsKey2 := "AKIAI44QH8DHBEXAMPLE"
`,
			expectedCount: 2,
			expectedTypes: []string{"AWS Access Key"},
		},
		{
			name:          "JWT token",
			content:       `jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"`,
			expectedCount: 1,
			expectedTypes: []string{"JWT Token"},
		},
		{
			name:          "private key",
			content:       "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...",
			expectedCount: 1,
			expectedTypes: []string{"RSA Private Key"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			findings := det.ScanContent(tc.content, "test.go")

			if len(findings) != tc.expectedCount {
				t.Errorf("Expected %d findings, got %d", tc.expectedCount, len(findings))
			}

			if len(tc.expectedTypes) > 0 {
				foundTypes := make(map[string]bool)
				for _, f := range findings {
					foundTypes[f.Type] = true
				}

				for _, expectedType := range tc.expectedTypes {
					if !foundTypes[expectedType] {
						t.Errorf("Expected to find %s but didn't", expectedType)
					}
				}
			}
		})
	}
}

func TestDetectorAllowlist(t *testing.T) {
	det := NewDetector()
	det.AddToAllowlist("AKIAIOSFODNN7EXAMPLE")

	content := `awsKey := "AKIAIOSFODNN7EXAMPLE"`
	findings := det.ScanContent(content, "test.go")

	if len(findings) != 0 {
		t.Errorf("Expected 0 findings (allowlisted), got %d", len(findings))
	}
}

func TestDetectorScanLine(t *testing.T) {
	det := NewDetector()

	testCases := []struct {
		name          string
		line          string
		expectedCount int
	}{
		{
			name:          "no secret",
			line:          "var x = 123",
			expectedCount: 0,
		},
		{
			name:          "AWS key",
			line:          `aws_key = "AKIAIOSFODNN7EXAMPLE"`,
			expectedCount: 1,
		},
		{
			name:          "Google API key",
			line:          `key := "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"`,
			expectedCount: 1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			findings := det.ScanLine(tc.line, "test.go", 1)

			if len(findings) != tc.expectedCount {
				t.Errorf("Expected %d findings, got %d", tc.expectedCount, len(findings))
			}
		})
	}
}

func TestNewDetectorWithPatterns(t *testing.T) {
	customPatterns := []patterns.Pattern{
		{
			Name:        "Test Pattern",
			Regex:       nil, // Would need to compile a regex
			Description: "Test",
			Entropy:     0,
		},
	}

	det := NewDetectorWithPatterns(customPatterns)
	
	if len(det.GetPatterns()) != len(customPatterns) {
		t.Errorf("Expected %d patterns, got %d", len(customPatterns), len(det.GetPatterns()))
	}
}

func TestDetectorFindingStructure(t *testing.T) {
	det := NewDetector()
	content := `awsKey := "AKIAIOSFODNN7EXAMPLE"`
	findings := det.ScanContent(content, "test.go")

	if len(findings) == 0 {
		t.Fatal("Expected at least one finding")
	}

	f := findings[0]

	if f.File != "test.go" {
		t.Errorf("Expected file 'test.go', got '%s'", f.File)
	}

	if f.Line <= 0 {
		t.Errorf("Expected positive line number, got %d", f.Line)
	}

	if f.Column <= 0 {
		t.Errorf("Expected positive column number, got %d", f.Column)
	}

	if f.Match == "" {
		t.Error("Expected non-empty match")
	}

	if f.Type == "" {
		t.Error("Expected non-empty type")
	}

	if f.Description == "" {
		t.Error("Expected non-empty description")
	}
}
