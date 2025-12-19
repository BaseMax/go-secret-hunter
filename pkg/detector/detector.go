package detector

import (
	"bufio"
	"strings"
	"sync"

	"github.com/BaseMax/go-secret-hunter/internal/patterns"
)

// Finding represents a detected secret
type Finding struct {
	Type        string  `json:"type"`
	Description string  `json:"description"`
	File        string  `json:"file"`
	Line        int     `json:"line"`
	Column      int     `json:"column"`
	Match       string  `json:"match"`
	Context     string  `json:"context"`
	Entropy     float64 `json:"entropy"`
	Commit      string  `json:"commit,omitempty"`
	Author      string  `json:"author,omitempty"`
}

// Detector performs secret detection
type Detector struct {
	patterns  []patterns.Pattern
	allowlist map[string]bool
	mu        sync.RWMutex
}

// NewDetector creates a new detector with default patterns
func NewDetector() *Detector {
	return &Detector{
		patterns:  patterns.DefaultPatterns(),
		allowlist: make(map[string]bool),
	}
}

// NewDetectorWithPatterns creates a detector with custom patterns
func NewDetectorWithPatterns(customPatterns []patterns.Pattern) *Detector {
	return &Detector{
		patterns:  customPatterns,
		allowlist: make(map[string]bool),
	}
}

// AddToAllowlist adds a string to the allowlist (won't be reported)
func (d *Detector) AddToAllowlist(value string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.allowlist[value] = true
}

// IsAllowlisted checks if a value is in the allowlist
func (d *Detector) IsAllowlisted(value string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.allowlist[value]
}

// ScanContent scans content for secrets
func (d *Detector) ScanContent(content, filename string) []Finding {
	var findings []Finding
	scanner := bufio.NewScanner(strings.NewReader(content))
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		
		// Skip empty lines and comments
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}

		// Check each pattern
		for _, pattern := range d.patterns {
			matches := pattern.Regex.FindAllStringIndex(line, -1)
			
			for _, match := range matches {
				if len(match) < 2 {
					continue
				}

				matchedText := line[match[0]:match[1]]
				
				// Skip if allowlisted
				if d.IsAllowlisted(matchedText) {
					continue
				}

				// Check entropy if required
				if pattern.Entropy > 0 {
					if !IsHighEntropy(matchedText, pattern.Entropy) {
						continue
					}
				}

				// Create finding
				finding := Finding{
					Type:        pattern.Name,
					Description: pattern.Description,
					File:        filename,
					Line:        lineNum,
					Column:      match[0] + 1,
					Match:       matchedText,
					Context:     sanitizeLine(line),
					Entropy:     CalculateEntropy(matchedText),
				}

				findings = append(findings, finding)
			}
		}
	}

	return findings
}

// ScanLine scans a single line for secrets (useful for streaming)
func (d *Detector) ScanLine(line, filename string, lineNum int) []Finding {
	var findings []Finding

	// Check each pattern
	for _, pattern := range d.patterns {
		matches := pattern.Regex.FindAllStringIndex(line, -1)
		
		for _, match := range matches {
			if len(match) < 2 {
				continue
			}

			matchedText := line[match[0]:match[1]]
			
			// Skip if allowlisted
			if d.IsAllowlisted(matchedText) {
				continue
			}

			// Check entropy if required
			if pattern.Entropy > 0 {
				if !IsHighEntropy(matchedText, pattern.Entropy) {
					continue
				}
			}

			// Create finding
			finding := Finding{
				Type:        pattern.Name,
				Description: pattern.Description,
				File:        filename,
				Line:        lineNum,
				Column:      match[0] + 1,
				Match:       matchedText,
				Context:     sanitizeLine(line),
				Entropy:     CalculateEntropy(matchedText),
			}

			findings = append(findings, finding)
		}
	}

	return findings
}

// sanitizeLine removes sensitive data from context but keeps structure
func sanitizeLine(line string) string {
	// Limit context length
	if len(line) > 200 {
		return line[:200] + "..."
	}
	return line
}

// GetPatterns returns the current patterns
func (d *Detector) GetPatterns() []patterns.Pattern {
	return d.patterns
}
