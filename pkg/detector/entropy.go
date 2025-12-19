package detector

import (
	"math"
	"strings"
)

// CalculateEntropy calculates the Shannon entropy of a string
// Returns a value between 0 and ~8 (for base64/hex strings)
func CalculateEntropy(s string) float64 {
	if len(s) == 0 {
		return 0.0
	}

	// Count character frequencies
	frequencies := make(map[rune]int)
	for _, char := range s {
		frequencies[char]++
	}

	// Calculate entropy
	var entropy float64
	length := float64(len(s))

	for _, count := range frequencies {
		freq := float64(count) / length
		entropy -= freq * math.Log2(freq)
	}

	return entropy
}

// IsHighEntropy checks if a string has high entropy (likely random/encoded)
func IsHighEntropy(s string, threshold float64) bool {
	// Remove common non-random patterns
	s = strings.TrimSpace(s)
	
	// Skip very short strings
	if len(s) < 8 {
		return false
	}

	// Skip strings with too many repeated characters
	if hasRepeatedPattern(s) {
		return false
	}

	entropy := CalculateEntropy(s)
	return entropy >= threshold
}

// hasRepeatedPattern detects obvious repeated patterns that aren't truly random
func hasRepeatedPattern(s string) bool {
	// Check for strings like "aaaaaaa" or "111111"
	if len(s) < 3 {
		return false
	}

	// Count consecutive identical characters
	maxRepeats := 1
	currentRepeats := 1
	
	for i := 1; i < len(s); i++ {
		if s[i] == s[i-1] {
			currentRepeats++
			if currentRepeats > maxRepeats {
				maxRepeats = currentRepeats
			}
		} else {
			currentRepeats = 1
		}
	}

	// If more than 40% of the string is repeated chars, consider it a pattern
	return maxRepeats > len(s)*2/5
}

// GetEntropyScore returns a normalized entropy score (0-10)
func GetEntropyScore(s string) float64 {
	entropy := CalculateEntropy(s)
	// Normalize to 0-10 scale (max entropy for printable ASCII is ~6.5)
	normalized := (entropy / 6.5) * 10
	if normalized > 10 {
		normalized = 10
	}
	return normalized
}
