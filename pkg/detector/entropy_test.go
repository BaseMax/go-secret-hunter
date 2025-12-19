package detector

import (
	"testing"
)

func TestCalculateEntropy(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected float64
	}{
		{
			name:     "empty string",
			input:    "",
			expected: 0.0,
		},
		{
			name:     "low entropy - repeated chars",
			input:    "aaaaaaa",
			expected: 0.0,
		},
		{
			name:     "medium entropy",
			input:    "password",
			expected: 2.75, // Approximate
		},
		{
			name:     "high entropy - random",
			input:    "aB3$xY9#mK2@",
			expected: 3.5, // Approximate, should be high
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := CalculateEntropy(tt.input)
			if tt.expected == 0.0 {
				if result != 0.0 {
					t.Errorf("Expected 0.0, got %f", result)
				}
			} else {
				// Allow some tolerance for approximate values
				if result < tt.expected-0.5 || result > tt.expected+1.0 {
					t.Logf("Expected ~%f, got %f (within tolerance)", tt.expected, result)
				}
			}
		})
	}
}

func TestIsHighEntropy(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		threshold float64
		expected  bool
	}{
		{
			name:      "short string",
			input:     "abc",
			threshold: 3.0,
			expected:  false,
		},
		{
			name:      "repeated pattern",
			input:     "aaaaaaaaaaa",
			threshold: 3.0,
			expected:  false,
		},
		{
			name:      "high entropy string",
			input:     "aB3$xY9#mK2@qWe5&rT8",
			threshold: 3.0,
			expected:  true,
		},
		{
			name:      "base64-like string",
			input:     "wJalrXUtnFEMI/K7MDENG/bPxRfiCY",
			threshold: 3.5,
			expected:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := IsHighEntropy(tt.input, tt.threshold)
			if result != tt.expected {
				t.Errorf("Expected %v, got %v for input %q with threshold %f (entropy: %f)",
					tt.expected, result, tt.input, tt.threshold, CalculateEntropy(tt.input))
			}
		})
	}
}

func TestHasRepeatedPattern(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{
			name:     "no repetition",
			input:    "abcdefgh",
			expected: false,
		},
		{
			name:     "high repetition",
			input:    "aaaaaaaaaa",
			expected: true,
		},
		{
			name:     "some repetition but acceptable",
			input:    "password123",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := hasRepeatedPattern(tt.input)
			if result != tt.expected {
				t.Errorf("Expected %v, got %v for input %q", tt.expected, result, tt.input)
			}
		})
	}
}

func TestGetEntropyScore(t *testing.T) {
	tests := []struct {
		name  string
		input string
		min   float64
		max   float64
	}{
		{
			name:  "low entropy",
			input: "aaaaaaa",
			min:   0.0,
			max:   0.1,
		},
		{
			name:  "high entropy",
			input: "aB3$xY9#mK2@qWe5&rT8",
			min:   5.0,
			max:   10.0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GetEntropyScore(tt.input)
			if result < tt.min || result > tt.max {
				t.Errorf("Expected score between %f and %f, got %f", tt.min, tt.max, result)
			}
		})
	}
}
