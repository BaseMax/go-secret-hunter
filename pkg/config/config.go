package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"gopkg.in/yaml.v3"
)

// Config represents the scanner configuration
type Config struct {
	// Scanning options
	Paths        []string `yaml:"paths" json:"paths"`
	IncludeGit   bool     `yaml:"include_git" json:"include_git"`
	MaxDepth     int      `yaml:"max_depth" json:"max_depth"`
	Workers      int      `yaml:"workers" json:"workers"`
	
	// Filtering options
	IgnorePatterns []string `yaml:"ignore_patterns" json:"ignore_patterns"`
	AllowedSecrets []string `yaml:"allowed_secrets" json:"allowed_secrets"`
	FileExtensions []string `yaml:"file_extensions" json:"file_extensions"`
	
	// Output options
	OutputFormat string `yaml:"output_format" json:"output_format"` // json, sarif, text
	OutputFile   string `yaml:"output_file" json:"output_file"`
	Verbose      bool   `yaml:"verbose" json:"verbose"`
	
	// Custom patterns
	CustomPatterns []CustomPattern `yaml:"custom_patterns" json:"custom_patterns"`
	
	// Compiled ignore patterns (not serialized)
	ignoreRegexps []*regexp.Regexp `yaml:"-" json:"-"`
}

// CustomPattern represents a user-defined detection pattern
type CustomPattern struct {
	Name        string  `yaml:"name" json:"name"`
	Pattern     string  `yaml:"pattern" json:"pattern"`
	Description string  `yaml:"description" json:"description"`
	Entropy     float64 `yaml:"entropy" json:"entropy"`
}

// DefaultConfig returns a default configuration
func DefaultConfig() *Config {
	return &Config{
		Paths:      []string{"."},
		IncludeGit: true,
		MaxDepth:   -1, // unlimited
		Workers:    4,
		IgnorePatterns: []string{
			"node_modules/",
			".git/",
			"vendor/",
			"*.min.js",
			"*.min.css",
			"*.lock",
			"*.log",
			"*.sum",
		},
		FileExtensions: []string{
			".go", ".py", ".js", ".ts", ".java", ".rb", ".php",
			".c", ".cpp", ".h", ".cs", ".sh", ".yaml", ".yml",
			".json", ".xml", ".env", ".config", ".ini", ".toml",
		},
		OutputFormat: "text",
		Verbose:      false,
	}
}

// LoadConfig loads configuration from a file
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	config := DefaultConfig()
	
	// Try YAML first, then JSON
	ext := filepath.Ext(path)
	if ext == ".yaml" || ext == ".yml" {
		if err := yaml.Unmarshal(data, config); err != nil {
			return nil, fmt.Errorf("failed to parse YAML config: %w", err)
		}
	} else {
		if err := json.Unmarshal(data, config); err != nil {
			return nil, fmt.Errorf("failed to parse JSON config: %w", err)
		}
	}

	// Compile ignore patterns
	if err := config.CompileIgnorePatterns(); err != nil {
		return nil, err
	}

	return config, nil
}

// SaveConfig saves configuration to a file
func (c *Config) SaveConfig(path string) error {
	ext := filepath.Ext(path)
	var data []byte
	var err error

	if ext == ".yaml" || ext == ".yml" {
		data, err = yaml.Marshal(c)
	} else {
		data, err = json.MarshalIndent(c, "", "  ")
	}

	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}

// CompileIgnorePatterns compiles the ignore patterns into regexps
func (c *Config) CompileIgnorePatterns() error {
	c.ignoreRegexps = make([]*regexp.Regexp, 0, len(c.IgnorePatterns))
	
	for _, pattern := range c.IgnorePatterns {
		// Convert glob-like patterns to regex
		regexPattern := globToRegex(pattern)
		re, err := regexp.Compile(regexPattern)
		if err != nil {
			return fmt.Errorf("invalid ignore pattern '%s': %w", pattern, err)
		}
		c.ignoreRegexps = append(c.ignoreRegexps, re)
	}
	
	return nil
}

// ShouldIgnore checks if a path should be ignored
func (c *Config) ShouldIgnore(path string) bool {
	for _, re := range c.ignoreRegexps {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

// ShouldScanFile checks if a file should be scanned based on extensions
func (c *Config) ShouldScanFile(path string) bool {
	if len(c.FileExtensions) == 0 {
		return true // Scan all files if no extensions specified
	}

	ext := filepath.Ext(path)
	for _, allowed := range c.FileExtensions {
		if ext == allowed {
			return true
		}
	}
	return false
}

// globToRegex converts a simple glob pattern to regex
func globToRegex(glob string) string {
	// Escape special regex characters except * and ?
	escaped := regexp.QuoteMeta(glob)
	
	// Replace escaped \* and \? with their regex equivalents
	escaped = regexp.MustCompile(`\\\*`).ReplaceAllString(escaped, ".*")
	escaped = regexp.MustCompile(`\\\?`).ReplaceAllString(escaped, ".")
	
	return "(?i)" + escaped // Case insensitive
}
