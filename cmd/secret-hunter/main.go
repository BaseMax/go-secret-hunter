package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BaseMax/go-secret-hunter/pkg/config"
	"github.com/BaseMax/go-secret-hunter/pkg/detector"
	"github.com/BaseMax/go-secret-hunter/pkg/output"
	"github.com/BaseMax/go-secret-hunter/pkg/scanner"
)

const version = "1.0.0"

func main() {
	// Define flags
	var (
		configFile     = flag.String("config", "", "Path to configuration file (YAML or JSON)")
		paths          = flag.String("paths", ".", "Comma-separated paths to scan")
		outputFormat   = flag.String("format", "text", "Output format: text, json, sarif")
		outputFile     = flag.String("output", "", "Output file (default: stdout)")
		workers        = flag.Int("workers", 4, "Number of concurrent workers")
		verbose        = flag.Bool("verbose", false, "Verbose output")
		includeGit     = flag.Bool("git", false, "Include Git history scanning")
		allowlistFile  = flag.String("allowlist", "", "Path to allowlist file (one entry per line)")
		showVersion    = flag.Bool("version", false, "Show version")
		generateConfig = flag.String("generate-config", "", "Generate example config file")
	)

	flag.Parse()

	// Show version
	if *showVersion {
		fmt.Printf("go-secret-hunter version %s\n", version)
		return
	}

	// Generate config
	if *generateConfig != "" {
		if err := generateConfigFile(*generateConfig); err != nil {
			fmt.Fprintf(os.Stderr, "Error generating config: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Generated config file: %s\n", *generateConfig)
		return
	}

	// Load or create configuration
	var cfg *config.Config
	var err error

	if *configFile != "" {
		cfg, err = config.LoadConfig(*configFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
			os.Exit(1)
		}
	} else {
		cfg = config.DefaultConfig()
	}

	// Override config with command-line flags
	if *paths != "." {
		cfg.Paths = strings.Split(*paths, ",")
	}
	if *outputFormat != "text" {
		cfg.OutputFormat = *outputFormat
	}
	if *outputFile != "" {
		cfg.OutputFile = *outputFile
	}
	if *workers != 4 {
		cfg.Workers = *workers
	}
	if *verbose {
		cfg.Verbose = true
	}
	if *includeGit {
		cfg.IncludeGit = true
	}

	// Create detector
	det := detector.NewDetector()

	// Load allowlist
	if *allowlistFile != "" {
		if err := loadAllowlist(det, *allowlistFile); err != nil {
			fmt.Fprintf(os.Stderr, "Error loading allowlist: %v\n", err)
			os.Exit(1)
		}
	}

	// Add configured allowed secrets
	for _, secret := range cfg.AllowedSecrets {
		det.AddToAllowlist(secret)
	}

	// Run scans
	var allFindings []detector.Finding

	// Scan file system
	fileScanner := scanner.NewFileScanner(det, cfg)
	fileFindings, err := fileScanner.ScanPaths(cfg.Paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error scanning files: %v\n", err)
		os.Exit(1)
	}
	allFindings = append(allFindings, fileFindings...)

	// Scan Git history if enabled
	if cfg.IncludeGit {
		for _, path := range cfg.Paths {
			// Check if path is or contains a Git repository
			gitPath := path
			if info, err := os.Stat(path); err == nil && info.IsDir() {
				gitPath = path
			} else {
				gitPath = filepath.Dir(path)
			}

			// Check if .git exists
			if _, err := os.Stat(filepath.Join(gitPath, ".git")); err == nil {
				if cfg.Verbose {
					fmt.Printf("Scanning Git repository at %s\n", gitPath)
				}

				gitScanner := scanner.NewGitScanner(det, cfg)
				gitFindings, err := gitScanner.ScanRepository(gitPath)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Warning: Error scanning Git repository: %v\n", err)
				} else {
					allFindings = append(allFindings, gitFindings...)
				}
			}
		}
	}

	// Output results
	if cfg.OutputFile != "" {
		err = output.WriteToFile(allFindings, cfg.OutputFile, cfg.OutputFormat, cfg.Verbose)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error writing output: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Results written to %s\n", cfg.OutputFile)
	} else {
		err = output.WriteToStdout(allFindings, cfg.OutputFormat, cfg.Verbose)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error writing output: %v\n", err)
			os.Exit(1)
		}
	}

	// Exit with error code if secrets found
	if len(allFindings) > 0 {
		os.Exit(1)
	}
}

// loadAllowlist loads allowlist entries from a file
func loadAllowlist(det *detector.Detector, filename string) error {
	content, err := os.ReadFile(filename)
	if err != nil {
		return err
	}

	lines := strings.Split(string(content), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			det.AddToAllowlist(line)
		}
	}

	return nil
}

// generateConfigFile generates an example configuration file
func generateConfigFile(filename string) error {
	cfg := config.DefaultConfig()
	cfg.Paths = []string{".", "src/"}
	cfg.IncludeGit = true
	cfg.Workers = 8
	cfg.OutputFormat = "sarif"
	cfg.OutputFile = "secrets-report.sarif"
	cfg.Verbose = true

	// Add example custom pattern
	cfg.CustomPatterns = []config.CustomPattern{
		{
			Name:        "Custom API Key",
			Pattern:     `custom[_\-]?api[_\-]?key[_\-]?[:=]\s*['\"]?([a-zA-Z0-9]{32})['\"]?`,
			Description: "Custom API Key Pattern",
			Entropy:     3.5,
		},
	}

	return cfg.SaveConfig(filename)
}
