package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/BaseMax/go-secret-hunter/pkg/config"
	"github.com/BaseMax/go-secret-hunter/pkg/detector"
)

// FileScanner scans files for secrets
type FileScanner struct {
	detector *detector.Detector
	config   *config.Config
}

// NewFileScanner creates a new file scanner
func NewFileScanner(det *detector.Detector, cfg *config.Config) *FileScanner {
	return &FileScanner{
		detector: det,
		config:   cfg,
	}
}

// ScanPaths scans multiple paths concurrently
func (fs *FileScanner) ScanPaths(paths []string) ([]detector.Finding, error) {
	// Collect all files to scan
	filesToScan := make([]string, 0)
	
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("failed to stat path %s: %w", path, err)
		}

		if info.IsDir() {
			files, err := fs.walkDirectory(path)
			if err != nil {
				return nil, err
			}
			filesToScan = append(filesToScan, files...)
		} else {
			if fs.shouldScanFile(path) {
				filesToScan = append(filesToScan, path)
			}
		}
	}

	if fs.config.Verbose {
		fmt.Printf("Scanning %d files with %d workers...\n", len(filesToScan), fs.config.Workers)
	}

	// Scan files concurrently using worker pool
	return fs.scanFilesParallel(filesToScan)
}

// walkDirectory walks a directory and collects files to scan
func (fs *FileScanner) walkDirectory(root string) ([]string, error) {
	var files []string
	
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// Get relative path for ignore checking
		relPath, _ := filepath.Rel(root, path)
		
		// Check if should ignore
		if fs.config.ShouldIgnore(relPath) || fs.config.ShouldIgnore(path) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		// Skip directories
		if d.IsDir() {
			return nil
		}

		// Check file extension
		if fs.shouldScanFile(path) {
			files = append(files, path)
		}

		return nil
	})

	return files, err
}

// shouldScanFile checks if a file should be scanned
func (fs *FileScanner) shouldScanFile(path string) bool {
	// Check if ignored
	if fs.config.ShouldIgnore(path) {
		return false
	}

	// Check file extension
	return fs.config.ShouldScanFile(path)
}

// scanFilesParallel scans files using a worker pool
func (fs *FileScanner) scanFilesParallel(files []string) ([]detector.Finding, error) {
	var (
		findings []detector.Finding
		mu       sync.Mutex
		wg       sync.WaitGroup
	)

	// Create work channel
	workChan := make(chan string, len(files))
	
	// Start workers
	for i := 0; i < fs.config.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for file := range workChan {
				fileFindings, err := fs.scanFile(file)
				if err != nil {
					if fs.config.Verbose {
						fmt.Fprintf(os.Stderr, "Error scanning %s: %v\n", file, err)
					}
					continue
				}

				if len(fileFindings) > 0 {
					mu.Lock()
					findings = append(findings, fileFindings...)
					mu.Unlock()
				}
			}
		}()
	}

	// Send work
	for _, file := range files {
		workChan <- file
	}
	close(workChan)

	// Wait for completion
	wg.Wait()

	return findings, nil
}

// scanFile scans a single file
func (fs *FileScanner) scanFile(path string) ([]detector.Finding, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	// Skip binary files
	if isBinary(content) {
		return nil, nil
	}

	findings := fs.detector.ScanContent(string(content), path)
	
	if fs.config.Verbose && len(findings) > 0 {
		fmt.Printf("Found %d potential secret(s) in %s\n", len(findings), path)
	}

	return findings, nil
}

// isBinary checks if content is binary
func isBinary(content []byte) bool {
	if len(content) == 0 {
		return false
	}

	// Check first 8000 bytes for null bytes
	checkLen := len(content)
	if checkLen > 8000 {
		checkLen = 8000
	}

	for i := 0; i < checkLen; i++ {
		if content[i] == 0 {
			return true
		}
	}

	return false
}
