package scanner

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/BaseMax/go-secret-hunter/pkg/config"
	"github.com/BaseMax/go-secret-hunter/pkg/detector"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// GitScanner scans Git repository history for secrets
type GitScanner struct {
	detector *detector.Detector
	config   *config.Config
}

// NewGitScanner creates a new Git scanner
func NewGitScanner(det *detector.Detector, cfg *config.Config) *GitScanner {
	return &GitScanner{
		detector: det,
		config:   cfg,
	}
}

// ScanRepository scans a Git repository's history
func (gs *GitScanner) ScanRepository(repoPath string) ([]detector.Finding, error) {
	// Open repository
	repo, err := git.PlainOpen(repoPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open repository: %w", err)
	}

	if gs.config.Verbose {
		fmt.Printf("Scanning Git history in %s...\n", repoPath)
	}

	// Get commit iterator
	commitIter, err := repo.Log(&git.LogOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to get commit log: %w", err)
	}

	var (
		findings []detector.Finding
		mu       sync.Mutex
		wg       sync.WaitGroup
		commitCh = make(chan *object.Commit, 100)
	)

	// Start workers to process commits
	for i := 0; i < gs.config.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for commit := range commitCh {
				commitFindings := gs.scanCommit(commit)
				if len(commitFindings) > 0 {
					mu.Lock()
					findings = append(findings, commitFindings...)
					mu.Unlock()
				}
			}
		}()
	}

	// Iterate through commits
	err = commitIter.ForEach(func(c *object.Commit) error {
		commitCh <- c
		return nil
	})

	close(commitCh)
	wg.Wait()

	if err != nil {
		return findings, fmt.Errorf("error iterating commits: %w", err)
	}

	if gs.config.Verbose {
		fmt.Printf("Found %d potential secret(s) in Git history\n", len(findings))
	}

	return findings, nil
}

// scanCommit scans a single commit
func (gs *GitScanner) scanCommit(commit *object.Commit) []detector.Finding {
	var findings []detector.Finding

	// Get files in commit
	tree, err := commit.Tree()
	if err != nil {
		if gs.config.Verbose {
			fmt.Fprintf(os.Stderr, "Error getting tree for commit %s: %v\n", commit.Hash.String()[:8], err)
		}
		return findings
	}

	// Scan files in the commit
	err = tree.Files().ForEach(func(f *object.File) error {
		// Check if should scan this file
		if !gs.shouldScanFile(f.Name) {
			return nil
		}

		// Get file contents
		contents, err := f.Contents()
		if err != nil {
			return nil // Skip files we can't read
		}

		// Skip binary files
		if isBinary([]byte(contents)) {
			return nil
		}

		// Scan content
		fileFindings := gs.detector.ScanContent(contents, f.Name)
		
		// Add commit information to findings
		for i := range fileFindings {
			fileFindings[i].Commit = commit.Hash.String()[:8]
			fileFindings[i].Author = commit.Author.Name
		}

		findings = append(findings, fileFindings...)
		return nil
	})

	if err != nil && gs.config.Verbose {
		fmt.Fprintf(os.Stderr, "Error scanning commit %s: %v\n", commit.Hash.String()[:8], err)
	}

	return findings
}

// shouldScanFile checks if a file should be scanned based on config
func (gs *GitScanner) shouldScanFile(path string) bool {
	// Check if ignored
	if gs.config.ShouldIgnore(path) {
		return false
	}

	// Check file extension
	return gs.config.ShouldScanFile(path)
}

// ScanCommitRange scans commits in a specific range
func (gs *GitScanner) ScanCommitRange(repoPath, fromRef, toRef string) ([]detector.Finding, error) {
	// Open repository
	repo, err := git.PlainOpen(repoPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open repository: %w", err)
	}

	// Get commit range
	// This is a simplified version - full implementation would handle refs properly
	commitIter, err := repo.Log(&git.LogOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to get commit log: %w", err)
	}

	var findings []detector.Finding
	
	err = commitIter.ForEach(func(c *object.Commit) error {
		// In a real implementation, check if commit is in range
		findings = append(findings, gs.scanCommit(c)...)
		return nil
	})

	return findings, err
}

// ScanDiff scans the diff between two commits
func (gs *GitScanner) ScanDiff(repoPath, fromCommit, toCommit string) ([]detector.Finding, error) {
	repo, err := git.PlainOpen(repoPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open repository: %w", err)
	}

	// Get commits
	fromHash, err := repo.ResolveRevision(plumbing.Revision(fromCommit))
	if err != nil {
		return nil, fmt.Errorf("failed to resolve from commit: %w", err)
	}

	toHash, err := repo.ResolveRevision(plumbing.Revision(toCommit))
	if err != nil {
		return nil, fmt.Errorf("failed to resolve to commit: %w", err)
	}

	fromCommitObj, err := repo.CommitObject(*fromHash)
	if err != nil {
		return nil, fmt.Errorf("failed to get from commit: %w", err)
	}

	toCommitObj, err := repo.CommitObject(*toHash)
	if err != nil {
		return nil, fmt.Errorf("failed to get to commit: %w", err)
	}

	// Get patches
	fromTree, _ := fromCommitObj.Tree()
	toTree, _ := toCommitObj.Tree()

	changes, err := fromTree.Diff(toTree)
	if err != nil {
		return nil, fmt.Errorf("failed to get diff: %w", err)
	}

	var findings []detector.Finding

	for _, change := range changes {
		patch, err := change.Patch()
		if err != nil {
			continue
		}

		// Scan the patch content
		patchStr := patch.String()
		lines := strings.Split(patchStr, "\n")
		
		for i, line := range lines {
			// Only scan added lines
			if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
				lineFindings := gs.detector.ScanLine(line, change.To.Name, i+1)
				findings = append(findings, lineFindings...)
			}
		}
	}

	return findings, nil
}
