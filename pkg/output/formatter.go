package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/BaseMax/go-secret-hunter/pkg/detector"
)

// Formatter interface for different output formats
type Formatter interface {
	Format(findings []detector.Finding) ([]byte, error)
	Write(findings []detector.Finding, w io.Writer) error
}

// TextFormatter formats findings as human-readable text
type TextFormatter struct {
	Verbose bool
}

// Format formats findings as text
func (f *TextFormatter) Format(findings []detector.Finding) ([]byte, error) {
	var sb strings.Builder
	
	if len(findings) == 0 {
		sb.WriteString("No secrets found.\n")
		return []byte(sb.String()), nil
	}

	sb.WriteString(fmt.Sprintf("Found %d potential secret(s):\n\n", len(findings)))

	for i, finding := range findings {
		sb.WriteString(fmt.Sprintf("[%d] %s\n", i+1, finding.Type))
		sb.WriteString(fmt.Sprintf("    File: %s:%d:%d\n", finding.File, finding.Line, finding.Column))
		sb.WriteString(fmt.Sprintf("    Description: %s\n", finding.Description))
		
		if f.Verbose {
			sb.WriteString(fmt.Sprintf("    Match: %s\n", finding.Match))
			sb.WriteString(fmt.Sprintf("    Entropy: %.2f\n", finding.Entropy))
			if finding.Commit != "" {
				sb.WriteString(fmt.Sprintf("    Commit: %s\n", finding.Commit))
				sb.WriteString(fmt.Sprintf("    Author: %s\n", finding.Author))
			}
			sb.WriteString(fmt.Sprintf("    Context: %s\n", finding.Context))
		}
		sb.WriteString("\n")
	}

	return []byte(sb.String()), nil
}

// Write writes formatted findings to writer
func (f *TextFormatter) Write(findings []detector.Finding, w io.Writer) error {
	output, err := f.Format(findings)
	if err != nil {
		return err
	}
	_, err = w.Write(output)
	return err
}

// JSONFormatter formats findings as JSON
type JSONFormatter struct {
	Pretty bool
}

// Format formats findings as JSON
func (f *JSONFormatter) Format(findings []detector.Finding) ([]byte, error) {
	if f.Pretty {
		return json.MarshalIndent(findings, "", "  ")
	}
	return json.Marshal(findings)
}

// Write writes formatted findings to writer
func (f *JSONFormatter) Write(findings []detector.Finding, w io.Writer) error {
	output, err := f.Format(findings)
	if err != nil {
		return err
	}
	_, err = w.Write(output)
	return err
}

// GetFormatter returns the appropriate formatter based on format string
func GetFormatter(format string, verbose bool) Formatter {
	switch strings.ToLower(format) {
	case "json":
		return &JSONFormatter{Pretty: true}
	case "sarif":
		return &SARIFFormatter{}
	default:
		return &TextFormatter{Verbose: verbose}
	}
}

// WriteToFile writes findings to a file with the specified format
func WriteToFile(findings []detector.Finding, filename, format string, verbose bool) error {
	formatter := GetFormatter(format, verbose)
	
	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}
	defer file.Close()

	return formatter.Write(findings, file)
}

// WriteToStdout writes findings to stdout with the specified format
func WriteToStdout(findings []detector.Finding, format string, verbose bool) error {
	formatter := GetFormatter(format, verbose)
	return formatter.Write(findings, os.Stdout)
}
