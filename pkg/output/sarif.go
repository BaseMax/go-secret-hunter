package output

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/BaseMax/go-secret-hunter/pkg/detector"
)

// SARIF represents the SARIF output format
// See: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
type SARIF struct {
	Version string      `json:"version"`
	Schema  string      `json:"$schema"`
	Runs    []SARIFRun  `json:"runs"`
}

// SARIFRun represents a SARIF run
type SARIFRun struct {
	Tool    SARIFTool      `json:"tool"`
	Results []SARIFResult  `json:"results"`
}

// SARIFTool represents the tool information
type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

// SARIFDriver represents the tool driver
type SARIFDriver struct {
	Name            string       `json:"name"`
	InformationUri  string       `json:"informationUri"`
	Version         string       `json:"version"`
	Rules           []SARIFRule  `json:"rules"`
}

// SARIFRule represents a detection rule
type SARIFRule struct {
	ID                   string                   `json:"id"`
	Name                 string                   `json:"name"`
	ShortDescription     SARIFMessage             `json:"shortDescription"`
	FullDescription      SARIFMessage             `json:"fullDescription"`
	DefaultConfiguration SARIFDefaultConfiguration `json:"defaultConfiguration"`
	Properties           SARIFRuleProperties      `json:"properties"`
}

// SARIFDefaultConfiguration represents default configuration for a rule
type SARIFDefaultConfiguration struct {
	Level string `json:"level"`
}

// SARIFRuleProperties represents rule properties
type SARIFRuleProperties struct {
	Tags     []string `json:"tags"`
	Precision string  `json:"precision"`
}

// SARIFResult represents a finding result
type SARIFResult struct {
	RuleID    string            `json:"ruleId"`
	Level     string            `json:"level"`
	Message   SARIFMessage      `json:"message"`
	Locations []SARIFLocation   `json:"locations"`
	Properties SARIFResultProperties `json:"properties,omitempty"`
}

// SARIFResultProperties represents result properties
type SARIFResultProperties struct {
	Entropy float64 `json:"entropy,omitempty"`
	Commit  string  `json:"commit,omitempty"`
	Author  string  `json:"author,omitempty"`
}

// SARIFLocation represents a location in the code
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

// SARIFPhysicalLocation represents a physical location
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           SARIFRegion           `json:"region"`
}

// SARIFArtifactLocation represents a file location
type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

// SARIFRegion represents a region in a file
type SARIFRegion struct {
	StartLine   int    `json:"startLine"`
	StartColumn int    `json:"startColumn"`
	Snippet     SARIFSnippet `json:"snippet,omitempty"`
}

// SARIFSnippet represents a code snippet
type SARIFSnippet struct {
	Text string `json:"text"`
}

// SARIFMessage represents a message
type SARIFMessage struct {
	Text string `json:"text"`
}

// SARIFFormatter formats findings as SARIF
type SARIFFormatter struct{}

// Format formats findings as SARIF
func (f *SARIFFormatter) Format(findings []detector.Finding) ([]byte, error) {
	// Build unique rules from findings
	rulesMap := make(map[string]SARIFRule)
	var results []SARIFResult

	for _, finding := range findings {
		ruleID := toRuleID(finding.Type)
		
		// Add rule if not exists
		if _, exists := rulesMap[ruleID]; !exists {
			rulesMap[ruleID] = SARIFRule{
				ID:   ruleID,
				Name: finding.Type,
				ShortDescription: SARIFMessage{
					Text: finding.Description,
				},
				FullDescription: SARIFMessage{
					Text: finding.Description,
				},
				DefaultConfiguration: SARIFDefaultConfiguration{
					Level: "warning",
				},
				Properties: SARIFRuleProperties{
					Tags:      []string{"security", "secret"},
					Precision: "high",
				},
			}
		}

		// Add result
		result := SARIFResult{
			RuleID: ruleID,
			Level:  "warning",
			Message: SARIFMessage{
				Text: fmt.Sprintf("Potential %s detected", finding.Type),
			},
			Locations: []SARIFLocation{
				{
					PhysicalLocation: SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{
							URI: finding.File,
						},
						Region: SARIFRegion{
							StartLine:   finding.Line,
							StartColumn: finding.Column,
							Snippet: SARIFSnippet{
								Text: finding.Context,
							},
						},
					},
				},
			},
			Properties: SARIFResultProperties{
				Entropy: finding.Entropy,
				Commit:  finding.Commit,
				Author:  finding.Author,
			},
		}

		results = append(results, result)
	}

	// Convert rules map to slice
	var rules []SARIFRule
	for _, rule := range rulesMap {
		rules = append(rules, rule)
	}

	// Build SARIF document
	sarif := SARIF{
		Version: "2.1.0",
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "go-secret-hunter",
						InformationUri: "https://github.com/BaseMax/go-secret-hunter",
						Version:        "1.0.0",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	return json.MarshalIndent(sarif, "", "  ")
}

// Write writes formatted findings to writer
func (f *SARIFFormatter) Write(findings []detector.Finding, w io.Writer) error {
	output, err := f.Format(findings)
	if err != nil {
		return err
	}
	_, err = w.Write(output)
	return err
}

// toRuleID converts a finding type to a SARIF rule ID
func toRuleID(findingType string) string {
	// Replace spaces with dashes and make lowercase
	ruleID := findingType
	ruleID = fmt.Sprintf("secret/%s", ruleID)
	return ruleID
}
