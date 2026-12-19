package scanner

import (
	"context"

	"github.com/google/uuid"
)

type FindingType string

const (
	FindingTypeDependency FindingType = "dependency"
	FindingTypeSecret     FindingType = "secret"
	FindingTypeDAST       FindingType = "dast"
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// ScanTarget points exclusively to an already-fetched, sanitized local workspace.
type ScanTarget struct {
	OrganizationID         uuid.UUID
	ProjectID              uuid.UUID
	ScanID                 uuid.UUID
	RootDir                string
	CommitSHA              string
	AdvisoryDatasetVersion int64
}

// RawFinding is emitted by a scanner. Secret values MUST already be redacted
// with zero-prefix [REDACTED] and HMAC-fingerprinted before constructing RawFinding.
type RawFinding struct {
	Fingerprint string
	FindingType FindingType
	Severity    Severity
	RuleID      string
	Title       string
	Description string
	FilePath    string
	LineStart   *int
	LineEnd     *int
	Metadata    map[string]any
}

// Scanner defines the static analyzer contract.
type Scanner interface {
	Name() string
	Scan(ctx context.Context, target ScanTarget) ([]RawFinding, error)
}
