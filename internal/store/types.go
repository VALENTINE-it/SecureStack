package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/scanner"
	"github.com/securestack/securestack/internal/tenant"
)

var (
	ErrNotFound         = errors.New("not found")
	ErrConflict         = errors.New("conflict")
	ErrForbidden        = errors.New("forbidden")
	ErrUnauthorized     = errors.New("unauthorized")
	ErrLastOwner        = errors.New("cannot demote or remove last owner")
	ErrTokenReuse       = errors.New("refresh token reuse detected")
	ErrValidation       = errors.New("validation error")
	ErrConcurrencyLimit = errors.New("organization concurrent scan limit exceeded")
)

type User struct {
	ID           uuid.UUID  `json:"id"`
	Email        string     `json:"email"`
	FullName     string     `json:"full_name"`
	PasswordHash string     `json:"-"`
	IsActive     bool       `json:"-"`
	DeletedAt    *time.Time `json:"-"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"-"`
}

type Organization struct {
	ID        uuid.UUID   `json:"id"`
	Name      string      `json:"name"`
	Slug      string      `json:"slug"`
	Role      tenant.Role `json:"role,omitempty"`
	CreatedBy *uuid.UUID  `json:"-"`
	DeletedAt *time.Time  `json:"-"`
	CreatedAt time.Time   `json:"created_at"`
}

type Member struct {
	UserID   uuid.UUID   `json:"user_id"`
	Email    string      `json:"email"`
	FullName string      `json:"full_name"`
	Role     tenant.Role `json:"role"`
	JoinedAt time.Time   `json:"joined_at"`
}

type Invitation struct {
	ID             uuid.UUID   `json:"id"`
	OrganizationID uuid.UUID   `json:"organization_id"`
	Email          string      `json:"email"`
	Role           tenant.Role `json:"role"`
	Status         string      `json:"status"`
	ExpiresAt      time.Time   `json:"expires_at"`
	AcceptedAt     *time.Time  `json:"accepted_at,omitempty"`
	RevokedAt      *time.Time  `json:"revoked_at,omitempty"`
	CreatedAt      time.Time   `json:"created_at"`
}

type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

type Project struct {
	ID                   uuid.UUID       `json:"id"`
	OrganizationID       uuid.UUID       `json:"organization_id"`
	Name                 string          `json:"name"`
	Slug                 string          `json:"slug"`
	SourceType           string          `json:"source_type"`
	RepositoryURL        *string         `json:"repository_url"`
	DefaultBranch        string          `json:"default_branch"`
	HasRepositoryToken   bool            `json:"has_repository_token"`
	EncryptedCredential  []byte          `json:"-"`
	CredentialNonce      []byte          `json:"-"`
	CredentialKeyVersion *int            `json:"-"`
	OpenFindingsSummary  *SeverityCounts `json:"open_findings_summary,omitempty"`
	LastScanAt           *time.Time      `json:"last_scan_at,omitempty"`
	DeletedAt            *time.Time      `json:"-"`
	CreatedAt            time.Time       `json:"created_at"`
	UpdatedAt            time.Time       `json:"updated_at"`
}

type Scan struct {
	ID                     uuid.UUID  `json:"id"`
	OrganizationID         uuid.UUID  `json:"organization_id"`
	ProjectID              uuid.UUID  `json:"project_id"`
	ProjectName            string     `json:"project_name,omitempty"`
	TriggeredBy            *uuid.UUID `json:"-"`
	TriggerType            string     `json:"trigger_type"`
	ScanMode               string     `json:"scan_mode"`
	DASTTargetID           *uuid.UUID `json:"dast_target_id,omitempty"`
	Status                 string     `json:"status"`
	Branch                 *string    `json:"branch"`
	CommitSHA              *string    `json:"commit_sha"`
	AdvisoryDatasetVersion *int64     `json:"advisory_dataset_version"`
	ArchiveStorageKey      *string    `json:"-"`
	ArchiveSHA256          *string    `json:"-"`
	ArchiveSizeBytes       *int64     `json:"-"`
	AttemptCount           int        `json:"-"`
	MaxAttempts            int        `json:"-"`
	ErrorCode              *string    `json:"error_code,omitempty"`
	ErrorMessage           *string    `json:"error_message,omitempty"`
	FindingsTotalCount     int        `json:"findings_total_count"`
	FindingsNewCount       int        `json:"findings_new_count"`
	FindingsResolvedCount  int        `json:"findings_resolved_count"`
	CreatedAt              time.Time  `json:"created_at"`
	StartedAt              *time.Time `json:"started_at"`
	CompletedAt            *time.Time `json:"completed_at"`
}

type Finding struct {
	ID              uuid.UUID           `json:"id"`
	OrganizationID  uuid.UUID           `json:"organization_id"`
	ProjectID       uuid.UUID           `json:"project_id"`
	ProjectName     string              `json:"project_name,omitempty"`
	FirstSeenScanID *uuid.UUID          `json:"first_seen_scan_id,omitempty"`
	LastSeenScanID  *uuid.UUID          `json:"last_seen_scan_id,omitempty"`
	Fingerprint     string              `json:"-"`
	FindingType     scanner.FindingType `json:"finding_type"`
	Severity        scanner.Severity    `json:"severity"`
	Status          string              `json:"status"`
	StatusReason    *string             `json:"status_reason"`
	RuleID          string              `json:"rule_id"`
	Title           string              `json:"title"`
	Description     string              `json:"description,omitempty"`
	FilePath        string              `json:"file_path"`
	LineStart       *int                `json:"line_start"`
	LineEnd         *int                `json:"line_end"`
	Metadata        map[string]any      `json:"metadata"`
	AssignedTo      *uuid.UUID          `json:"assigned_to"`
	FirstSeenAt     time.Time           `json:"first_seen_at"`
	LastSeenAt      time.Time           `json:"last_seen_at"`
	ResolvedAt      *time.Time          `json:"resolved_at"`
	Disposition     string              `json:"disposition,omitempty"`
}

type FindingEvent struct {
	ID             uuid.UUID      `json:"id"`
	OrganizationID uuid.UUID      `json:"organization_id"`
	FindingID      uuid.UUID      `json:"finding_id"`
	ActorUserID    *uuid.UUID     `json:"actor_user_id"`
	ActorName      *string        `json:"actor_name,omitempty"`
	ScanID         *uuid.UUID     `json:"scan_id"`
	EventType      string         `json:"event_type"`
	Payload        map[string]any `json:"payload"`
	CreatedAt      time.Time      `json:"created_at"`
}

type DashboardSummary struct {
	Scope struct {
		OrganizationID uuid.UUID  `json:"organization_id"`
		ProjectID      *uuid.UUID `json:"project_id"`
		Days           int        `json:"days"`
	} `json:"scope"`
	OpenFindingsTotal int            `json:"open_findings_total"`
	OpenBySeverity    SeverityCounts `json:"open_by_severity"`
	OpenByType        struct {
		Dependency int `json:"dependency"`
		Secret     int `json:"secret"`
		DAST       int `json:"dast"`
	} `json:"open_by_type"`
	RecentScans         []RecentScanSummary   `json:"recent_scans"`
	TopAffectedProjects []ProjectRiskSummary  `json:"top_affected_projects"`
	AdvisoryIntel       any                   `json:"advisory_intelligence"`
	Trend               []TrendPoint          `json:"trend"`
}

type RecentScanSummary struct {
	ID                    uuid.UUID  `json:"id"`
	ProjectID             uuid.UUID  `json:"project_id"`
	ProjectName           string     `json:"project_name"`
	Status                string     `json:"status"`
	FindingsNewCount      int        `json:"findings_new_count"`
	FindingsResolvedCount int        `json:"findings_resolved_count"`
	CompletedAt           *time.Time `json:"completed_at"`
}

type ProjectRiskSummary struct {
	ProjectID     uuid.UUID  `json:"project_id"`
	ProjectName   string     `json:"project_name"`
	Branch        string     `json:"branch,omitempty"`
	CriticalCount int        `json:"critical_count"`
	HighCount     int        `json:"high_count"`
	OpenTotal     int        `json:"open_total"`
	LastScanAt    *time.Time `json:"last_scan_at,omitempty"`
}

type TrendPoint struct {
	Date          string `json:"date"`
	OpenedCount   int    `json:"opened_count"`
	ResolvedCount int    `json:"resolved_count"`
}

type ClaimedScan struct {
	ScanID         uuid.UUID
	OrganizationID uuid.UUID
	ProjectID      uuid.UUID
}

type AuditEntry struct {
	OrganizationID *uuid.UUID
	ActorUserID    *uuid.UUID
	Action         string
	ResourceType   string
	ResourceID     *uuid.UUID
	IPAddress      string
	UserAgent      string
	Metadata       map[string]any
}

type GitHubInstallation struct {
	ID                   uuid.UUID         `json:"id"`
	OrganizationID       uuid.UUID         `json:"organization_id"`
	GitHubInstallationID int64             `json:"github_installation_id"`
	AccountID            int64             `json:"account_id"`
	AccountLogin         string            `json:"account_login"`
	AccountType          string            `json:"account_type"`
	RepositorySelection  string            `json:"repository_selection"`
	Permissions          map[string]string `json:"permissions"`
	ConnectedByUserID    *uuid.UUID        `json:"connected_by_user_id,omitempty"`
	SuspendedAt          *time.Time        `json:"suspended_at,omitempty"`
	UninstalledAt        *time.Time        `json:"-"`
	CreatedAt            time.Time         `json:"created_at"`
	UpdatedAt            time.Time         `json:"updated_at"`
}

// DASTTarget represents an organization-scoped public HTTPS website target
// requiring domain ownership verification before passive scanning.
type DASTTarget struct {
	ID                 uuid.UUID  `json:"id"`
	OrganizationID     uuid.UUID  `json:"organization_id"`
	ProjectID          uuid.UUID  `json:"project_id"`
	Origin             string     `json:"origin"`
	Hostname           string     `json:"hostname"`
	VerificationMethod string     `json:"verification_method"`
	VerificationToken  string     `json:"verification_token"`
	VerificationRecord string     `json:"verification_record,omitempty"`
	ExpectedValue      string     `json:"expected_value,omitempty"`
	Status             string     `json:"status"`
	VerifiedAt         *time.Time `json:"verified_at,omitempty"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	LastVerifiedAt     *time.Time `json:"last_verified_at,omitempty"`
	CreatedBy          *uuid.UUID `json:"created_by,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}
