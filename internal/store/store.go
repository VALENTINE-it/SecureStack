package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/advisory"
	"github.com/securestack/securestack/internal/scanner"
	"github.com/securestack/securestack/internal/scanner/dependency"
	"github.com/securestack/securestack/internal/tenant"
)

// Store defines the persistence contract implemented by both pgstore and memstore.
type Store interface {
	Ping(ctx context.Context) error
	advisory.Repository
	dependency.AdvisoryLookup

	// Auth & Users
	CreateUser(ctx context.Context, email, fullName, passwordHash string) (User, error)
	GetUserByEmail(ctx context.Context, email string) (User, error)
	GetUserByID(ctx context.Context, userID uuid.UUID) (User, error)
	UpdateUserPassword(ctx context.Context, userID uuid.UUID, newHash string) error
	CreateRefreshToken(ctx context.Context, userID, familyID uuid.UUID, tokenHash []byte, expiresAt time.Time, ip, ua string) error
	RotateRefreshToken(ctx context.Context, presentedHash, newHash []byte, newExpiresAt time.Time, ip, ua string) (userID uuid.UUID, familyID uuid.UUID, err error)
	RevokeRefreshFamilyByHash(ctx context.Context, presentedHash []byte) error
	RevokeOtherRefreshFamilies(ctx context.Context, userID, keepFamilyID uuid.UUID) error
	RevokeAllRefreshTokensForUser(ctx context.Context, userID uuid.UUID) error

	// Operator Password Reset (No SMTP)
	CreatePasswordResetToken(ctx context.Context, userID uuid.UUID, tokenHash []byte, operator string, expiresAt time.Time) error
	RedeemPasswordResetToken(ctx context.Context, tokenHash []byte, newPasswordHash string) (uuid.UUID, error)
	RevokePasswordResetTokensForUser(ctx context.Context, userID uuid.UUID) error

	// Organizations & Memberships
	CreateOrganization(ctx context.Context, creatorID uuid.UUID, name, slug string) (Organization, error)
	ListOrganizationsForUser(ctx context.Context, userID uuid.UUID, page, perPage int) ([]Organization, int, error)
	GetOrganizationForUser(ctx context.Context, orgID, userID uuid.UUID) (Organization, tenant.Role, error)
	UpdateOrganization(ctx context.Context, orgID uuid.UUID, name, slug *string) (Organization, error)
	SoftDeleteOrganization(ctx context.Context, orgID uuid.UUID) error
	ListMembers(ctx context.Context, orgID uuid.UUID, page, perPage int) ([]Member, int, error)
	IsOrgMember(ctx context.Context, orgID, userID uuid.UUID) (bool, error)
	UpdateMemberRole(ctx context.Context, orgID, targetUserID uuid.UUID, newRole tenant.Role) (Member, error)
	RemoveMember(ctx context.Context, orgID, targetUserID uuid.UUID) error

	// Invitations (No SMTP)
	CreateInvitation(ctx context.Context, orgID, invitedBy uuid.UUID, email string, role tenant.Role, tokenHash []byte, expiresAt time.Time) (Invitation, error)
	ListInvitations(ctx context.Context, orgID uuid.UUID, statusFilter string, page, perPage int) ([]Invitation, int, error)
	RevokeInvitation(ctx context.Context, orgID, invitationID uuid.UUID, actorRole tenant.Role) error
	AcceptInvitation(ctx context.Context, tokenHash []byte, userID uuid.UUID, userEmail string) (uuid.UUID, tenant.Role, error)

	// Projects
	CreateProject(ctx context.Context, p Project) (Project, error)
	ListProjects(ctx context.Context, orgID uuid.UUID, search string, page, perPage int) ([]Project, int, error)
	GetProject(ctx context.Context, orgID, projectID uuid.UUID) (Project, error)
	UpdateProject(ctx context.Context, orgID, projectID uuid.UUID, name, defaultBranch, repoURL *string, clearToken bool, encCred, nonce []byte, keyVer *int) (Project, error)
	SoftDeleteProject(ctx context.Context, orgID, projectID uuid.UUID) error

	// Scans
	CreateScan(ctx context.Context, s Scan, maxOrgActive int) (Scan, error)
	ListScans(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, status string, page, perPage int) ([]Scan, int, error)
	GetScan(ctx context.Context, orgID, scanID uuid.UUID) (Scan, error)
	CancelScan(ctx context.Context, orgID, scanID uuid.UUID) (Scan, error)
	ListScanFindings(ctx context.Context, orgID, scanID uuid.UUID, disposition, severity, findingType string, page, perPage int) ([]Finding, int, error)

	// Worker Queue & Reconciliation
	ClaimNextScan(ctx context.Context, workerID string, maxOrgRunning int) (*ClaimedScan, error)
	StartScanExecution(ctx context.Context, orgID, scanID uuid.UUID, workerID string) (bool, error)
	FailExhaustedScans(ctx context.Context) (int, error)
	RenewScanLease(ctx context.Context, orgID, scanID uuid.UUID) (cancelRequested bool, err error)
	MarkScanCanceled(ctx context.Context, orgID, scanID uuid.UUID) error
	MarkScanFailed(ctx context.Context, orgID, scanID uuid.UUID, code, message string, retry bool, nextRunAt time.Time) error
	ClearScanArchiveKey(ctx context.Context, orgID, scanID uuid.UUID) error
	ReconcileScanResults(ctx context.Context, orgID, projectID, scanID uuid.UUID, commitSHA string, datasetVer int64, emitted []scanner.RawFinding, executedTypes []scanner.FindingType) (totalCnt, newCnt, resolvedCnt int, err error)

	// Findings & Dashboard
	ListFindings(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, findingType, severity, status, assignedTo, search, sort string, page, perPage int) ([]Finding, int, error)
	GetFinding(ctx context.Context, orgID, findingID uuid.UUID) (Finding, error)
	UpdateFinding(ctx context.Context, orgID, findingID, actorID uuid.UUID, status *string, statusReason *string, assignedTo **uuid.UUID) (Finding, error)
	AddFindingComment(ctx context.Context, orgID, findingID, actorID uuid.UUID, comment string) (FindingEvent, error)
	ListFindingEvents(ctx context.Context, orgID, findingID uuid.UUID, page, perPage int) ([]FindingEvent, int, error)
	GetDashboardSummary(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, days int) (DashboardSummary, error)

	// GitHub App Installations (Stage A)
	CreateGitHubInstallState(ctx context.Context, orgID, userID uuid.UUID, stateHash []byte, expiresAt time.Time) error
	ConsumeGitHubInstallState(ctx context.Context, orgID, userID uuid.UUID, stateHash []byte) error
	AssociateGitHubInstallation(ctx context.Context, inst GitHubInstallation, audit AuditEntry) (GitHubInstallation, error)
	ListGitHubInstallations(ctx context.Context, orgID uuid.UUID, page, perPage int) ([]GitHubInstallation, int, error)
	GetGitHubInstallation(ctx context.Context, orgID, installationID uuid.UUID) (GitHubInstallation, error)
	DeactivateGitHubInstallation(ctx context.Context, orgID, installationID uuid.UUID, audit AuditEntry) error

	// DAST Website Targets (Phase 1)
	CreateDASTTarget(ctx context.Context, t DASTTarget) (DASTTarget, error)
	ListDASTTargets(ctx context.Context, orgID, projectID uuid.UUID) ([]DASTTarget, error)
	GetDASTTarget(ctx context.Context, orgID, targetID uuid.UUID) (DASTTarget, error)
	MarkDASTTargetVerified(ctx context.Context, orgID, targetID uuid.UUID, verifiedAt, expiresAt time.Time) (DASTTarget, error)
	DeleteDASTTarget(ctx context.Context, orgID, targetID uuid.UUID) error

	// Audit & Retention
	RecordAudit(ctx context.Context, entry AuditEntry) error
	PurgeRetention(ctx context.Context, softDeleteGrace, tokenRetention, scanRetention, auditRetention time.Duration) error
}
