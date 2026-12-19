package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/advisory"
	"github.com/securestack/securestack/internal/scanner"
	"github.com/securestack/securestack/internal/scanner/dependency"
	"github.com/securestack/securestack/internal/tenant"
)

type memRefreshToken struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	FamilyID  uuid.UUID
	TokenHash string
	ExpiresAt time.Time
	UsedAt    *time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

type memResetToken struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	TokenHash string
	Operator  string
	ExpiresAt time.Time
	UsedAt    *time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

type memInvitation struct {
	Invitation
	TokenHash string
}

type memMembership struct {
	OrgID    uuid.UUID
	UserID   uuid.UUID
	Role     tenant.Role
	JoinedAt time.Time
}

type memScanFinding struct {
	OrgID       uuid.UUID
	ScanID      uuid.UUID
	FindingID   uuid.UUID
	Disposition string
}

type memGitHubInstallState struct {
	ID         uuid.UUID
	OrgID      uuid.UUID
	UserID     uuid.UUID
	StateHash  string
	ExpiresAt  time.Time
	ConsumedAt *time.Time
	CreatedAt  time.Time
}

// MemStore is a thread-safe in-memory implementation of Store for fast hermetic tests
// and optional standalone local execution without PostgreSQL.
type MemStore struct {
	mu                  sync.RWMutex
	users               map[uuid.UUID]User
	refresh             map[string]*memRefreshToken
	resetTokens         map[string]*memResetToken
	orgs                map[uuid.UUID]Organization
	memberships         []memMembership
	invitations         map[uuid.UUID]*memInvitation
	projects            map[uuid.UUID]Project
	scans               map[uuid.UUID]Scan
	findings            map[uuid.UUID]Finding
	scanFindings        []memScanFinding
	events              map[uuid.UUID][]FindingEvent
	audits              []AuditEntry
	githubInstallStates map[string]*memGitHubInstallState
	githubInstalls      map[uuid.UUID]GitHubInstallation
	dastTargets         map[uuid.UUID]DASTTarget
	datasetState        advisory.DatasetState
	advisories          map[int64][]dependency.Advisory
}

func NewMemStore() *MemStore {
	now := time.Now().UTC()
	return &MemStore{
		users:               make(map[uuid.UUID]User),
		refresh:             make(map[string]*memRefreshToken),
		resetTokens:         make(map[string]*memResetToken),
		orgs:                make(map[uuid.UUID]Organization),
		invitations:         make(map[uuid.UUID]*memInvitation),
		projects:            make(map[uuid.UUID]Project),
		scans:               make(map[uuid.UUID]Scan),
		findings:            make(map[uuid.UUID]Finding),
		events:              make(map[uuid.UUID][]FindingEvent),
		githubInstallStates: make(map[string]*memGitHubInstallState),
		githubInstalls:      make(map[uuid.UUID]GitHubInstallation),
		dastTargets:         make(map[uuid.UUID]DASTTarget),
		datasetState: advisory.DatasetState{
			ActiveVersion:   1,
			SourceMode:      "online",
			SourceRef:       "seeded-mvp",
			AdvisoryCount:   0,
			LastSyncedAt:    &now,
			LastStatus:      "succeeded",
			StaleAfterHours: 48,
		},
		advisories: make(map[int64][]dependency.Advisory),
	}
}

func (m *MemStore) Ping(_ context.Context) error { return nil }

func (m *MemStore) GetDatasetState(_ context.Context) (advisory.DatasetState, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.datasetState, nil
}

func (m *MemStore) ReplaceDataset(_ context.Context, mode, sourceRef, sha256Hex string, advisories []dependency.Advisory, force bool) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prevCount := m.datasetState.AdvisoryCount
	if !force && prevCount > 0 && len(advisories) < prevCount/2 {
		return 0, fmt.Errorf("sanity gate aborted OSV replacement: new count %d dropped >50%% from %d", len(advisories), prevCount)
	}
	nextVer := m.datasetState.ActiveVersion + 1
	ecoCounts := map[string]int{}
	for _, a := range advisories {
		ecoCounts[a.Ecosystem]++
	}
	copied := make([]dependency.Advisory, len(advisories))
	copy(copied, advisories)
	m.advisories[nextVer] = copied
	now := time.Now().UTC()
	m.datasetState = advisory.DatasetState{
		ActiveVersion:   nextVer,
		SourceMode:      mode,
		SourceRef:       sourceRef,
		BundleSHA256:    sha256Hex,
		EcosystemCounts: ecoCounts,
		AdvisoryCount:   len(copied),
		LastSyncedAt:    &now,
		LastStatus:      "succeeded",
		StaleAfterHours: m.datasetState.StaleAfterHours,
	}
	return nextVer, nil
}

func (m *MemStore) RecordSyncFailure(_ context.Context, _, _, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.datasetState.LastStatus = "failed"
	return nil
}

func (m *MemStore) CleanupOldGenerations(_ context.Context, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for ver := range m.advisories {
		if ver < m.datasetState.ActiveVersion {
			delete(m.advisories, ver)
		}
	}
	return nil
}

func (m *MemStore) LookupAdvisories(_ context.Context, datasetVersion int64, ecosystem string, packageNames []string) (map[string][]dependency.Advisory, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	want := make(map[string]struct{}, len(packageNames))
	for _, p := range packageNames {
		want[p] = struct{}{}
	}
	res := make(map[string][]dependency.Advisory)
	for _, a := range m.advisories[datasetVersion] {
		if a.Ecosystem == ecosystem {
			if _, ok := want[a.PackageName]; ok {
				res[a.PackageName] = append(res[a.PackageName], a)
			}
		}
	}
	return res, nil
}

func (m *MemStore) CreateUser(_ context.Context, email, fullName, passwordHash string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	lower := strings.ToLower(strings.TrimSpace(email))
	for _, u := range m.users {
		if u.DeletedAt == nil && strings.ToLower(u.Email) == lower {
			return User{}, ErrConflict
		}
	}
	now := time.Now().UTC()
	u := User{
		ID:           uuid.New(),
		Email:        lower,
		FullName:     strings.TrimSpace(fullName),
		PasswordHash: passwordHash,
		IsActive:     true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	m.users[u.ID] = u
	return u, nil
}

func (m *MemStore) GetUserByEmail(_ context.Context, email string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	lower := strings.ToLower(strings.TrimSpace(email))
	for _, u := range m.users {
		if u.DeletedAt == nil && u.IsActive && strings.ToLower(u.Email) == lower {
			return u, nil
		}
	}
	return User{}, ErrNotFound
}

func (m *MemStore) GetUserByID(_ context.Context, userID uuid.UUID) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[userID]
	if !ok || u.DeletedAt != nil || !u.IsActive {
		return User{}, ErrNotFound
	}
	return u, nil
}

func (m *MemStore) UpdateUserPassword(_ context.Context, userID uuid.UUID, newHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok || u.DeletedAt != nil {
		return ErrNotFound
	}
	u.PasswordHash = newHash
	u.UpdatedAt = time.Now().UTC()
	m.users[userID] = u
	return nil
}

func (m *MemStore) CreateRefreshToken(_ context.Context, userID, familyID uuid.UUID, tokenHash []byte, expiresAt time.Time, _, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := string(tokenHash)
	m.refresh[key] = &memRefreshToken{
		ID:        uuid.New(),
		UserID:    userID,
		FamilyID:  familyID,
		TokenHash: key,
		ExpiresAt: expiresAt,
		CreatedAt: time.Now().UTC(),
	}
	return nil
}

func (m *MemStore) RotateRefreshToken(_ context.Context, presentedHash, newHash []byte, newExpiresAt time.Time, _, _ string) (uuid.UUID, uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	tok, ok := m.refresh[string(presentedHash)]
	if !ok {
		return uuid.Nil, uuid.Nil, ErrUnauthorized
	}
	if tok.UsedAt != nil || tok.RevokedAt != nil {
		// Reuse detected -> revoke entire family
		for _, rt := range m.refresh {
			if rt.FamilyID == tok.FamilyID && rt.RevokedAt == nil {
				t := now
				rt.RevokedAt = &t
			}
		}
		return tok.UserID, tok.FamilyID, ErrTokenReuse
	}
	if !tok.ExpiresAt.After(now) {
		return uuid.Nil, uuid.Nil, ErrUnauthorized
	}
	tok.UsedAt = &now
	m.refresh[string(newHash)] = &memRefreshToken{
		ID:        uuid.New(),
		UserID:    tok.UserID,
		FamilyID:  tok.FamilyID,
		TokenHash: string(newHash),
		ExpiresAt: newExpiresAt,
		CreatedAt: now,
	}
	return tok.UserID, tok.FamilyID, nil
}

func (m *MemStore) RevokeRefreshFamilyByHash(_ context.Context, presentedHash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.refresh[string(presentedHash)]
	if !ok {
		return nil
	}
	now := time.Now().UTC()
	for _, rt := range m.refresh {
		if rt.FamilyID == tok.FamilyID && rt.RevokedAt == nil {
			t := now
			rt.RevokedAt = &t
		}
	}
	return nil
}

func (m *MemStore) RevokeOtherRefreshFamilies(_ context.Context, userID, keepFamilyID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for _, rt := range m.refresh {
		if rt.UserID == userID && rt.FamilyID != keepFamilyID && rt.RevokedAt == nil {
			t := now
			rt.RevokedAt = &t
		}
	}
	return nil
}

func (m *MemStore) RevokeAllRefreshTokensForUser(_ context.Context, userID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for _, rt := range m.refresh {
		if rt.UserID == userID && rt.RevokedAt == nil {
			t := now
			rt.RevokedAt = &t
		}
	}
	return nil
}

func (m *MemStore) CreatePasswordResetToken(_ context.Context, userID uuid.UUID, tokenHash []byte, operator string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok || u.DeletedAt != nil {
		return ErrNotFound
	}
	now := time.Now().UTC()
	for _, rt := range m.resetTokens {
		if rt.UserID == userID && rt.UsedAt == nil && rt.RevokedAt == nil {
			t := now
			rt.RevokedAt = &t
		}
	}
	m.resetTokens[string(tokenHash)] = &memResetToken{
		ID:        uuid.New(),
		UserID:    userID,
		TokenHash: string(tokenHash),
		Operator:  operator,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}
	return nil
}

func (m *MemStore) RedeemPasswordResetToken(_ context.Context, tokenHash []byte, newPasswordHash string) (uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	rt, ok := m.resetTokens[string(tokenHash)]
	if !ok || rt.UsedAt != nil || rt.RevokedAt != nil || !rt.ExpiresAt.After(now) {
		return uuid.Nil, ErrNotFound
	}
	u, ok := m.users[rt.UserID]
	if !ok || u.DeletedAt != nil {
		return uuid.Nil, ErrNotFound
	}
	rt.UsedAt = &now
	u.PasswordHash = newPasswordHash
	u.UpdatedAt = now
	m.users[u.ID] = u
	for _, other := range m.resetTokens {
		if other.UserID == u.ID && other.ID != rt.ID && other.UsedAt == nil && other.RevokedAt == nil {
			t := now
			other.RevokedAt = &t
		}
	}
	for _, ref := range m.refresh {
		if ref.UserID == u.ID && ref.RevokedAt == nil {
			t := now
			ref.RevokedAt = &t
		}
	}
	return u.ID, nil
}

func (m *MemStore) RevokePasswordResetTokensForUser(_ context.Context, userID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for _, rt := range m.resetTokens {
		if rt.UserID == userID && rt.UsedAt == nil && rt.RevokedAt == nil {
			t := now
			rt.RevokedAt = &t
		}
	}
	return nil
}

func (m *MemStore) CreateOrganization(_ context.Context, creatorID uuid.UUID, name, slug string) (Organization, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	lowerSlug := strings.ToLower(strings.TrimSpace(slug))
	for _, o := range m.orgs {
		if o.DeletedAt == nil && strings.ToLower(o.Slug) == lowerSlug {
			return Organization{}, ErrConflict
		}
	}
	now := time.Now().UTC()
	org := Organization{
		ID:        uuid.New(),
		Name:      strings.TrimSpace(name),
		Slug:      lowerSlug,
		Role:      tenant.RoleOwner,
		CreatedBy: &creatorID,
		CreatedAt: now,
	}
	m.orgs[org.ID] = org
	m.memberships = append(m.memberships, memMembership{
		OrgID:    org.ID,
		UserID:   creatorID,
		Role:     tenant.RoleOwner,
		JoinedAt: now,
	})
	return org, nil
}

func (m *MemStore) ListOrganizationsForUser(_ context.Context, userID uuid.UUID, page, perPage int) ([]Organization, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var all []Organization
	for _, ms := range m.memberships {
		if ms.UserID != userID {
			continue
		}
		o, ok := m.orgs[ms.OrgID]
		if !ok || o.DeletedAt != nil {
			continue
		}
		o.Role = ms.Role
		all = append(all, o)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].CreatedAt.Before(all[j].CreatedAt) })
	return paginateSlice(all, page, perPage), len(all), nil
}

func (m *MemStore) GetOrganizationForUser(_ context.Context, orgID, userID uuid.UUID) (Organization, tenant.Role, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	o, ok := m.orgs[orgID]
	if !ok || o.DeletedAt != nil {
		return Organization{}, "", ErrNotFound
	}
	for _, ms := range m.memberships {
		if ms.OrgID == orgID && ms.UserID == userID {
			o.Role = ms.Role
			return o, ms.Role, nil
		}
	}
	return Organization{}, "", ErrNotFound
}

func (m *MemStore) UpdateOrganization(_ context.Context, orgID uuid.UUID, name, slug *string) (Organization, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.orgs[orgID]
	if !ok || o.DeletedAt != nil {
		return Organization{}, ErrNotFound
	}
	if slug != nil {
		lower := strings.ToLower(strings.TrimSpace(*slug))
		for id, other := range m.orgs {
			if id != orgID && other.DeletedAt == nil && strings.ToLower(other.Slug) == lower {
				return Organization{}, ErrConflict
			}
		}
		o.Slug = lower
	}
	if name != nil {
		o.Name = strings.TrimSpace(*name)
	}
	m.orgs[orgID] = o
	return o, nil
}

func (m *MemStore) SoftDeleteOrganization(_ context.Context, orgID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.orgs[orgID]
	if !ok || o.DeletedAt != nil {
		return ErrNotFound
	}
	now := time.Now().UTC()
	o.DeletedAt = &now
	m.orgs[orgID] = o

	for pid, p := range m.projects {
		if p.OrganizationID == orgID && p.DeletedAt == nil {
			p.DeletedAt = &now
			p.EncryptedCredential = nil
			p.CredentialNonce = nil
			p.CredentialKeyVersion = nil
			p.HasRepositoryToken = false
			m.projects[pid] = p
		}
	}
	for sid, s := range m.scans {
		if s.OrganizationID == orgID && (s.Status == "queued" || s.Status == "running") {
			s.Status = "canceled"
			s.CompletedAt = &now
			m.scans[sid] = s
		}
	}
	for _, inv := range m.invitations {
		if inv.OrganizationID == orgID && inv.AcceptedAt == nil && inv.RevokedAt == nil {
			t := now
			inv.RevokedAt = &t
			inv.Status = "revoked"
		}
	}
	return nil
}

func (m *MemStore) ListMembers(_ context.Context, orgID uuid.UUID, page, perPage int) ([]Member, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Member
	for _, ms := range m.memberships {
		if ms.OrgID != orgID {
			continue
		}
		if u, ok := m.users[ms.UserID]; ok && u.DeletedAt == nil {
			out = append(out, Member{
				UserID:   u.ID,
				Email:    u.Email,
				FullName: u.FullName,
				Role:     ms.Role,
				JoinedAt: ms.JoinedAt,
			})
		}
	}
	return paginateSlice(out, page, perPage), len(out), nil
}

func (m *MemStore) IsOrgMember(_ context.Context, orgID, userID uuid.UUID) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, ms := range m.memberships {
		if ms.OrgID == orgID && ms.UserID == userID {
			return true, nil
		}
	}
	return false, nil
}

func (m *MemStore) UpdateMemberRole(_ context.Context, orgID, targetUserID uuid.UUID, newRole tenant.Role) (Member, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	owners := 0
	idx := -1
	for i, ms := range m.memberships {
		if ms.OrgID == orgID {
			if ms.Role == tenant.RoleOwner {
				owners++
			}
			if ms.UserID == targetUserID {
				idx = i
			}
		}
	}
	if idx == -1 {
		return Member{}, ErrNotFound
	}
	if m.memberships[idx].Role == tenant.RoleOwner && newRole != tenant.RoleOwner && owners <= 1 {
		return Member{}, ErrLastOwner
	}
	m.memberships[idx].Role = newRole
	u := m.users[targetUserID]
	return Member{
		UserID:   u.ID,
		Email:    u.Email,
		FullName: u.FullName,
		Role:     newRole,
		JoinedAt: m.memberships[idx].JoinedAt,
	}, nil
}

func (m *MemStore) RemoveMember(_ context.Context, orgID, targetUserID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	owners := 0
	idx := -1
	for i, ms := range m.memberships {
		if ms.OrgID == orgID {
			if ms.Role == tenant.RoleOwner {
				owners++
			}
			if ms.UserID == targetUserID {
				idx = i
			}
		}
	}
	if idx == -1 {
		return ErrNotFound
	}
	if m.memberships[idx].Role == tenant.RoleOwner && owners <= 1 {
		return ErrLastOwner
	}
	m.memberships = append(m.memberships[:idx], m.memberships[idx+1:]...)
	return nil
}

func (m *MemStore) CreateInvitation(_ context.Context, orgID, _ uuid.UUID, email string, role tenant.Role, tokenHash []byte, expiresAt time.Time) (Invitation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	lower := strings.ToLower(strings.TrimSpace(email))
	for _, ms := range m.memberships {
		if ms.OrgID == orgID {
			if u, ok := m.users[ms.UserID]; ok && strings.ToLower(u.Email) == lower {
				return Invitation{}, ErrConflict
			}
		}
	}
	for _, inv := range m.invitations {
		if inv.OrganizationID == orgID && strings.ToLower(inv.Email) == lower && inv.AcceptedAt == nil && inv.RevokedAt == nil {
			return Invitation{}, ErrConflict
		}
	}
	now := time.Now().UTC()
	inv := &memInvitation{
		Invitation: Invitation{
			ID:             uuid.New(),
			OrganizationID: orgID,
			Email:          lower,
			Role:           role,
			Status:         "pending",
			ExpiresAt:      expiresAt,
			CreatedAt:      now,
		},
		TokenHash: string(tokenHash),
	}
	m.invitations[inv.ID] = inv
	return inv.Invitation, nil
}

func (m *MemStore) ListInvitations(_ context.Context, orgID uuid.UUID, statusFilter string, page, perPage int) ([]Invitation, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now().UTC()
	var out []Invitation
	for _, inv := range m.invitations {
		if inv.OrganizationID != orgID {
			continue
		}
		st := inv.Status
		if st == "pending" && !inv.ExpiresAt.After(now) {
			st = "expired"
		}
		if statusFilter != "" && st != statusFilter {
			continue
		}
		cp := inv.Invitation
		cp.Status = st
		out = append(out, cp)
	}
	return paginateSlice(out, page, perPage), len(out), nil
}

func (m *MemStore) RevokeInvitation(_ context.Context, orgID, invitationID uuid.UUID, actorRole tenant.Role) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	inv, ok := m.invitations[invitationID]
	if !ok || inv.OrganizationID != orgID {
		return ErrNotFound
	}
	if inv.Role == tenant.RoleOwner && actorRole != tenant.RoleOwner {
		return ErrForbidden
	}
	if inv.AcceptedAt != nil || inv.RevokedAt != nil {
		return ErrConflict
	}
	now := time.Now().UTC()
	inv.RevokedAt = &now
	inv.Status = "revoked"
	return nil
}

func (m *MemStore) AcceptInvitation(_ context.Context, tokenHash []byte, userID uuid.UUID, userEmail string) (uuid.UUID, tenant.Role, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	var found *memInvitation
	for _, inv := range m.invitations {
		if inv.TokenHash == string(tokenHash) {
			found = inv
			break
		}
	}
	if found == nil || found.RevokedAt != nil || !found.ExpiresAt.After(now) {
		return uuid.Nil, "", ErrNotFound
	}
	if o, ok := m.orgs[found.OrganizationID]; !ok || o.DeletedAt != nil {
		return uuid.Nil, "", ErrNotFound
	}
	if found.AcceptedAt != nil {
		return uuid.Nil, "", ErrConflict
	}
	if !strings.EqualFold(found.Email, strings.TrimSpace(userEmail)) {
		return uuid.Nil, "", ErrForbidden
	}
	found.AcceptedAt = &now
	found.Status = "accepted"
	m.memberships = append(m.memberships, memMembership{
		OrgID:    found.OrganizationID,
		UserID:   userID,
		Role:     found.Role,
		JoinedAt: now,
	})
	return found.OrganizationID, found.Role, nil
}

func (m *MemStore) CreateProject(_ context.Context, p Project) (Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	lowerSlug := strings.ToLower(p.Slug)
	for _, existing := range m.projects {
		if existing.OrganizationID == p.OrganizationID && existing.DeletedAt == nil && strings.ToLower(existing.Slug) == lowerSlug {
			return Project{}, ErrConflict
		}
	}
	now := time.Now().UTC()
	if p.ID == uuid.Nil {
		p.ID = uuid.New()
	} else if _, exists := m.projects[p.ID]; exists {
		return Project{}, ErrConflict
	}
	if len(p.EncryptedCredential) > 0 {
		p.EncryptedCredential = append([]byte(nil), p.EncryptedCredential...)
	}
	if len(p.CredentialNonce) > 0 {
		p.CredentialNonce = append([]byte(nil), p.CredentialNonce...)
	}
	p.Slug = lowerSlug
	p.HasRepositoryToken = len(p.EncryptedCredential) > 0
	p.CreatedAt = now
	p.UpdatedAt = now
	m.projects[p.ID] = p
	return p, nil
}

func (m *MemStore) ListProjects(_ context.Context, orgID uuid.UUID, search string, page, perPage int) ([]Project, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	q := strings.ToLower(strings.TrimSpace(search))
	var out []Project
	for _, p := range m.projects {
		if p.OrganizationID != orgID || p.DeletedAt != nil {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(p.Name), q) && !strings.Contains(p.Slug, q) {
			continue
		}
		p.OpenFindingsSummary = m.projectOpenSummaryLocked(orgID, p.ID)
		p.LastScanAt = m.projectLastScanLocked(orgID, p.ID)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return paginateSlice(out, page, perPage), len(out), nil
}

func (m *MemStore) projectOpenSummaryLocked(orgID, projID uuid.UUID) *SeverityCounts {
	var c SeverityCounts
	for _, f := range m.findings {
		if f.OrganizationID == orgID && f.ProjectID == projID && (f.Status == "open" || f.Status == "in_progress") {
			switch f.Severity {
			case scanner.SeverityCritical:
				c.Critical++
			case scanner.SeverityHigh:
				c.High++
			case scanner.SeverityMedium:
				c.Medium++
			case scanner.SeverityLow:
				c.Low++
			case scanner.SeverityInfo:
				c.Info++
			}
		}
	}
	return &c
}

func (m *MemStore) projectLastScanLocked(orgID, projID uuid.UUID) *time.Time {
	var latest *time.Time
	for _, s := range m.scans {
		if s.OrganizationID == orgID && s.ProjectID == projID && s.CompletedAt != nil {
			if latest == nil || s.CompletedAt.After(*latest) {
				t := *s.CompletedAt
				latest = &t
			}
		}
	}
	return latest
}

func (m *MemStore) GetProject(_ context.Context, orgID, projectID uuid.UUID) (Project, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.projects[projectID]
	if !ok || p.OrganizationID != orgID || p.DeletedAt != nil {
		return Project{}, ErrNotFound
	}
	p.OpenFindingsSummary = m.projectOpenSummaryLocked(orgID, p.ID)
	p.LastScanAt = m.projectLastScanLocked(orgID, p.ID)
	return p, nil
}

func (m *MemStore) UpdateProject(_ context.Context, orgID, projectID uuid.UUID, name, defaultBranch, repoURL *string, clearToken bool, encCred, nonce []byte, keyVer *int) (Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.projects[projectID]
	if !ok || p.OrganizationID != orgID || p.DeletedAt != nil {
		return Project{}, ErrNotFound
	}
	if name != nil {
		p.Name = strings.TrimSpace(*name)
	}
	if defaultBranch != nil {
		p.DefaultBranch = strings.TrimSpace(*defaultBranch)
	}
	if repoURL != nil && p.SourceType == "git_url" {
		p.RepositoryURL = repoURL
	}
	if clearToken {
		p.EncryptedCredential = nil
		p.CredentialNonce = nil
		p.CredentialKeyVersion = nil
		p.HasRepositoryToken = false
	} else if len(encCred) > 0 {
		p.EncryptedCredential = encCred
		p.CredentialNonce = nonce
		p.CredentialKeyVersion = keyVer
		p.HasRepositoryToken = true
	}
	p.UpdatedAt = time.Now().UTC()
	m.projects[projectID] = p
	return p, nil
}

func (m *MemStore) SoftDeleteProject(_ context.Context, orgID, projectID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.projects[projectID]
	if !ok || p.OrganizationID != orgID || p.DeletedAt != nil {
		return ErrNotFound
	}
	now := time.Now().UTC()
	p.DeletedAt = &now
	p.EncryptedCredential = nil
	p.CredentialNonce = nil
	p.CredentialKeyVersion = nil
	p.HasRepositoryToken = false
	m.projects[projectID] = p

	for sid, s := range m.scans {
		if s.OrganizationID == orgID && s.ProjectID == projectID && (s.Status == "queued" || s.Status == "running") {
			s.Status = "canceled"
			s.CompletedAt = &now
			m.scans[sid] = s
		}
	}
	return nil
}

func (m *MemStore) CreateScan(_ context.Context, s Scan, maxOrgActive int) (Scan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.projects[s.ProjectID]
	if !ok || p.OrganizationID != s.OrganizationID || p.DeletedAt != nil {
		return Scan{}, ErrNotFound
	}
	active := 0
	for _, ex := range m.scans {
		if ex.OrganizationID == s.OrganizationID && (ex.Status == "queued" || ex.Status == "running") {
			active++
		}
	}
	if active >= maxOrgActive {
		return Scan{}, ErrConcurrencyLimit
	}
	if s.ID == uuid.Nil {
		s.ID = uuid.New()
	}
	if s.ScanMode == "" {
		s.ScanMode = "source"
	}
	s.ProjectName = p.Name
	s.Status = "queued"
	s.MaxAttempts = 3
	s.CreatedAt = time.Now().UTC()
	m.scans[s.ID] = s
	return s, nil
}

func (m *MemStore) ListScans(_ context.Context, orgID uuid.UUID, projectID *uuid.UUID, status string, page, perPage int) ([]Scan, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Scan
	for _, s := range m.scans {
		if s.OrganizationID != orgID {
			continue
		}
		if p, ok := m.projects[s.ProjectID]; !ok || p.DeletedAt != nil {
			continue
		}
		if projectID != nil && s.ProjectID != *projectID {
			continue
		}
		if status != "" && s.Status != status {
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return paginateSlice(out, page, perPage), len(out), nil
}

func (m *MemStore) GetScan(_ context.Context, orgID, scanID uuid.UUID) (Scan, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.scans[scanID]
	if !ok || s.OrganizationID != orgID {
		return Scan{}, ErrNotFound
	}
	if p, ok := m.projects[s.ProjectID]; !ok || p.DeletedAt != nil {
		return Scan{}, ErrNotFound
	}
	return s, nil
}

func (m *MemStore) CancelScan(_ context.Context, orgID, scanID uuid.UUID) (Scan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.scans[scanID]
	if !ok || s.OrganizationID != orgID {
		return Scan{}, ErrNotFound
	}
	if s.Status != "queued" && s.Status != "running" {
		return Scan{}, ErrConflict
	}
	now := time.Now().UTC()
	s.Status = "canceled"
	s.CompletedAt = &now
	m.scans[scanID] = s
	return s, nil
}

func (m *MemStore) ListScanFindings(_ context.Context, orgID, scanID uuid.UUID, disposition, severity, findingType string, page, perPage int) ([]Finding, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Finding
	for _, sf := range m.scanFindings {
		if sf.OrgID != orgID || sf.ScanID != scanID {
			continue
		}
		if disposition != "" && sf.Disposition != disposition {
			continue
		}
		f, ok := m.findings[sf.FindingID]
		if !ok {
			continue
		}
		if severity != "" && string(f.Severity) != severity {
			continue
		}
		if findingType != "" && string(f.FindingType) != findingType {
			continue
		}
		f.Disposition = sf.Disposition
		out = append(out, f)
	}
	return paginateSlice(out, page, perPage), len(out), nil
}

func (m *MemStore) ClaimNextScan(_ context.Context, _ string, maxOrgRunning int) (*ClaimedScan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	runningPerOrg := map[uuid.UUID]int{}
	for _, s := range m.scans {
		if s.Status == "running" {
			runningPerOrg[s.OrganizationID]++
		}
	}
	var candidates []Scan
	for _, s := range m.scans {
		if s.Status != "queued" {
			continue
		}
		if o, ok := m.orgs[s.OrganizationID]; !ok || o.DeletedAt != nil {
			continue
		}
		if p, ok := m.projects[s.ProjectID]; !ok || p.DeletedAt != nil {
			continue
		}
		if runningPerOrg[s.OrganizationID] >= maxOrgRunning {
			continue
		}
		candidates = append(candidates, s)
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].CreatedAt.Before(candidates[j].CreatedAt) })
	picked := candidates[0]
	now := time.Now().UTC()
	picked.Status = "running"
	picked.AttemptCount++
	picked.StartedAt = &now
	m.scans[picked.ID] = picked
	return &ClaimedScan{
		ScanID:         picked.ID,
		OrganizationID: picked.OrganizationID,
		ProjectID:      picked.ProjectID,
	}, nil
}

func (m *MemStore) StartScanExecution(_ context.Context, orgID, scanID uuid.UUID, _ string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.scans[scanID]
	if !ok || s.OrganizationID != orgID || s.Status != "queued" {
		return false, nil
	}
	now := time.Now().UTC()
	s.Status = "running"
	s.AttemptCount++
	if s.StartedAt == nil {
		s.StartedAt = &now
	}
	m.scans[scanID] = s
	return true, nil
}

func (m *MemStore) FailExhaustedScans(_ context.Context) (int, error) { return 0, nil }

func (m *MemStore) RenewScanLease(_ context.Context, orgID, scanID uuid.UUID) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.scans[scanID]
	if !ok || s.OrganizationID != orgID {
		return false, ErrNotFound
	}
	return s.Status == "canceled", nil
}

func (m *MemStore) MarkScanCanceled(_ context.Context, orgID, scanID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.scans[scanID]
	if !ok || s.OrganizationID != orgID {
		return ErrNotFound
	}
	now := time.Now().UTC()
	s.Status = "canceled"
	s.CompletedAt = &now
	m.scans[scanID] = s
	return nil
}

func (m *MemStore) MarkScanFailed(_ context.Context, orgID, scanID uuid.UUID, code, message string, retry bool, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.scans[scanID]
	if !ok || s.OrganizationID != orgID {
		return ErrNotFound
	}
	if retry && s.AttemptCount < s.MaxAttempts {
		s.Status = "queued"
	} else {
		now := time.Now().UTC()
		s.Status = "failed"
		s.CompletedAt = &now
	}
	s.ErrorCode = &code
	s.ErrorMessage = &message
	m.scans[scanID] = s
	return nil
}

func (m *MemStore) ClearScanArchiveKey(_ context.Context, orgID, scanID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.scans[scanID]
	if ok && s.OrganizationID == orgID {
		s.ArchiveStorageKey = nil
		m.scans[scanID] = s
	}
	return nil
}

func (m *MemStore) ReconcileScanResults(_ context.Context, orgID, projectID, scanID uuid.UUID, commitSHA string, datasetVer int64, emitted []scanner.RawFinding, executedTypes []scanner.FindingType) (int, int, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	seenFindingIDs := make(map[uuid.UUID]struct{})
	newCnt := 0
	resolvedCnt := 0

	for _, rf := range emitted {
		var existing *Finding
		for id, f := range m.findings {
			if f.OrganizationID == orgID && f.ProjectID == projectID && f.Fingerprint == rf.Fingerprint {
				cp := f
				cp.ID = id
				existing = &cp
				break
			}
		}

		if existing == nil {
			f := Finding{
				ID:              uuid.New(),
				OrganizationID:  orgID,
				ProjectID:       projectID,
				ProjectName:     m.projects[projectID].Name,
				FirstSeenScanID: &scanID,
				LastSeenScanID:  &scanID,
				Fingerprint:     rf.Fingerprint,
				FindingType:     rf.FindingType,
				Severity:        rf.Severity,
				Status:          "open",
				RuleID:          rf.RuleID,
				Title:           rf.Title,
				Description:     rf.Description,
				FilePath:        rf.FilePath,
				LineStart:       rf.LineStart,
				LineEnd:         rf.LineEnd,
				Metadata:        rf.Metadata,
				FirstSeenAt:     now,
				LastSeenAt:      now,
			}
			m.findings[f.ID] = f
			seenFindingIDs[f.ID] = struct{}{}
			m.scanFindings = append(m.scanFindings, memScanFinding{OrgID: orgID, ScanID: scanID, FindingID: f.ID, Disposition: "new"})
			m.events[f.ID] = append(m.events[f.ID], FindingEvent{ID: uuid.New(), OrganizationID: orgID, FindingID: f.ID, ScanID: &scanID, EventType: "created", Payload: map[string]any{}, CreatedAt: now})
			newCnt++
		} else {
			disp := "existing"
			if existing.Status == "resolved" {
				existing.Status = "open"
				existing.ResolvedAt = nil
				disp = "reopened"
				m.events[existing.ID] = append(m.events[existing.ID], FindingEvent{ID: uuid.New(), OrganizationID: orgID, FindingID: existing.ID, ScanID: &scanID, EventType: "reopened", Payload: map[string]any{}, CreatedAt: now})
			}
			existing.LastSeenAt = now
			existing.LastSeenScanID = &scanID
			existing.LineStart = rf.LineStart
			existing.LineEnd = rf.LineEnd
			m.findings[existing.ID] = *existing
			seenFindingIDs[existing.ID] = struct{}{}
			m.scanFindings = append(m.scanFindings, memScanFinding{OrgID: orgID, ScanID: scanID, FindingID: existing.ID, Disposition: disp})
		}
	}

	if len(executedTypes) > 0 {
		typeSet := make(map[scanner.FindingType]struct{}, len(executedTypes))
		for _, ft := range executedTypes {
			typeSet[ft] = struct{}{}
		}
		for id, f := range m.findings {
			if f.OrganizationID == orgID && f.ProjectID == projectID && (f.Status == "open" || f.Status == "in_progress") {
				if _, ok := typeSet[f.FindingType]; !ok {
					continue
				}
				if _, seen := seenFindingIDs[id]; !seen {
					f.Status = "resolved"
					f.ResolvedAt = &now
					m.findings[id] = f
					m.events[id] = append(m.events[id], FindingEvent{ID: uuid.New(), OrganizationID: orgID, FindingID: id, ScanID: &scanID, EventType: "auto_resolved", Payload: map[string]any{}, CreatedAt: now})
					resolvedCnt++
				}
			}
		}
	}

	if s, ok := m.scans[scanID]; ok {
		s.Status = "completed"
		if commitSHA != "" {
			s.CommitSHA = &commitSHA
		}
		if datasetVer > 0 {
			s.AdvisoryDatasetVersion = &datasetVer
		}
		s.FindingsTotalCount = len(emitted)
		s.FindingsNewCount = newCnt
		s.FindingsResolvedCount = resolvedCnt
		s.CompletedAt = &now
		m.scans[scanID] = s
	}
	return len(emitted), newCnt, resolvedCnt, nil
}

func (m *MemStore) ListFindings(_ context.Context, orgID uuid.UUID, projectID *uuid.UUID, findingType, severity, status, assignedTo, search, _ string, page, perPage int) ([]Finding, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	q := strings.ToLower(strings.TrimSpace(search))
	sevSet := splitCommaSet(severity)
	stSet := splitCommaSet(status)

	var out []Finding
	for _, f := range m.findings {
		if f.OrganizationID != orgID {
			continue
		}
		if p, ok := m.projects[f.ProjectID]; !ok || p.DeletedAt != nil {
			continue
		}
		if projectID != nil && f.ProjectID != *projectID {
			continue
		}
		if findingType != "" && string(f.FindingType) != findingType {
			continue
		}
		if len(sevSet) > 0 {
			if _, ok := sevSet[string(f.Severity)]; !ok {
				continue
			}
		}
		if len(stSet) > 0 {
			if _, ok := stSet[f.Status]; !ok {
				continue
			}
		}
		if assignedTo == "unassigned" && f.AssignedTo != nil {
			continue
		} else if assignedTo != "" && assignedTo != "unassigned" {
			if f.AssignedTo == nil || f.AssignedTo.String() != assignedTo {
				continue
			}
		}
		if q != "" && !strings.Contains(strings.ToLower(f.Title), q) && !strings.Contains(strings.ToLower(f.FilePath), q) && !strings.Contains(strings.ToLower(f.RuleID), q) {
			continue
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeenAt.After(out[j].LastSeenAt) })
	return paginateSlice(out, page, perPage), len(out), nil
}

func (m *MemStore) GetFinding(_ context.Context, orgID, findingID uuid.UUID) (Finding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	f, ok := m.findings[findingID]
	if !ok || f.OrganizationID != orgID {
		return Finding{}, ErrNotFound
	}
	if p, ok := m.projects[f.ProjectID]; !ok || p.DeletedAt != nil {
		return Finding{}, ErrNotFound
	}
	return f, nil
}

func (m *MemStore) UpdateFinding(_ context.Context, orgID, findingID, actorID uuid.UUID, status *string, statusReason *string, assignedTo **uuid.UUID) (Finding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.findings[findingID]
	if !ok || f.OrganizationID != orgID {
		return Finding{}, ErrNotFound
	}
	now := time.Now().UTC()
	if status != nil {
		if (*status == "false_positive" || *status == "ignored") && (statusReason == nil || strings.TrimSpace(*statusReason) == "") {
			return Finding{}, ErrValidation
		}
		prev := f.Status
		f.Status = *status
		if statusReason != nil {
			f.StatusReason = statusReason
		}
		if *status == "resolved" {
			f.ResolvedAt = &now
		} else {
			f.ResolvedAt = nil
		}
		m.events[findingID] = append(m.events[findingID], FindingEvent{
			ID: uuid.New(), OrganizationID: orgID, FindingID: findingID, ActorUserID: &actorID, EventType: "status_changed",
			Payload: map[string]any{"from_status": prev, "to_status": *status, "reason": f.StatusReason}, CreatedAt: now,
		})
	} else if statusReason != nil {
		f.StatusReason = statusReason
	}
	if assignedTo != nil {
		if *assignedTo != nil {
			isMember := false
			for _, ms := range m.memberships {
				if ms.OrgID == orgID && ms.UserID == **assignedTo {
					isMember = true
					break
				}
			}
			if !isMember {
				return Finding{}, ErrValidation
			}
		}
		f.AssignedTo = *assignedTo
		m.events[findingID] = append(m.events[findingID], FindingEvent{
			ID: uuid.New(), OrganizationID: orgID, FindingID: findingID, ActorUserID: &actorID, EventType: "assigned",
			Payload: map[string]any{"assigned_to": f.AssignedTo}, CreatedAt: now,
		})
	}
	m.findings[findingID] = f
	return f, nil
}

func (m *MemStore) AddFindingComment(_ context.Context, orgID, findingID, actorID uuid.UUID, comment string) (FindingEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.findings[findingID]
	if !ok || f.OrganizationID != orgID {
		return FindingEvent{}, ErrNotFound
	}
	u := m.users[actorID]
	name := u.FullName
	evt := FindingEvent{
		ID: uuid.New(), OrganizationID: orgID, FindingID: findingID, ActorUserID: &actorID, ActorName: &name,
		EventType: "comment_added", Payload: map[string]any{"comment": strings.TrimSpace(comment)}, CreatedAt: time.Now().UTC(),
	}
	m.events[findingID] = append(m.events[findingID], evt)
	return evt, nil
}

func (m *MemStore) ListFindingEvents(_ context.Context, orgID, findingID uuid.UUID, page, perPage int) ([]FindingEvent, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if f, ok := m.findings[findingID]; !ok || f.OrganizationID != orgID {
		return nil, 0, ErrNotFound
	}
	all := m.events[findingID]
	return paginateSlice(all, page, perPage), len(all), nil
}

func (m *MemStore) GetDashboardSummary(_ context.Context, orgID uuid.UUID, projectID *uuid.UUID, days int) (DashboardSummary, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var sum DashboardSummary
	sum.Scope.OrganizationID = orgID
	sum.Scope.ProjectID = projectID
	sum.Scope.Days = days
	sum.RecentScans = []RecentScanSummary{}
	sum.TopAffectedProjects = []ProjectRiskSummary{}
	sum.AdvisoryIntel = advisory.ComputeFreshness(m.datasetState, time.Now().UTC())

	projStats := map[uuid.UUID]*ProjectRiskSummary{}
	for _, p := range m.projects {
		if p.OrganizationID == orgID && p.DeletedAt == nil && (projectID == nil || p.ID == *projectID) {
			projStats[p.ID] = &ProjectRiskSummary{
				ProjectID:   p.ID,
				ProjectName: p.Name,
				Branch:      p.DefaultBranch,
				LastScanAt:  m.projectLastScanLocked(orgID, p.ID),
			}
		}
	}

	for _, f := range m.findings {
		if f.OrganizationID != orgID || (projectID != nil && f.ProjectID != *projectID) {
			continue
		}
		if f.Status == "open" || f.Status == "in_progress" {
			sum.OpenFindingsTotal++
			switch f.Severity {
			case scanner.SeverityCritical:
				sum.OpenBySeverity.Critical++
			case scanner.SeverityHigh:
				sum.OpenBySeverity.High++
			case scanner.SeverityMedium:
				sum.OpenBySeverity.Medium++
			case scanner.SeverityLow:
				sum.OpenBySeverity.Low++
			case scanner.SeverityInfo:
				sum.OpenBySeverity.Info++
			}
			switch f.FindingType {
			case scanner.FindingTypeDependency:
				sum.OpenByType.Dependency++
			case scanner.FindingTypeDAST:
				sum.OpenByType.DAST++
			default:
				sum.OpenByType.Secret++
			}
			if ps, ok := projStats[f.ProjectID]; ok {
				ps.OpenTotal++
				if f.Severity == scanner.SeverityCritical {
					ps.CriticalCount++
				} else if f.Severity == scanner.SeverityHigh {
					ps.HighCount++
				}
			}
		}
	}

	for _, ps := range projStats {
		sum.TopAffectedProjects = append(sum.TopAffectedProjects, *ps)
	}
	sort.Slice(sum.TopAffectedProjects, func(i, j int) bool {
		if sum.TopAffectedProjects[i].CriticalCount != sum.TopAffectedProjects[j].CriticalCount {
			return sum.TopAffectedProjects[i].CriticalCount > sum.TopAffectedProjects[j].CriticalCount
		}
		return sum.TopAffectedProjects[i].OpenTotal > sum.TopAffectedProjects[j].OpenTotal
	})

	for _, s := range m.scans {
		if s.OrganizationID == orgID && (projectID == nil || s.ProjectID == *projectID) {
			sum.RecentScans = append(sum.RecentScans, RecentScanSummary{
				ID:                    s.ID,
				ProjectID:             s.ProjectID,
				ProjectName:           s.ProjectName,
				Status:                s.Status,
				FindingsNewCount:      s.FindingsNewCount,
				FindingsResolvedCount: s.FindingsResolvedCount,
				CompletedAt:           s.CompletedAt,
			})
		}
	}
	if len(sum.RecentScans) > 5 {
		sum.RecentScans = sum.RecentScans[:5]
	}

	today := time.Now().UTC().Format("2006-01-02")
	sum.Trend = []TrendPoint{{Date: today, OpenedCount: sum.OpenFindingsTotal, ResolvedCount: 0}}
	return sum, nil
}

func (m *MemStore) CreateGitHubInstallState(_ context.Context, orgID, userID uuid.UUID, stateHash []byte, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if !expiresAt.After(now) {
		return ErrValidation
	}
	k := fmt.Sprintf("%x", stateHash)
	m.githubInstallStates[k] = &memGitHubInstallState{
		ID:        uuid.New(),
		OrgID:     orgID,
		UserID:    userID,
		StateHash: k,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}
	return nil
}

func (m *MemStore) ConsumeGitHubInstallState(_ context.Context, orgID, userID uuid.UUID, stateHash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	st, ok := m.githubInstallStates[fmt.Sprintf("%x", stateHash)]
	if !ok || st.OrgID != orgID || st.UserID != userID || st.ConsumedAt != nil || !st.ExpiresAt.After(now) {
		return ErrForbidden
	}
	st.ConsumedAt = &now
	return nil
}

func (m *MemStore) AssociateGitHubInstallation(_ context.Context, inst GitHubInstallation, audit AuditEntry) (GitHubInstallation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()
	if inst.Permissions == nil {
		inst.Permissions = map[string]string{}
	}

	var existingID uuid.UUID
	for id, cur := range m.githubInstalls {
		if cur.UninstalledAt == nil && cur.GitHubInstallationID == inst.GitHubInstallationID {
			if cur.OrganizationID != inst.OrganizationID {
				return GitHubInstallation{}, ErrConflict
			}
			existingID = id
			break
		}
	}

	if existingID != uuid.Nil {
		cur := m.githubInstalls[existingID]
		cur.AccountID = inst.AccountID
		cur.AccountLogin = inst.AccountLogin
		cur.AccountType = inst.AccountType
		cur.RepositorySelection = inst.RepositorySelection
		cur.Permissions = copyStringMap(inst.Permissions)
		cur.ConnectedByUserID = inst.ConnectedByUserID
		cur.SuspendedAt = inst.SuspendedAt
		cur.UpdatedAt = now
		m.githubInstalls[existingID] = cur
		if audit.Action != "" {
			if audit.ResourceID == nil {
				idCopy := cur.ID
				audit.ResourceID = &idCopy
			}
			m.audits = append(m.audits, audit)
		}
		return cur, nil
	}

	if inst.ID == uuid.Nil {
		inst.ID = uuid.New()
	}
	inst.Permissions = copyStringMap(inst.Permissions)
	inst.CreatedAt = now
	inst.UpdatedAt = now
	m.githubInstalls[inst.ID] = inst
	if audit.Action != "" {
		if audit.ResourceID == nil {
			idCopy := inst.ID
			audit.ResourceID = &idCopy
		}
		m.audits = append(m.audits, audit)
	}
	return inst, nil
}

func (m *MemStore) ListGitHubInstallations(_ context.Context, orgID uuid.UUID, page, perPage int) ([]GitHubInstallation, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var items []GitHubInstallation
	for _, cur := range m.githubInstalls {
		if cur.OrganizationID == orgID && cur.UninstalledAt == nil {
			cp := cur
			cp.Permissions = copyStringMap(cur.Permissions)
			items = append(items, cp)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].CreatedAt.After(items[j].CreatedAt)
	})
	return paginateSlice(items, page, perPage), len(items), nil
}

func (m *MemStore) GetGitHubInstallation(_ context.Context, orgID, installationID uuid.UUID) (GitHubInstallation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cur, ok := m.githubInstalls[installationID]
	if !ok || cur.OrganizationID != orgID || cur.UninstalledAt != nil {
		return GitHubInstallation{}, ErrNotFound
	}
	cp := cur
	cp.Permissions = copyStringMap(cur.Permissions)
	return cp, nil
}

func (m *MemStore) DeactivateGitHubInstallation(_ context.Context, orgID, installationID uuid.UUID, audit AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.githubInstalls[installationID]
	if !ok || cur.OrganizationID != orgID || cur.UninstalledAt != nil {
		return ErrNotFound
	}
	now := time.Now().UTC()
	cur.UninstalledAt = &now
	cur.UpdatedAt = now
	m.githubInstalls[installationID] = cur
	if audit.Action != "" {
		if audit.ResourceID == nil {
			idCopy := cur.ID
			audit.ResourceID = &idCopy
		}
		m.audits = append(m.audits, audit)
	}
	return nil
}

func copyStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (m *MemStore) RecordAudit(_ context.Context, entry AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, entry)
	return nil
}

func (m *MemStore) Audits() []AuditEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AuditEntry, len(m.audits))
	copy(out, m.audits)
	return out
}

func (m *MemStore) PurgeRetention(_ context.Context, softDeleteGrace, tokenRetention, _, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	sdCutoff := now.Add(-softDeleteGrace)
	tokCutoff := now.Add(-tokenRetention)
	for id, p := range m.projects {
		if p.DeletedAt != nil && p.DeletedAt.Before(sdCutoff) {
			delete(m.projects, id)
		}
	}
	for id, o := range m.orgs {
		if o.DeletedAt != nil && o.DeletedAt.Before(sdCutoff) {
			delete(m.orgs, id)
		}
	}
	for k, rt := range m.refresh {
		if rt.ExpiresAt.Before(tokCutoff) || (rt.RevokedAt != nil && rt.RevokedAt.Before(tokCutoff)) {
			delete(m.refresh, k)
		}
	}
	for k, st := range m.githubInstallStates {
		if st.ExpiresAt.Before(tokCutoff) || (st.ConsumedAt != nil && st.ConsumedAt.Before(tokCutoff)) {
			delete(m.githubInstallStates, k)
		}
	}
	for id, inst := range m.githubInstalls {
		if inst.UninstalledAt != nil && inst.UninstalledAt.Before(sdCutoff) {
			delete(m.githubInstalls, id)
		}
	}
	return nil
}

func paginateSlice[T any](items []T, page, perPage int) []T {
	if page < 1 {
		page = 1
	}
	if perPage < 1 {
		perPage = 25
	}
	start := (page - 1) * perPage
	if start >= len(items) {
		return []T{}
	}
	end := start + perPage
	if end > len(items) {
		end = len(items)
	}
	return items[start:end]
}

func (m *MemStore) CreateDASTTarget(_ context.Context, t DASTTarget) (DASTTarget, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.projects[t.ProjectID]
	if !ok || p.OrganizationID != t.OrganizationID || p.DeletedAt != nil {
		return DASTTarget{}, ErrNotFound
	}
	for _, ex := range m.dastTargets {
		if ex.OrganizationID == t.OrganizationID && ex.ProjectID == t.ProjectID && strings.EqualFold(ex.Origin, t.Origin) {
			return DASTTarget{}, ErrConflict
		}
	}
	now := time.Now().UTC()
	if t.ID == uuid.Nil {
		t.ID = uuid.New()
	}
	if t.Status == "" {
		t.Status = "pending"
	}
	t.CreatedAt = now
	t.UpdatedAt = now
	m.dastTargets[t.ID] = t
	return t, nil
}

func (m *MemStore) ListDASTTargets(_ context.Context, orgID, projectID uuid.UUID) ([]DASTTarget, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.projects[projectID]
	if !ok || p.OrganizationID != orgID || p.DeletedAt != nil {
		return []DASTTarget{}, nil
	}
	var out []DASTTarget
	for _, t := range m.dastTargets {
		if t.OrganizationID == orgID && t.ProjectID == projectID {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemStore) GetDASTTarget(_ context.Context, orgID, targetID uuid.UUID) (DASTTarget, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.dastTargets[targetID]
	if !ok || t.OrganizationID != orgID {
		return DASTTarget{}, ErrNotFound
	}
	if p, ok := m.projects[t.ProjectID]; !ok || p.DeletedAt != nil {
		return DASTTarget{}, ErrNotFound
	}
	return t, nil
}

func (m *MemStore) MarkDASTTargetVerified(_ context.Context, orgID, targetID uuid.UUID, verifiedAt, expiresAt time.Time) (DASTTarget, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.dastTargets[targetID]
	if !ok || t.OrganizationID != orgID {
		return DASTTarget{}, ErrNotFound
	}
	t.Status = "verified"
	if t.VerifiedAt == nil {
		v := verifiedAt
		t.VerifiedAt = &v
	}
	lv := verifiedAt
	ex := expiresAt
	t.LastVerifiedAt = &lv
	t.ExpiresAt = &ex
	t.UpdatedAt = time.Now().UTC()
	m.dastTargets[targetID] = t
	return t, nil
}

func (m *MemStore) DeleteDASTTarget(_ context.Context, orgID, targetID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.dastTargets[targetID]
	if !ok || t.OrganizationID != orgID {
		return ErrNotFound
	}
	delete(m.dastTargets, targetID)
	return nil
}

func splitCommaSet(s string) map[string]struct{} {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	out := make(map[string]struct{})
	for _, p := range strings.Split(s, ",") {
		if v := strings.TrimSpace(p); v != "" {
			out[v] = struct{}{}
		}
	}
	return out
}
