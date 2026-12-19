package store

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/securestack/securestack/internal/advisory"
	"github.com/securestack/securestack/internal/db"
	"github.com/securestack/securestack/internal/scanner"
	"github.com/securestack/securestack/internal/scanner/dependency"
	"github.com/securestack/securestack/internal/tenant"
)

// PGStore implements Store against PostgreSQL 16 using WithTenantTx and RLS.
type PGStore struct {
	pool     *pgxpool.Pool
	syncPool *pgxpool.Pool
}

func NewPGStore(pool *pgxpool.Pool, syncPool *pgxpool.Pool) *PGStore {
	if syncPool == nil {
		syncPool = pool
	}
	return &PGStore{pool: pool, syncPool: syncPool}
}

func (s *PGStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (s *PGStore) GetDatasetState(ctx context.Context) (advisory.DatasetState, error) {
	var st advisory.DatasetState
	var ecoRaw []byte
	err := s.pool.QueryRow(ctx, `
		SELECT active_version, source_mode, COALESCE(source_ref,''), COALESCE(bundle_sha256,''),
		       ecosystem_counts, advisory_count, last_synced_at, last_status, stale_after_hours
		FROM advisory_dataset_state WHERE id = 1
	`).Scan(&st.ActiveVersion, &st.SourceMode, &st.SourceRef, &st.BundleSHA256,
		&ecoRaw, &st.AdvisoryCount, &st.LastSyncedAt, &st.LastStatus, &st.StaleAfterHours)
	if err != nil {
		return st, err
	}
	_ = json.Unmarshal(ecoRaw, &st.EcosystemCounts)
	return st, nil
}

func (s *PGStore) ReplaceDataset(ctx context.Context, mode, sourceRef, sha256Hex string, advisories []dependency.Advisory, force bool) (int64, error) {
	tx, err := s.syncPool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var activeVer int64
	var prevCount int
	if err := tx.QueryRow(ctx, `SELECT active_version, advisory_count FROM advisory_dataset_state WHERE id = 1 FOR UPDATE`).Scan(&activeVer, &prevCount); err != nil {
		return 0, err
	}
	nextVer := activeVer + 1

	ecoCounts := map[string]int{"go": 0, "npm": 0, "pypi": 0}
	for _, a := range advisories {
		ecoCounts[a.Ecosystem]++
	}
	if !force && prevCount > 0 && len(advisories) < prevCount/2 {
		return 0, fmt.Errorf("sanity gate aborted OSV replacement: new count %d dropped >50%% from %d", len(advisories), prevCount)
	}

	var runID uuid.UUID
	err = tx.QueryRow(ctx, `
		INSERT INTO advisory_sync_runs (dataset_version, source_mode, source_ref, bundle_sha256, status)
		VALUES ($1, $2, $3, $4, 'running') RETURNING id
	`, nextVer, mode, sourceRef, sha256Hex).Scan(&runID)
	if err != nil {
		return 0, err
	}

	now := time.Now().UTC()
	rows := make([][]any, 0, len(advisories))
	for _, a := range advisories {
		rangesJSON, _ := json.Marshal(a.AffectedRanges)
		refsJSON, _ := json.Marshal([]string{a.AdvisoryURL})
		aliases := a.Aliases
		if aliases == nil {
			aliases = []string{}
		}
		fixed := a.FixedVersions
		if fixed == nil {
			fixed = []string{}
		}
		rows = append(rows, []any{
			nextVer, a.AdvisoryID, a.Ecosystem, a.PackageName, aliases,
			string(a.Severity), a.CVSSScore, a.CVSSVector, a.Summary, a.Details,
			rangesJSON, fixed, refsJSON, now, now,
		})
	}

	_, err = tx.CopyFrom(ctx, pgx.Identifier{"vulnerability_advisories"}, []string{
		"dataset_version", "advisory_id", "ecosystem", "package_name", "aliases",
		"severity", "cvss_score", "cvss_vector", "summary", "details",
		"affected_ranges", "fixed_versions", "references_json", "modified_at", "synced_at",
	}, pgx.CopyFromRows(rows))
	if err != nil {
		return 0, err
	}

	ecoJSON, _ := json.Marshal(ecoCounts)
	if _, err := tx.Exec(ctx, `
		UPDATE advisory_dataset_state
		SET active_version = $1, source_mode = $2, source_ref = $3, bundle_sha256 = $4,
		    ecosystem_counts = $5, advisory_count = $6, last_synced_at = NOW(), last_attempt_at = NOW(),
		    last_status = 'succeeded', last_error = NULL, updated_at = NOW()
		WHERE id = 1
	`, nextVer, mode, sourceRef, sha256Hex, ecoJSON, len(advisories)); err != nil {
		return 0, err
	}

	if _, err := tx.Exec(ctx, `
		UPDATE advisory_sync_runs
		SET status = 'succeeded', ecosystem_counts = $2, advisory_count = $3, completed_at = NOW()
		WHERE id = $1
	`, runID, ecoJSON, len(advisories)); err != nil {
		return 0, err
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return nextVer, nil
}

func (s *PGStore) RecordSyncFailure(ctx context.Context, mode, sourceRef, errMsg string) error {
	tx, err := s.syncPool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var activeVer int64
	if err := tx.QueryRow(ctx, `SELECT active_version FROM advisory_dataset_state WHERE id = 1 FOR UPDATE`).Scan(&activeVer); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO advisory_sync_runs (dataset_version, source_mode, source_ref, status, error_message, completed_at)
		VALUES ($1, $2, $3, 'failed', $4, NOW())
	`, activeVer, mode, sourceRef, errMsg); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE advisory_dataset_state
		SET last_attempt_at = NOW(), last_status = 'failed', last_error = $1, updated_at = NOW()
		WHERE id = 1
	`, errMsg); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *PGStore) CleanupOldGenerations(ctx context.Context, grace time.Duration) error {
	cutoff := time.Now().UTC().Add(-grace)
	_, err := s.syncPool.Exec(ctx, `
		DELETE FROM vulnerability_advisories
		WHERE dataset_version < (SELECT active_version FROM advisory_dataset_state WHERE id = 1)
		  AND synced_at < $1
	`, cutoff)
	return err
}

func (s *PGStore) LookupAdvisories(ctx context.Context, datasetVersion int64, ecosystem string, packageNames []string) (map[string][]dependency.Advisory, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT advisory_id, ecosystem, package_name, aliases, severity, cvss_score,
		       COALESCE(cvss_vector,''), summary, COALESCE(details,''), affected_ranges, fixed_versions, references_json
		FROM vulnerability_advisories
		WHERE dataset_version = $1 AND ecosystem = $2 AND package_name = ANY($3)
	`, datasetVersion, ecosystem, packageNames)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := make(map[string][]dependency.Advisory)
	for rows.Next() {
		var a dependency.Advisory
		var sevStr string
		var rangesRaw, refsRaw []byte
		if err := rows.Scan(&a.AdvisoryID, &a.Ecosystem, &a.PackageName, &a.Aliases, &sevStr, &a.CVSSScore,
			&a.CVSSVector, &a.Summary, &a.Details, &rangesRaw, &a.FixedVersions, &refsRaw); err != nil {
			return nil, err
		}
		a.Severity = scanner.Severity(sevStr)
		_ = json.Unmarshal(rangesRaw, &a.AffectedRanges)
		var refs []string
		if json.Unmarshal(refsRaw, &refs) == nil && len(refs) > 0 {
			a.AdvisoryURL = refs[0]
		}
		res[a.PackageName] = append(res[a.PackageName], a)
	}
	return res, rows.Err()
}

func (s *PGStore) CreateUser(ctx context.Context, email, fullName, passwordHash string) (User, error) {
	var u User
	err := s.pool.QueryRow(ctx, `
		INSERT INTO users (email, full_name, password_hash)
		VALUES ($1, $2, $3)
		RETURNING id, email, full_name, password_hash, is_active, created_at, updated_at
	`, strings.ToLower(strings.TrimSpace(email)), strings.TrimSpace(fullName), passwordHash).
		Scan(&u.ID, &u.Email, &u.FullName, &u.PasswordHash, &u.IsActive, &u.CreatedAt, &u.UpdatedAt)
	if isUniqueViolation(err) {
		return u, ErrConflict
	}
	return u, err
}

func (s *PGStore) GetUserByEmail(ctx context.Context, email string) (User, error) {
	var u User
	err := s.pool.QueryRow(ctx, `
		SELECT id, email, full_name, password_hash, is_active, created_at, updated_at
		FROM users
		WHERE LOWER(email) = LOWER($1) AND deleted_at IS NULL AND is_active = TRUE
	`, strings.TrimSpace(email)).Scan(&u.ID, &u.Email, &u.FullName, &u.PasswordHash, &u.IsActive, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, err
}

func (s *PGStore) GetUserByID(ctx context.Context, userID uuid.UUID) (User, error) {
	var u User
	err := s.pool.QueryRow(ctx, `
		SELECT id, email, full_name, password_hash, is_active, created_at, updated_at
		FROM users
		WHERE id = $1 AND deleted_at IS NULL AND is_active = TRUE
	`, userID).Scan(&u.ID, &u.Email, &u.FullName, &u.PasswordHash, &u.IsActive, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, err
}

func (s *PGStore) UpdateUserPassword(ctx context.Context, userID uuid.UUID, newHash string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE users SET password_hash = $2, updated_at = NOW()
		WHERE id = $1 AND deleted_at IS NULL
	`, userID, newHash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PGStore) CreateRefreshToken(ctx context.Context, userID, familyID uuid.UUID, tokenHash []byte, expiresAt time.Time, ip, ua string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at, created_ip, user_agent)
		VALUES ($1, $2, $3, $4, NULLIF($5, '')::inet, NULLIF($6, ''))
	`, userID, familyID, tokenHash, expiresAt, ip, ua)
	return err
}

func (s *PGStore) RotateRefreshToken(ctx context.Context, presentedHash, newHash []byte, newExpiresAt time.Time, ip, ua string) (uuid.UUID, uuid.UUID, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var userID, familyID uuid.UUID
	err = tx.QueryRow(ctx, `
		UPDATE refresh_tokens
		SET used_at = NOW()
		WHERE token_hash = $1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > NOW()
		RETURNING user_id, family_id
	`, presentedHash).Scan(&userID, &familyID)

	if errors.Is(err, pgx.ErrNoRows) {
		// Check whether token belongs to an existing family (replay or concurrent race)
		var existingFamily uuid.UUID
		var existingUser uuid.UUID
		ferr := tx.QueryRow(ctx, `SELECT user_id, family_id FROM refresh_tokens WHERE token_hash = $1`, presentedHash).Scan(&existingUser, &existingFamily)
		if ferr == nil {
			_, _ = tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = NOW() WHERE family_id = $1 AND revoked_at IS NULL`, existingFamily)
			_ = tx.Commit(ctx)
			return existingUser, existingFamily, ErrTokenReuse
		}
		return uuid.Nil, uuid.Nil, ErrUnauthorized
	}
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at, created_ip, user_agent)
		VALUES ($1, $2, $3, $4, NULLIF($5, '')::inet, NULLIF($6, ''))
	`, userID, familyID, newHash, newExpiresAt, ip, ua); err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	return userID, familyID, nil
}

func (s *PGStore) RevokeRefreshFamilyByHash(ctx context.Context, presentedHash []byte) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE refresh_tokens
		SET revoked_at = NOW()
		WHERE family_id = (SELECT family_id FROM refresh_tokens WHERE token_hash = $1)
		  AND revoked_at IS NULL
	`, presentedHash)
	return err
}

func (s *PGStore) RevokeOtherRefreshFamilies(ctx context.Context, userID, keepFamilyID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at = NOW()
		WHERE user_id = $1 AND family_id <> $2 AND revoked_at IS NULL
	`, userID, keepFamilyID)
	return err
}

func (s *PGStore) RevokeAllRefreshTokensForUser(ctx context.Context, userID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at = NOW()
		WHERE user_id = $1 AND revoked_at IS NULL
	`, userID)
	return err
}

func (s *PGStore) CreatePasswordResetToken(ctx context.Context, userID uuid.UUID, tokenHash []byte, operator string, expiresAt time.Time) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		UPDATE password_reset_tokens SET revoked_at = NOW()
		WHERE user_id = $1 AND used_at IS NULL AND revoked_at IS NULL
	`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO password_reset_tokens (user_id, token_hash, issued_by_operator, expires_at)
		VALUES ($1, $2, $3, $4)
	`, userID, tokenHash, operator, expiresAt); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *PGStore) RedeemPasswordResetToken(ctx context.Context, tokenHash []byte, newPasswordHash string) (uuid.UUID, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return uuid.Nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var userID uuid.UUID
	err = tx.QueryRow(ctx, `
		UPDATE password_reset_tokens
		SET used_at = NOW()
		WHERE token_hash = $1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > NOW()
		RETURNING user_id
	`, tokenHash).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrNotFound
	}
	if err != nil {
		return uuid.Nil, err
	}

	tag, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1 AND deleted_at IS NULL`, userID, newPasswordHash)
	if err != nil {
		return uuid.Nil, err
	}
	if tag.RowsAffected() == 0 {
		return uuid.Nil, ErrNotFound
	}
	if _, err := tx.Exec(ctx, `UPDATE password_reset_tokens SET revoked_at = NOW() WHERE user_id = $1 AND used_at IS NULL AND revoked_at IS NULL`, userID); err != nil {
		return uuid.Nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, userID); err != nil {
		return uuid.Nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, err
	}
	return userID, nil
}

func (s *PGStore) RevokePasswordResetTokensForUser(ctx context.Context, userID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE password_reset_tokens SET revoked_at = NOW()
		WHERE user_id = $1 AND used_at IS NULL AND revoked_at IS NULL
	`, userID)
	return err
}

func (s *PGStore) CreateOrganization(ctx context.Context, creatorID uuid.UUID, name, slug string) (Organization, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Organization{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var o Organization
	err = tx.QueryRow(ctx, `
		INSERT INTO organizations (name, slug, created_by)
		VALUES ($1, $2, $3)
		RETURNING id, name, slug, created_at
	`, strings.TrimSpace(name), strings.ToLower(strings.TrimSpace(slug)), creatorID).
		Scan(&o.ID, &o.Name, &o.Slug, &o.CreatedAt)
	if isUniqueViolation(err) {
		return o, ErrConflict
	}
	if err != nil {
		return o, err
	}

	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_org_id', $1, true)`, o.ID.String()); err != nil {
		return o, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO organization_memberships (organization_id, user_id, role, invited_by)
		VALUES ($1, $2, 'owner', $2)
	`, o.ID, creatorID); err != nil {
		return o, err
	}
	o.Role = tenant.RoleOwner
	if err := tx.Commit(ctx); err != nil {
		return o, err
	}
	return o, nil
}

func (s *PGStore) ListOrganizationsForUser(ctx context.Context, userID uuid.UUID, page, perPage int) ([]Organization, int, error) {
	offset := (page - 1) * perPage
	var out []Organization
	var total int
	err := db.WithUserTx(ctx, s.pool, userID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT o.id, o.name, o.slug, m.role, o.created_at, COUNT(*) OVER() AS total_cnt
			FROM organizations o
			JOIN organization_memberships m ON m.organization_id = o.id
			WHERE m.user_id = $1 AND o.deleted_at IS NULL
			ORDER BY o.created_at ASC
			LIMIT $2 OFFSET $3
		`, userID, perPage, offset)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var o Organization
			var roleStr string
			if err := rows.Scan(&o.ID, &o.Name, &o.Slug, &roleStr, &o.CreatedAt, &total); err != nil {
				return err
			}
			o.Role = tenant.Role(roleStr)
			out = append(out, o)
		}
		return rows.Err()
	})
	return out, total, err
}

func (s *PGStore) GetOrganizationForUser(ctx context.Context, orgID, userID uuid.UUID) (Organization, tenant.Role, error) {
	var o Organization
	var roleStr string
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT o.id, o.name, o.slug, m.role, o.created_at
			FROM organizations o
			JOIN organization_memberships m ON m.organization_id = o.id
			WHERE o.id = $1 AND m.user_id = $2 AND o.deleted_at IS NULL
		`, orgID, userID).Scan(&o.ID, &o.Name, &o.Slug, &roleStr, &o.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return o, "", err
	}
	o.Role = tenant.Role(roleStr)
	return o, o.Role, nil
}

func (s *PGStore) UpdateOrganization(ctx context.Context, orgID uuid.UUID, name, slug *string) (Organization, error) {
	var o Organization
	err := s.pool.QueryRow(ctx, `
		UPDATE organizations
		SET name = COALESCE($2, name), slug = COALESCE(LOWER($3), slug), updated_at = NOW()
		WHERE id = $1 AND deleted_at IS NULL
		RETURNING id, name, slug, created_at
	`, orgID, name, slug).Scan(&o.ID, &o.Name, &o.Slug, &o.CreatedAt)
	if isUniqueViolation(err) {
		return o, ErrConflict
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return o, ErrNotFound
	}
	return o, err
}

func (s *PGStore) SoftDeleteOrganization(ctx context.Context, orgID uuid.UUID) error {
	return db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE organizations SET deleted_at = NOW(), updated_at = NOW() WHERE id = $1 AND deleted_at IS NULL`, orgID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, `
			UPDATE projects
			SET deleted_at = NOW(), encrypted_credential = NULL, credential_nonce = NULL, credential_key_version = NULL, updated_at = NOW()
			WHERE organization_id = $1 AND deleted_at IS NULL
		`, orgID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE scans SET status = 'canceled', cancel_requested_at = NOW(), completed_at = NOW()
			WHERE organization_id = $1 AND status IN ('queued', 'running')
		`, orgID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE organization_invitations SET revoked_at = NOW()
			WHERE organization_id = $1 AND accepted_at IS NULL AND revoked_at IS NULL
		`, orgID)
		return err
	})
}

func (s *PGStore) ListMembers(ctx context.Context, orgID uuid.UUID, page, perPage int) ([]Member, int, error) {
	offset := (page - 1) * perPage
	var out []Member
	var total int
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT u.id, u.email, u.full_name, m.role, m.created_at, COUNT(*) OVER() AS total_cnt
			FROM organization_memberships m
			JOIN users u ON u.id = m.user_id
			WHERE m.organization_id = $1 AND u.deleted_at IS NULL
			ORDER BY m.created_at ASC
			LIMIT $2 OFFSET $3
		`, orgID, perPage, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m Member
			var r string
			if err := rows.Scan(&m.UserID, &m.Email, &m.FullName, &r, &m.JoinedAt, &total); err != nil {
				return err
			}
			m.Role = tenant.Role(r)
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, total, err
}

func (s *PGStore) IsOrgMember(ctx context.Context, orgID, userID uuid.UUID) (bool, error) {
	var ok bool
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization_memberships WHERE organization_id = $1 AND user_id = $2)`, orgID, userID).Scan(&ok)
	})
	return ok, err
}

func (s *PGStore) UpdateMemberRole(ctx context.Context, orgID, targetUserID uuid.UUID, newRole tenant.Role) (Member, error) {
	var m Member
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		// Lock owner rows to enforce last-owner invariant transactionally
		rows, err := tx.Query(ctx, `SELECT user_id FROM organization_memberships WHERE organization_id = $1 AND role = 'owner' FOR UPDATE`, orgID)
		if err != nil {
			return err
		}
		ownerIDs := map[uuid.UUID]struct{}{}
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ownerIDs[id] = struct{}{}
		}
		rows.Close()

		var currentRole string
		err = tx.QueryRow(ctx, `SELECT role FROM organization_memberships WHERE organization_id = $1 AND user_id = $2`, orgID, targetUserID).Scan(&currentRole)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if currentRole == "owner" && newRole != tenant.RoleOwner && len(ownerIDs) <= 1 {
			return ErrLastOwner
		}

		if _, err := tx.Exec(ctx, `UPDATE organization_memberships SET role = $3, updated_at = NOW() WHERE organization_id = $1 AND user_id = $2`, orgID, targetUserID, string(newRole)); err != nil {
			return err
		}

		var r string
		if err := tx.QueryRow(ctx, `
			SELECT u.id, u.email, u.full_name, m.role, m.created_at
			FROM organization_memberships m JOIN users u ON u.id = m.user_id
			WHERE m.organization_id = $1 AND m.user_id = $2
		`, orgID, targetUserID).Scan(&m.UserID, &m.Email, &m.FullName, &r, &m.JoinedAt); err != nil {
			return err
		}
		m.Role = tenant.Role(r)
		return nil
	})
	return m, err
}

func (s *PGStore) RemoveMember(ctx context.Context, orgID, targetUserID uuid.UUID) error {
	return db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT user_id FROM organization_memberships WHERE organization_id = $1 AND role = 'owner' FOR UPDATE`, orgID)
		if err != nil {
			return err
		}
		ownerCnt := 0
		for rows.Next() {
			ownerCnt++
		}
		rows.Close()

		var roleStr string
		err = tx.QueryRow(ctx, `SELECT role FROM organization_memberships WHERE organization_id = $1 AND user_id = $2`, orgID, targetUserID).Scan(&roleStr)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if roleStr == "owner" && ownerCnt <= 1 {
			return ErrLastOwner
		}
		_, err = tx.Exec(ctx, `DELETE FROM organization_memberships WHERE organization_id = $1 AND user_id = $2`, orgID, targetUserID)
		return err
	})
}

func (s *PGStore) CreateInvitation(ctx context.Context, orgID, invitedBy uuid.UUID, email string, role tenant.Role, tokenHash []byte, expiresAt time.Time) (Invitation, error) {
	lower := strings.ToLower(strings.TrimSpace(email))
	var inv Invitation
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		var alreadyMember bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM organization_memberships m JOIN users u ON u.id = m.user_id
				WHERE m.organization_id = $1 AND LOWER(u.email) = $2 AND u.deleted_at IS NULL
			)
		`, orgID, lower).Scan(&alreadyMember); err != nil {
			return err
		}
		if alreadyMember {
			return ErrConflict
		}

		var r string
		err := tx.QueryRow(ctx, `
			INSERT INTO organization_invitations (organization_id, email, role, token_hash, invited_by, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id, organization_id, email, role, expires_at, created_at
		`, orgID, lower, string(role), tokenHash, invitedBy, expiresAt).
			Scan(&inv.ID, &inv.OrganizationID, &inv.Email, &r, &inv.ExpiresAt, &inv.CreatedAt)
		if isUniqueViolation(err) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		inv.Role = tenant.Role(r)
		inv.Status = "pending"
		return nil
	})
	return inv, err
}

func (s *PGStore) ListInvitations(ctx context.Context, orgID uuid.UUID, statusFilter string, page, perPage int) ([]Invitation, int, error) {
	offset := (page - 1) * perPage
	var out []Invitation
	var total int
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, organization_id, email, role, expires_at, accepted_at, revoked_at, created_at, COUNT(*) OVER() AS total_cnt
			FROM organization_invitations
			WHERE organization_id = $1
			ORDER BY created_at DESC
			LIMIT $2 OFFSET $3
		`, orgID, perPage, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		now := time.Now().UTC()
		for rows.Next() {
			var inv Invitation
			var r string
			if err := rows.Scan(&inv.ID, &inv.OrganizationID, &inv.Email, &r, &inv.ExpiresAt, &inv.AcceptedAt, &inv.RevokedAt, &inv.CreatedAt, &total); err != nil {
				return err
			}
			inv.Role = tenant.Role(r)
			switch {
			case inv.AcceptedAt != nil:
				inv.Status = "accepted"
			case inv.RevokedAt != nil:
				inv.Status = "revoked"
			case !inv.ExpiresAt.After(now):
				inv.Status = "expired"
			default:
				inv.Status = "pending"
			}
			if statusFilter == "" || inv.Status == statusFilter {
				out = append(out, inv)
			}
		}
		return rows.Err()
	})
	return out, total, err
}

func (s *PGStore) RevokeInvitation(ctx context.Context, orgID, invitationID uuid.UUID, actorRole tenant.Role) error {
	return db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		var roleStr string
		var acceptedAt, revokedAt *time.Time
		err := tx.QueryRow(ctx, `
			SELECT role, accepted_at, revoked_at FROM organization_invitations
			WHERE organization_id = $1 AND id = $2
		`, orgID, invitationID).Scan(&roleStr, &acceptedAt, &revokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if roleStr == "owner" && actorRole != tenant.RoleOwner {
			return ErrForbidden
		}
		if acceptedAt != nil || revokedAt != nil {
			return ErrConflict
		}
		_, err = tx.Exec(ctx, `UPDATE organization_invitations SET revoked_at = NOW() WHERE organization_id = $1 AND id = $2`, orgID, invitationID)
		return err
	})
}

func (s *PGStore) AcceptInvitation(ctx context.Context, tokenHash []byte, userID uuid.UUID, userEmail string) (uuid.UUID, tenant.Role, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return uuid.Nil, "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_invite_token_hash', $1, true)`, hex.EncodeToString(tokenHash)); err != nil {
		return uuid.Nil, "", err
	}

	// Step 1: Resolve organization_id using the SELECT-only token_lookup RLS policy.
	// PostgreSQL evaluates UPDATE RLS policies for SELECT ... FOR UPDATE, so we resolve
	// orgID first, set app.current_org_id, and then lock the row with FOR UPDATE.
	var invID, orgID uuid.UUID
	err = tx.QueryRow(ctx, `
		SELECT i.id, i.organization_id
		FROM organization_invitations i
		JOIN organizations o ON o.id = i.organization_id AND o.deleted_at IS NULL
		WHERE i.token_hash = $1
	`, tokenHash).Scan(&invID, &orgID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, "", ErrNotFound
	}
	if err != nil {
		return uuid.Nil, "", err
	}

	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_org_id', $1, true)`, orgID.String()); err != nil {
		return uuid.Nil, "", err
	}

	var email, roleStr string
	var expiresAt time.Time
	var acceptedAt, revokedAt *time.Time
	err = tx.QueryRow(ctx, `
		SELECT email, role, expires_at, accepted_at, revoked_at
		FROM organization_invitations
		WHERE organization_id = $1 AND id = $2
		FOR UPDATE
	`, orgID, invID).Scan(&email, &roleStr, &expiresAt, &acceptedAt, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, "", ErrNotFound
	}
	if err != nil {
		return uuid.Nil, "", err
	}
	if revokedAt != nil || !expiresAt.After(time.Now().UTC()) {
		return uuid.Nil, "", ErrNotFound
	}
	if acceptedAt != nil {
		return uuid.Nil, "", ErrConflict
	}
	if !strings.EqualFold(email, strings.TrimSpace(userEmail)) {
		return uuid.Nil, "", ErrForbidden
	}
	if _, err := tx.Exec(ctx, `UPDATE organization_invitations SET accepted_at = NOW() WHERE organization_id = $1 AND id = $2`, orgID, invID); err != nil {
		return uuid.Nil, "", err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO organization_memberships (organization_id, user_id, role)
		VALUES ($1, $2, $3)
		ON CONFLICT (organization_id, user_id) DO NOTHING
	`, orgID, userID, roleStr); err != nil {
		return uuid.Nil, "", err
	}
	return orgID, tenant.Role(roleStr), tx.Commit(ctx)
}

func buildCreateProjectInsert(p Project) (string, []any) {
	id := p.ID
	if id == uuid.Nil {
		id = uuid.New()
	}
	const query = `
			INSERT INTO projects (id, organization_id, name, slug, source_type, repository_url, default_branch, encrypted_credential, credential_nonce, credential_key_version)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			RETURNING id, organization_id, name, slug, source_type, repository_url, default_branch, (encrypted_credential IS NOT NULL), created_at, updated_at
		`
	args := []any{
		id, p.OrganizationID, p.Name, strings.ToLower(p.Slug), p.SourceType,
		p.RepositoryURL, p.DefaultBranch, p.EncryptedCredential, p.CredentialNonce, p.CredentialKeyVersion,
	}
	return query, args
}

func (s *PGStore) CreateProject(ctx context.Context, p Project) (Project, error) {
	var out Project
	query, args := buildCreateProjectInsert(p)
	err := db.WithTenantTx(ctx, s.pool, p.OrganizationID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, query, args...).
			Scan(&out.ID, &out.OrganizationID, &out.Name, &out.Slug, &out.SourceType, &out.RepositoryURL, &out.DefaultBranch, &out.HasRepositoryToken, &out.CreatedAt, &out.UpdatedAt)
	})
	if isUniqueViolation(err) {
		return out, ErrConflict
	}
	return out, err
}

func (s *PGStore) ListProjects(ctx context.Context, orgID uuid.UUID, search string, page, perPage int) ([]Project, int, error) {
	var out []Project
	var total int
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		offset := (page - 1) * perPage
		rows, err := tx.Query(ctx, `
			SELECT id, organization_id, name, slug, source_type, repository_url, default_branch, (encrypted_credential IS NOT NULL), created_at, updated_at, COUNT(*) OVER() AS total_cnt
			FROM projects
			WHERE organization_id = $1 AND deleted_at IS NULL
			  AND ($2 = '' OR LOWER(name) LIKE '%' || LOWER($2) || '%' OR LOWER(slug) LIKE '%' || LOWER($2) || '%')
			ORDER BY created_at DESC
			LIMIT $3 OFFSET $4
		`, orgID, strings.TrimSpace(search), perPage, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p Project
			if err := rows.Scan(&p.ID, &p.OrganizationID, &p.Name, &p.Slug, &p.SourceType, &p.RepositoryURL, &p.DefaultBranch, &p.HasRepositoryToken, &p.CreatedAt, &p.UpdatedAt, &total); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, total, err
}

func (s *PGStore) GetProject(ctx context.Context, orgID, projectID uuid.UUID) (Project, error) {
	var p Project
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id, organization_id, name, slug, source_type, repository_url, default_branch,
			       (encrypted_credential IS NOT NULL), encrypted_credential, credential_nonce, credential_key_version,
			       created_at, updated_at
			FROM projects
			WHERE organization_id = $1 AND id = $2 AND deleted_at IS NULL
		`, orgID, projectID).Scan(&p.ID, &p.OrganizationID, &p.Name, &p.Slug, &p.SourceType, &p.RepositoryURL, &p.DefaultBranch,
			&p.HasRepositoryToken, &p.EncryptedCredential, &p.CredentialNonce, &p.CredentialKeyVersion, &p.CreatedAt, &p.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

func (s *PGStore) UpdateProject(ctx context.Context, orgID, projectID uuid.UUID, name, defaultBranch, repoURL *string, clearToken bool, encCred, nonce []byte, keyVer *int) (Project, error) {
	var p Project
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE projects
			SET name = COALESCE($3, name),
			    default_branch = COALESCE($4, default_branch),
			    repository_url = CASE WHEN source_type = 'git_url' THEN COALESCE($5, repository_url) ELSE NULL END,
			    encrypted_credential = CASE WHEN $6 THEN NULL WHEN $7::bytea IS NOT NULL THEN $7 ELSE encrypted_credential END,
			    credential_nonce = CASE WHEN $6 THEN NULL WHEN $8::bytea IS NOT NULL THEN $8 ELSE credential_nonce END,
			    credential_key_version = CASE WHEN $6 THEN NULL WHEN $9::int IS NOT NULL THEN $9 ELSE credential_key_version END,
			    updated_at = NOW()
			WHERE organization_id = $1 AND id = $2 AND deleted_at IS NULL
			RETURNING id, organization_id, name, slug, source_type, repository_url, default_branch, (encrypted_credential IS NOT NULL), created_at, updated_at
		`, orgID, projectID, name, defaultBranch, repoURL, clearToken, encCred, nonce, keyVer).
			Scan(&p.ID, &p.OrganizationID, &p.Name, &p.Slug, &p.SourceType, &p.RepositoryURL, &p.DefaultBranch, &p.HasRepositoryToken, &p.CreatedAt, &p.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

func (s *PGStore) SoftDeleteProject(ctx context.Context, orgID, projectID uuid.UUID) error {
	return db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE projects
			SET deleted_at = NOW(), encrypted_credential = NULL, credential_nonce = NULL, credential_key_version = NULL, updated_at = NOW()
			WHERE organization_id = $1 AND id = $2 AND deleted_at IS NULL
		`, orgID, projectID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		_, err = tx.Exec(ctx, `
			UPDATE scans SET status = 'canceled', cancel_requested_at = NOW(), completed_at = NOW()
			WHERE organization_id = $1 AND project_id = $2 AND status IN ('queued', 'running')
		`, orgID, projectID)
		return err
	})
}

func (s *PGStore) CreateScan(ctx context.Context, sc Scan, maxOrgActive int) (Scan, error) {
	var out Scan
	err := db.WithTenantTx(ctx, s.pool, sc.OrganizationID, func(tx pgx.Tx) error {
		// Serialize concurrent scan creation per organization to prevent bypassing maxOrgActive (GAP-M07).
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('scan_concurrency:' || $1::text))`, sc.OrganizationID.String()); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM projects WHERE organization_id = $1 AND id = $2 AND deleted_at IS NULL)`, sc.OrganizationID, sc.ProjectID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		var active int
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM scans WHERE organization_id = $1 AND status IN ('queued', 'running')`, sc.OrganizationID).Scan(&active); err != nil {
			return err
		}
		if active >= maxOrgActive {
			return ErrConcurrencyLimit
		}
		id := sc.ID
		if id == uuid.Nil {
			id = uuid.New()
		}
		scanMode := sc.ScanMode
		if scanMode == "" {
			scanMode = "source"
		}
		return tx.QueryRow(ctx, `
			INSERT INTO scans (id, organization_id, project_id, triggered_by, trigger_type, scan_mode, dast_target_id, status, branch, archive_storage_key, archive_sha256, archive_size_bytes)
			VALUES ($1, $2, $3, $4, $5, $6, $7, 'queued', $8, $9, $10, $11)
			RETURNING id, organization_id, project_id, trigger_type, scan_mode, dast_target_id, status, branch, commit_sha, advisory_dataset_version,
			          findings_total_count, findings_new_count, findings_resolved_count, created_at, started_at, completed_at
		`, id, sc.OrganizationID, sc.ProjectID, sc.TriggeredBy, sc.TriggerType, scanMode, sc.DASTTargetID, sc.Branch, sc.ArchiveStorageKey, sc.ArchiveSHA256, sc.ArchiveSizeBytes).
			Scan(&out.ID, &out.OrganizationID, &out.ProjectID, &out.TriggerType, &out.ScanMode, &out.DASTTargetID, &out.Status, &out.Branch, &out.CommitSHA, &out.AdvisoryDatasetVersion,
				&out.FindingsTotalCount, &out.FindingsNewCount, &out.FindingsResolvedCount, &out.CreatedAt, &out.StartedAt, &out.CompletedAt)
	})
	return out, err
}

func (s *PGStore) ListScans(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, status string, page, perPage int) ([]Scan, int, error) {
	var out []Scan
	var total int
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		offset := (page - 1) * perPage
		rows, err := tx.Query(ctx, `
			SELECT s.id, s.organization_id, s.project_id, p.name, s.trigger_type, s.scan_mode, s.dast_target_id, s.status, s.branch, s.commit_sha,
			       s.advisory_dataset_version, s.error_code, s.error_message,
			       s.findings_total_count, s.findings_new_count, s.findings_resolved_count,
			       s.created_at, s.started_at, s.completed_at, COUNT(*) OVER() AS total_cnt
			FROM scans s
			JOIN projects p ON p.organization_id = s.organization_id AND p.id = s.project_id AND p.deleted_at IS NULL
			WHERE s.organization_id = $1
			  AND ($2::uuid IS NULL OR s.project_id = $2)
			  AND ($3 = '' OR s.status = $3)
			ORDER BY s.created_at DESC
			LIMIT $4 OFFSET $5
		`, orgID, projectID, status, perPage, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sc Scan
			if err := rows.Scan(&sc.ID, &sc.OrganizationID, &sc.ProjectID, &sc.ProjectName, &sc.TriggerType, &sc.ScanMode, &sc.DASTTargetID, &sc.Status,
				&sc.Branch, &sc.CommitSHA, &sc.AdvisoryDatasetVersion, &sc.ErrorCode, &sc.ErrorMessage,
				&sc.FindingsTotalCount, &sc.FindingsNewCount, &sc.FindingsResolvedCount,
				&sc.CreatedAt, &sc.StartedAt, &sc.CompletedAt, &total); err != nil {
				return err
			}
			out = append(out, sc)
		}
		return rows.Err()
	})
	return out, total, err
}

func (s *PGStore) GetScan(ctx context.Context, orgID, scanID uuid.UUID) (Scan, error) {
	var sc Scan
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT s.id, s.organization_id, s.project_id, p.name, s.trigger_type, s.scan_mode, s.dast_target_id, s.status, s.branch, s.commit_sha,
			       s.advisory_dataset_version, s.archive_storage_key, s.archive_sha256, s.error_code, s.error_message,
			       s.findings_total_count, s.findings_new_count, s.findings_resolved_count,
			       s.created_at, s.started_at, s.completed_at
			FROM scans s
			JOIN projects p ON p.organization_id = s.organization_id AND p.id = s.project_id AND p.deleted_at IS NULL
			WHERE s.organization_id = $1 AND s.id = $2
		`, orgID, scanID).Scan(&sc.ID, &sc.OrganizationID, &sc.ProjectID, &sc.ProjectName, &sc.TriggerType, &sc.ScanMode, &sc.DASTTargetID, &sc.Status,
			&sc.Branch, &sc.CommitSHA, &sc.AdvisoryDatasetVersion, &sc.ArchiveStorageKey, &sc.ArchiveSHA256, &sc.ErrorCode, &sc.ErrorMessage,
			&sc.FindingsTotalCount, &sc.FindingsNewCount, &sc.FindingsResolvedCount, &sc.CreatedAt, &sc.StartedAt, &sc.CompletedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return sc, ErrNotFound
	}
	return sc, err
}

func (s *PGStore) CancelScan(ctx context.Context, orgID, scanID uuid.UUID) (Scan, error) {
	var sc Scan
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		var curStatus string
		err := tx.QueryRow(ctx, `SELECT status FROM scans WHERE organization_id = $1 AND id = $2 FOR UPDATE`, orgID, scanID).Scan(&curStatus)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if curStatus == "queued" {
			return tx.QueryRow(ctx, `
				UPDATE scans SET status = 'canceled', cancel_requested_at = NOW(), completed_at = NOW()
				WHERE organization_id = $1 AND id = $2
				RETURNING id, organization_id, project_id, trigger_type, scan_mode, dast_target_id, status, branch, commit_sha, advisory_dataset_version,
				          findings_total_count, findings_new_count, findings_resolved_count, created_at, started_at, completed_at
			`, orgID, scanID).Scan(&sc.ID, &sc.OrganizationID, &sc.ProjectID, &sc.TriggerType, &sc.ScanMode, &sc.DASTTargetID, &sc.Status, &sc.Branch, &sc.CommitSHA,
				&sc.AdvisoryDatasetVersion, &sc.FindingsTotalCount, &sc.FindingsNewCount, &sc.FindingsResolvedCount,
				&sc.CreatedAt, &sc.StartedAt, &sc.CompletedAt)
		}
		if curStatus == "running" {
			return tx.QueryRow(ctx, `
				UPDATE scans SET cancel_requested_at = COALESCE(cancel_requested_at, NOW())
				WHERE organization_id = $1 AND id = $2
				RETURNING id, organization_id, project_id, trigger_type, scan_mode, dast_target_id, status, branch, commit_sha, advisory_dataset_version,
				          findings_total_count, findings_new_count, findings_resolved_count, created_at, started_at, completed_at
			`, orgID, scanID).Scan(&sc.ID, &sc.OrganizationID, &sc.ProjectID, &sc.TriggerType, &sc.ScanMode, &sc.DASTTargetID, &sc.Status, &sc.Branch, &sc.CommitSHA,
				&sc.AdvisoryDatasetVersion, &sc.FindingsTotalCount, &sc.FindingsNewCount, &sc.FindingsResolvedCount,
				&sc.CreatedAt, &sc.StartedAt, &sc.CompletedAt)
		}
		return ErrConflict
	})
	return sc, err
}

func (s *PGStore) ListScanFindings(ctx context.Context, orgID, scanID uuid.UUID, disposition, severity, findingType string, page, perPage int) ([]Finding, int, error) {
	var out []Finding
	var total int
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		offset := (page - 1) * perPage
		rows, err := tx.Query(ctx, `
			SELECT f.id, f.organization_id, f.project_id, f.finding_type, f.severity, f.status, f.status_reason,
			       f.rule_id, f.title, f.file_path, f.line_start, f.line_end, f.metadata, f.assigned_to,
			       f.first_seen_at, f.last_seen_at, f.resolved_at, sf.disposition, COUNT(*) OVER() AS total_cnt
			FROM scan_findings sf
			JOIN findings f ON f.organization_id = sf.organization_id AND f.id = sf.finding_id
			WHERE sf.organization_id = $1 AND sf.scan_id = $2
			  AND ($3 = '' OR sf.disposition = $3)
			  AND ($4 = '' OR f.severity = $4)
			  AND ($5 = '' OR f.finding_type = $5)
			ORDER BY f.last_seen_at DESC
			LIMIT $6 OFFSET $7
		`, orgID, scanID, disposition, severity, findingType, perPage, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f Finding
			var ft, sev string
			var metaRaw []byte
			if err := rows.Scan(&f.ID, &f.OrganizationID, &f.ProjectID, &ft, &sev, &f.Status, &f.StatusReason,
				&f.RuleID, &f.Title, &f.FilePath, &f.LineStart, &f.LineEnd, &metaRaw, &f.AssignedTo,
				&f.FirstSeenAt, &f.LastSeenAt, &f.ResolvedAt, &f.Disposition, &total); err != nil {
				return err
			}
			f.FindingType = scanner.FindingType(ft)
			f.Severity = scanner.Severity(sev)
			_ = json.Unmarshal(metaRaw, &f.Metadata)
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, total, err
}

func (s *PGStore) ClaimNextScan(ctx context.Context, workerID string, maxOrgRunning int) (*ClaimedScan, error) {
	var c ClaimedScan
	err := s.pool.QueryRow(ctx, `SELECT scan_id, organization_id, project_id FROM public.claim_next_scan($1, $2)`, workerID, maxOrgRunning).
		Scan(&c.ScanID, &c.OrganizationID, &c.ProjectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *PGStore) StartScanExecution(ctx context.Context, orgID, scanID uuid.UUID, workerID string) (bool, error) {
	var started bool
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			UPDATE scans
			SET status = 'running',
			    worker_id = $3,
			    attempt_count = attempt_count + 1,
			    started_at = COALESCE(started_at, NOW()),
			    lease_expires_at = NOW() + INTERVAL '2 minutes'
			WHERE organization_id = $1
			  AND id = $2
			  AND status = 'queued'
			  AND cancel_requested_at IS NULL
			RETURNING id
		`, orgID, scanID, workerID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			started = false
			return nil
		}
		if err != nil {
			return err
		}
		started = true
		return nil
	})
	return started, err
}

func (s *PGStore) FailExhaustedScans(ctx context.Context) (int, error) {
	rows, err := s.pool.Query(ctx, `SELECT scan_id FROM public.fail_exhausted_scans()`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	cnt := 0
	for rows.Next() {
		cnt++
	}
	return cnt, rows.Err()
}

func (s *PGStore) RenewScanLease(ctx context.Context, orgID, scanID uuid.UUID) (bool, error) {
	var cancelAt *time.Time
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE scans SET lease_expires_at = NOW() + INTERVAL '2 minutes'
			WHERE organization_id = $1 AND id = $2 AND status = 'running'
			RETURNING cancel_requested_at
		`, orgID, scanID).Scan(&cancelAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotFound
	}
	return cancelAt != nil, err
}

func (s *PGStore) MarkScanCanceled(ctx context.Context, orgID, scanID uuid.UUID) error {
	return db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE scans SET status = 'canceled', completed_at = NOW() WHERE organization_id = $1 AND id = $2`, orgID, scanID)
		return err
	})
}

func (s *PGStore) MarkScanFailed(ctx context.Context, orgID, scanID uuid.UUID, code, message string, retry bool, nextRunAt time.Time) error {
	return db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		if retry {
			_, err := tx.Exec(ctx, `
				UPDATE scans
				SET status = CASE WHEN attempt_count < max_attempts THEN 'queued' ELSE 'failed' END,
				    next_run_at = $5,
				    completed_at = CASE WHEN attempt_count < max_attempts THEN NULL ELSE NOW() END,
				    error_code = $3, error_message = $4
				WHERE organization_id = $1 AND id = $2
			`, orgID, scanID, code, message, nextRunAt)
			return err
		}
		_, err := tx.Exec(ctx, `
			UPDATE scans SET status = 'failed', completed_at = NOW(), error_code = $3, error_message = $4
			WHERE organization_id = $1 AND id = $2
		`, orgID, scanID, code, message)
		return err
	})
}

func (s *PGStore) ClearScanArchiveKey(ctx context.Context, orgID, scanID uuid.UUID) error {
	return db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE scans SET archive_storage_key = NULL WHERE organization_id = $1 AND id = $2`, orgID, scanID)
		return err
	})
}

func (s *PGStore) ReconcileScanResults(ctx context.Context, orgID, projectID, scanID uuid.UUID, commitSHA string, datasetVer int64, emitted []scanner.RawFinding, executedTypes []scanner.FindingType) (int, int, int, error) {
	var newCnt, resolvedCnt int
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		seenIDs := make([]uuid.UUID, 0, len(emitted))
		for _, rf := range emitted {
			metaBytes, _ := json.Marshal(rf.Metadata)
			var findingID uuid.UUID
			var existingStatus string
			err := tx.QueryRow(ctx, `
				SELECT id, status FROM findings
				WHERE organization_id = $1 AND project_id = $2 AND fingerprint = $3 FOR UPDATE
			`, orgID, projectID, rf.Fingerprint).Scan(&findingID, &existingStatus)

			if errors.Is(err, pgx.ErrNoRows) {
				err = tx.QueryRow(ctx, `
					INSERT INTO findings (organization_id, project_id, first_seen_scan_id, last_seen_scan_id, fingerprint,
					                      finding_type, severity, status, rule_id, title, description, file_path, line_start, line_end, metadata)
					VALUES ($1, $2, $3, $3, $4, $5, $6, 'open', $7, $8, $9, $10, $11, $12, $13)
					RETURNING id
				`, orgID, projectID, scanID, rf.Fingerprint, string(rf.FindingType), string(rf.Severity),
					rf.RuleID, rf.Title, rf.Description, rf.FilePath, rf.LineStart, rf.LineEnd, metaBytes).Scan(&findingID)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `
					INSERT INTO scan_findings (organization_id, scan_id, finding_id, disposition, line_start, line_end)
					VALUES ($1, $2, $3, 'new', $4, $5)
				`, orgID, scanID, findingID, rf.LineStart, rf.LineEnd); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `
					INSERT INTO finding_events (organization_id, finding_id, scan_id, event_type, payload)
					VALUES ($1, $2, $3, 'created', '{}'::jsonb)
				`, orgID, findingID, scanID); err != nil {
					return err
				}
				newCnt++
			} else if err != nil {
				return err
			} else {
				disp := "existing"
				if existingStatus == "resolved" {
					disp = "reopened"
					if _, err := tx.Exec(ctx, `
						UPDATE findings SET status = 'open', resolved_at = NULL, last_seen_at = NOW(), last_seen_scan_id = $2,
						       line_start = $3, line_end = $4, metadata = $5, updated_at = NOW()
						WHERE organization_id = $1 AND id = $6
					`, orgID, scanID, rf.LineStart, rf.LineEnd, metaBytes, findingID); err != nil {
						return err
					}
					if _, err := tx.Exec(ctx, `
						INSERT INTO finding_events (organization_id, finding_id, scan_id, event_type, payload)
						VALUES ($1, $2, $3, 'reopened', '{}'::jsonb)
					`, orgID, findingID, scanID); err != nil {
						return err
					}
				} else {
					if _, err := tx.Exec(ctx, `
						UPDATE findings SET last_seen_at = NOW(), last_seen_scan_id = $2, line_start = $3, line_end = $4, updated_at = NOW()
						WHERE organization_id = $1 AND id = $5
					`, orgID, scanID, rf.LineStart, rf.LineEnd, findingID); err != nil {
						return err
					}
				}
				if _, err := tx.Exec(ctx, `
					INSERT INTO scan_findings (organization_id, scan_id, finding_id, disposition, line_start, line_end)
					VALUES ($1, $2, $3, $4, $5, $6)
				`, orgID, scanID, findingID, disp, rf.LineStart, rf.LineEnd); err != nil {
					return err
				}
			}
			seenIDs = append(seenIDs, findingID)
		}

		// Auto-resolve previously active findings strictly within executed finding types
		if len(executedTypes) > 0 {
			typeStrs := make([]string, len(executedTypes))
			for i, ft := range executedTypes {
				typeStrs[i] = string(ft)
			}
			rows, err := tx.Query(ctx, `
				UPDATE findings
				SET status = 'resolved', resolved_at = NOW(), updated_at = NOW()
				WHERE organization_id = $1 AND project_id = $2
				  AND finding_type = ANY($4)
				  AND status IN ('open', 'in_progress')
				  AND NOT (id = ANY($3))
				RETURNING id
			`, orgID, projectID, seenIDs, typeStrs)
			if err != nil {
				return err
			}
			var resolvedIDs []uuid.UUID
			for rows.Next() {
				var id uuid.UUID
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return err
				}
				resolvedIDs = append(resolvedIDs, id)
			}
			rows.Close()
			resolvedCnt = len(resolvedIDs)
			for _, rid := range resolvedIDs {
				if _, err := tx.Exec(ctx, `
					INSERT INTO finding_events (organization_id, finding_id, scan_id, event_type, payload)
					VALUES ($1, $2, $3, 'auto_resolved', '{}'::jsonb)
				`, orgID, rid, scanID); err != nil {
					return err
				}
			}
		}

		_, err := tx.Exec(ctx, `
			UPDATE scans
			SET status = 'completed',
			    commit_sha = NULLIF($3, ''),
			    advisory_dataset_version = NULLIF($4, 0),
			    findings_total_count = $5,
			    findings_new_count = $6,
			    findings_resolved_count = $7,
			    completed_at = NOW()
			WHERE organization_id = $1 AND id = $2
		`, orgID, scanID, commitSHA, datasetVer, len(emitted), newCnt, resolvedCnt)
		return err
	})
	return len(emitted), newCnt, resolvedCnt, err
}

func (s *PGStore) ListFindings(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, findingType, severity, status, assignedTo, search, _ string, page, perPage int) ([]Finding, int, error) {
	var out []Finding
	var total int
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		offset := (page - 1) * perPage
		rows, err := tx.Query(ctx, `
			SELECT f.id, f.organization_id, f.project_id, p.name, f.finding_type, f.severity, f.status, f.status_reason,
			       f.rule_id, f.title, f.file_path, f.line_start, f.line_end, f.metadata, f.assigned_to,
			       f.first_seen_at, f.last_seen_at, f.resolved_at, COUNT(*) OVER() AS total_cnt
			FROM findings f
			JOIN projects p ON p.organization_id = f.organization_id AND p.id = f.project_id AND p.deleted_at IS NULL
			WHERE f.organization_id = $1
			  AND ($2::uuid IS NULL OR f.project_id = $2)
			  AND ($3 = '' OR f.finding_type = $3)
			  AND ($4 = '' OR f.severity = ANY(string_to_array($4, ',')))
			  AND ($5 = '' OR f.status = ANY(string_to_array($5, ',')))
			  AND ($6 = '' OR ($6 = 'unassigned' AND f.assigned_to IS NULL) OR f.assigned_to::text = $6)
			  AND ($7 = '' OR LOWER(f.title) LIKE '%' || LOWER($7) || '%' OR LOWER(f.file_path) LIKE '%' || LOWER($7) || '%' OR LOWER(f.rule_id) LIKE '%' || LOWER($7) || '%')
			ORDER BY f.last_seen_at DESC
			LIMIT $8 OFFSET $9
		`, orgID, projectID, findingType, severity, status, assignedTo, strings.TrimSpace(search), perPage, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f Finding
			var ft, sev string
			var metaRaw []byte
			if err := rows.Scan(&f.ID, &f.OrganizationID, &f.ProjectID, &f.ProjectName, &ft, &sev, &f.Status, &f.StatusReason,
				&f.RuleID, &f.Title, &f.FilePath, &f.LineStart, &f.LineEnd, &metaRaw, &f.AssignedTo,
				&f.FirstSeenAt, &f.LastSeenAt, &f.ResolvedAt, &total); err != nil {
				return err
			}
			f.FindingType = scanner.FindingType(ft)
			f.Severity = scanner.Severity(sev)
			_ = json.Unmarshal(metaRaw, &f.Metadata)
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, total, err
}

func (s *PGStore) GetFinding(ctx context.Context, orgID, findingID uuid.UUID) (Finding, error) {
	var f Finding
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		var ft, sev string
		var metaRaw []byte
		err := tx.QueryRow(ctx, `
			SELECT f.id, f.organization_id, f.project_id, p.name, f.first_seen_scan_id, f.last_seen_scan_id,
			       f.finding_type, f.severity, f.status, f.status_reason, f.rule_id, f.title, f.description,
			       f.file_path, f.line_start, f.line_end, f.metadata, f.assigned_to, f.first_seen_at, f.last_seen_at, f.resolved_at
			FROM findings f
			JOIN projects p ON p.organization_id = f.organization_id AND p.id = f.project_id AND p.deleted_at IS NULL
			WHERE f.organization_id = $1 AND f.id = $2
		`, orgID, findingID).Scan(&f.ID, &f.OrganizationID, &f.ProjectID, &f.ProjectName, &f.FirstSeenScanID, &f.LastSeenScanID,
			&ft, &sev, &f.Status, &f.StatusReason, &f.RuleID, &f.Title, &f.Description,
			&f.FilePath, &f.LineStart, &f.LineEnd, &metaRaw, &f.AssignedTo, &f.FirstSeenAt, &f.LastSeenAt, &f.ResolvedAt)
		if err != nil {
			return err
		}
		f.FindingType = scanner.FindingType(ft)
		f.Severity = scanner.Severity(sev)
		_ = json.Unmarshal(metaRaw, &f.Metadata)
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return f, ErrNotFound
	}
	return f, err
}

func (s *PGStore) UpdateFinding(ctx context.Context, orgID, findingID, actorID uuid.UUID, status *string, statusReason *string, assignedTo **uuid.UUID) (Finding, error) {
	var f Finding
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		var curStatus string
		if err := tx.QueryRow(ctx, `SELECT status FROM findings WHERE organization_id = $1 AND id = $2 FOR UPDATE`, orgID, findingID).Scan(&curStatus); err != nil {
			return err
		}
		if status != nil {
			if (*status == "false_positive" || *status == "ignored") && (statusReason == nil || strings.TrimSpace(*statusReason) == "") {
				return ErrValidation
			}
			if _, err := tx.Exec(ctx, `
				UPDATE findings
				SET status = $3, status_reason = $4,
				    resolved_at = CASE WHEN $3 = 'resolved' THEN NOW() ELSE NULL END,
				    updated_at = NOW()
				WHERE organization_id = $1 AND id = $2
			`, orgID, findingID, *status, statusReason); err != nil {
				return err
			}
			pBytes, _ := json.Marshal(map[string]any{"from_status": curStatus, "to_status": *status, "reason": statusReason})
			if _, err := tx.Exec(ctx, `
				INSERT INTO finding_events (organization_id, finding_id, actor_user_id, event_type, payload)
				VALUES ($1, $2, $3, 'status_changed', $4)
			`, orgID, findingID, actorID, pBytes); err != nil {
				return err
			}
		}
		if assignedTo != nil {
			if *assignedTo != nil {
				var ok bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization_memberships WHERE organization_id = $1 AND user_id = $2)`, orgID, **assignedTo).Scan(&ok); err != nil {
					return err
				}
				if !ok {
					return ErrValidation
				}
			}
			if _, err := tx.Exec(ctx, `UPDATE findings SET assigned_to = $3, updated_at = NOW() WHERE organization_id = $1 AND id = $2`, orgID, findingID, *assignedTo); err != nil {
				return err
			}
			pBytes, _ := json.Marshal(map[string]any{"assigned_to": *assignedTo})
			if _, err := tx.Exec(ctx, `
				INSERT INTO finding_events (organization_id, finding_id, actor_user_id, event_type, payload)
				VALUES ($1, $2, $3, 'assigned', $4)
			`, orgID, findingID, actorID, pBytes); err != nil {
				return err
			}
		}
		var ft, sev string
		var metaRaw []byte
		return tx.QueryRow(ctx, `
			SELECT id, organization_id, project_id, finding_type, severity, status, status_reason,
			       rule_id, title, description, file_path, line_start, line_end, metadata, assigned_to,
			       first_seen_at, last_seen_at, resolved_at
			FROM findings WHERE organization_id = $1 AND id = $2
		`, orgID, findingID).Scan(&f.ID, &f.OrganizationID, &f.ProjectID, &ft, &sev, &f.Status, &f.StatusReason,
			&f.RuleID, &f.Title, &f.Description, &f.FilePath, &f.LineStart, &f.LineEnd, &metaRaw, &f.AssignedTo,
			&f.FirstSeenAt, &f.LastSeenAt, &f.ResolvedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return f, ErrNotFound
	}
	return f, err
}

func (s *PGStore) AddFindingComment(ctx context.Context, orgID, findingID, actorID uuid.UUID, comment string) (FindingEvent, error) {
	var evt FindingEvent
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		pBytes, _ := json.Marshal(map[string]any{"comment": strings.TrimSpace(comment)})
		return tx.QueryRow(ctx, `
			INSERT INTO finding_events (organization_id, finding_id, actor_user_id, event_type, payload)
			VALUES ($1, $2, $3, 'comment_added', $4)
			RETURNING id, organization_id, finding_id, actor_user_id, scan_id, event_type, payload, created_at
		`, orgID, findingID, actorID, pBytes).Scan(&evt.ID, &evt.OrganizationID, &evt.FindingID, &evt.ActorUserID, &evt.ScanID, &evt.EventType, &pBytes, &evt.CreatedAt)
	})
	return evt, err
}

func (s *PGStore) ListFindingEvents(ctx context.Context, orgID, findingID uuid.UUID, page, perPage int) ([]FindingEvent, int, error) {
	var out []FindingEvent
	var total int
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		offset := (page - 1) * perPage
		rows, err := tx.Query(ctx, `
			SELECT e.id, e.organization_id, e.finding_id, e.actor_user_id, u.full_name, e.scan_id, e.event_type, e.payload, e.created_at, COUNT(*) OVER() AS total_cnt
			FROM finding_events e
			LEFT JOIN users u ON u.id = e.actor_user_id
			WHERE e.organization_id = $1 AND e.finding_id = $2
			ORDER BY e.created_at ASC
			LIMIT $3 OFFSET $4
		`, orgID, findingID, perPage, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var evt FindingEvent
			var pBytes []byte
			if err := rows.Scan(&evt.ID, &evt.OrganizationID, &evt.FindingID, &evt.ActorUserID, &evt.ActorName, &evt.ScanID, &evt.EventType, &pBytes, &evt.CreatedAt, &total); err != nil {
				return err
			}
			_ = json.Unmarshal(pBytes, &evt.Payload)
			out = append(out, evt)
		}
		return rows.Err()
	})
	return out, total, err
}

func (s *PGStore) GetDashboardSummary(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, days int) (DashboardSummary, error) {
	var sum DashboardSummary
	sum.Scope.OrganizationID = orgID
	sum.Scope.ProjectID = projectID
	sum.Scope.Days = days
	sum.RecentScans = []RecentScanSummary{}
	sum.TopAffectedProjects = []ProjectRiskSummary{}
	sum.Trend = []TrendPoint{}

	ds, err := s.GetDatasetState(ctx)
	if err == nil {
		sum.AdvisoryIntel = advisory.ComputeFreshness(ds, time.Now().UTC())
	}

	err = db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			SELECT
				COUNT(*),
				COUNT(*) FILTER (WHERE severity = 'critical'),
				COUNT(*) FILTER (WHERE severity = 'high'),
				COUNT(*) FILTER (WHERE severity = 'medium'),
				COUNT(*) FILTER (WHERE severity = 'low'),
				COUNT(*) FILTER (WHERE severity = 'info'),
				COUNT(*) FILTER (WHERE finding_type = 'dependency'),
				COUNT(*) FILTER (WHERE finding_type = 'secret'),
				COUNT(*) FILTER (WHERE finding_type = 'dast')
			FROM findings f
			JOIN projects p ON p.organization_id = f.organization_id AND p.id = f.project_id AND p.deleted_at IS NULL
			WHERE f.organization_id = $1
			  AND ($2::uuid IS NULL OR f.project_id = $2)
			  AND f.status IN ('open', 'in_progress')
		`, orgID, projectID).Scan(
			&sum.OpenFindingsTotal,
			&sum.OpenBySeverity.Critical, &sum.OpenBySeverity.High, &sum.OpenBySeverity.Medium, &sum.OpenBySeverity.Low, &sum.OpenBySeverity.Info,
			&sum.OpenByType.Dependency, &sum.OpenByType.Secret, &sum.OpenByType.DAST,
		); err != nil {
			return err
		}

		pRows, err := tx.Query(ctx, `
			SELECT p.id, p.name, p.default_branch,
			       COUNT(f.id) FILTER (WHERE f.severity = 'critical' AND f.status IN ('open', 'in_progress')) AS crit,
			       COUNT(f.id) FILTER (WHERE f.severity = 'high' AND f.status IN ('open', 'in_progress')) AS hi,
			       COUNT(f.id) FILTER (WHERE f.status IN ('open', 'in_progress')) AS open_tot
			FROM projects p
			LEFT JOIN findings f ON f.organization_id = p.organization_id AND f.project_id = p.id
			WHERE p.organization_id = $1 AND p.deleted_at IS NULL AND ($2::uuid IS NULL OR p.id = $2)
			GROUP BY p.id, p.name, p.default_branch
			ORDER BY crit DESC, hi DESC, open_tot DESC
			LIMIT 10
		`, orgID, projectID)
		if err != nil {
			return err
		}
		defer pRows.Close()
		for pRows.Next() {
			var pr ProjectRiskSummary
			if err := pRows.Scan(&pr.ProjectID, &pr.ProjectName, &pr.Branch, &pr.CriticalCount, &pr.HighCount, &pr.OpenTotal); err != nil {
				return err
			}
			sum.TopAffectedProjects = append(sum.TopAffectedProjects, pr)
		}
		if err := pRows.Err(); err != nil {
			return err
		}

		sRows, err := tx.Query(ctx, `
			SELECT s.id, s.project_id, p.name, s.status, s.findings_new_count, s.findings_resolved_count, s.completed_at
			FROM scans s
			JOIN projects p ON p.organization_id = s.organization_id AND p.id = s.project_id AND p.deleted_at IS NULL
			WHERE s.organization_id = $1 AND ($2::uuid IS NULL OR s.project_id = $2)
			ORDER BY s.created_at DESC
			LIMIT 5
		`, orgID, projectID)
		if err != nil {
			return err
		}
		defer sRows.Close()
		for sRows.Next() {
			var rs RecentScanSummary
			if err := sRows.Scan(&rs.ID, &rs.ProjectID, &rs.ProjectName, &rs.Status, &rs.FindingsNewCount, &rs.FindingsResolvedCount, &rs.CompletedAt); err != nil {
				return err
			}
			sum.RecentScans = append(sum.RecentScans, rs)
		}
		return sRows.Err()
	})
	if err != nil {
		return sum, err
	}
	today := time.Now().UTC().Format("2006-01-02")
	sum.Trend = []TrendPoint{{Date: today, OpenedCount: sum.OpenFindingsTotal, ResolvedCount: 0}}
	return sum, nil
}

func (s *PGStore) CreateGitHubInstallState(ctx context.Context, orgID, userID uuid.UUID, stateHash []byte, expiresAt time.Time) error {
	return db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO github_install_states (organization_id, user_id, state_hash, expires_at)
			VALUES ($1, $2, $3, $4)
		`, orgID, userID, stateHash, expiresAt)
		return err
	})
}

func (s *PGStore) ConsumeGitHubInstallState(ctx context.Context, orgID, userID uuid.UUID, stateHash []byte) error {
	return db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			UPDATE github_install_states
			SET consumed_at = NOW()
			WHERE organization_id = $1
			  AND user_id = $2
			  AND state_hash = $3
			  AND consumed_at IS NULL
			  AND expires_at > NOW()
			RETURNING id
		`, orgID, userID, stateHash).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrForbidden
		}
		return err
	})
}

func (s *PGStore) AssociateGitHubInstallation(ctx context.Context, inst GitHubInstallation, audit AuditEntry) (GitHubInstallation, error) {
	var out GitHubInstallation
	perms := inst.Permissions
	if perms == nil {
		perms = map[string]string{}
	}
	permsJSON, _ := json.Marshal(perms)

	err := db.WithTenantTx(ctx, s.pool, inst.OrganizationID, func(tx pgx.Tx) error {
		var rawPerms []byte
		err := tx.QueryRow(ctx, `
			SELECT id, organization_id, github_installation_id, account_id, account_login,
			       account_type, repository_selection, permissions_json, connected_by_user_id,
			       suspended_at, created_at, updated_at
			FROM github_installations
			WHERE organization_id = $1
			  AND github_installation_id = $2
			  AND uninstalled_at IS NULL
			FOR UPDATE
		`, inst.OrganizationID, inst.GitHubInstallationID).Scan(
			&out.ID, &out.OrganizationID, &out.GitHubInstallationID, &out.AccountID, &out.AccountLogin,
			&out.AccountType, &out.RepositorySelection, &rawPerms, &out.ConnectedByUserID,
			&out.SuspendedAt, &out.CreatedAt, &out.UpdatedAt,
		)
		if err == nil {
			err = tx.QueryRow(ctx, `
				UPDATE github_installations
				SET account_id = $3,
				    account_login = $4,
				    account_type = $5,
				    repository_selection = $6,
				    permissions_json = $7,
				    connected_by_user_id = $8,
				    suspended_at = $9,
				    updated_at = NOW()
				WHERE organization_id = $1 AND id = $2
				RETURNING id, organization_id, github_installation_id, account_id, account_login,
				          account_type, repository_selection, permissions_json, connected_by_user_id,
				          suspended_at, created_at, updated_at
			`, inst.OrganizationID, out.ID, inst.AccountID, inst.AccountLogin, inst.AccountType,
				inst.RepositorySelection, permsJSON, inst.ConnectedByUserID, inst.SuspendedAt).Scan(
				&out.ID, &out.OrganizationID, &out.GitHubInstallationID, &out.AccountID, &out.AccountLogin,
				&out.AccountType, &out.RepositorySelection, &rawPerms, &out.ConnectedByUserID,
				&out.SuspendedAt, &out.CreatedAt, &out.UpdatedAt,
			)
			if err != nil {
				return err
			}
		} else if errors.Is(err, pgx.ErrNoRows) {
			id := inst.ID
			if id == uuid.Nil {
				id = uuid.New()
			}
			err = tx.QueryRow(ctx, `
				INSERT INTO github_installations (
					id, organization_id, github_installation_id, account_id, account_login,
					account_type, repository_selection, permissions_json, connected_by_user_id, suspended_at
				)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
				RETURNING id, organization_id, github_installation_id, account_id, account_login,
				          account_type, repository_selection, permissions_json, connected_by_user_id,
				          suspended_at, created_at, updated_at
			`, id, inst.OrganizationID, inst.GitHubInstallationID, inst.AccountID, inst.AccountLogin,
				inst.AccountType, inst.RepositorySelection, permsJSON, inst.ConnectedByUserID, inst.SuspendedAt).Scan(
				&out.ID, &out.OrganizationID, &out.GitHubInstallationID, &out.AccountID, &out.AccountLogin,
				&out.AccountType, &out.RepositorySelection, &rawPerms, &out.ConnectedByUserID,
				&out.SuspendedAt, &out.CreatedAt, &out.UpdatedAt,
			)
			if err != nil {
				if isUniqueViolation(err) {
					return ErrConflict
				}
				return err
			}
		} else {
			return err
		}
		out.Permissions = map[string]string{}
		_ = json.Unmarshal(rawPerms, &out.Permissions)

		if audit.Action != "" {
			if audit.ResourceID == nil {
				idCopy := out.ID
				audit.ResourceID = &idCopy
			}
			metaBytes, _ := json.Marshal(audit.Metadata)
			if _, aerr := tx.Exec(ctx, `
				INSERT INTO audit_logs (organization_id, actor_user_id, action, resource_type, resource_id, ip_address, user_agent, metadata)
				VALUES ($1, $2, $3, $4, $5, NULLIF($6,'')::inet, NULLIF($7,''), $8)
			`, inst.OrganizationID, audit.ActorUserID, audit.Action, audit.ResourceType, audit.ResourceID, audit.IPAddress, audit.UserAgent, metaBytes); aerr != nil {
				return aerr
			}
		}
		return nil
	})
	return out, err
}

func (s *PGStore) ListGitHubInstallations(ctx context.Context, orgID uuid.UUID, page, perPage int) ([]GitHubInstallation, int, error) {
	var out []GitHubInstallation
	var total int
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		offset := (page - 1) * perPage
		rows, err := tx.Query(ctx, `
			SELECT id, organization_id, github_installation_id, account_id, account_login,
			       account_type, repository_selection, permissions_json, connected_by_user_id,
			       suspended_at, created_at, updated_at, COUNT(*) OVER() AS total_cnt
			FROM github_installations
			WHERE organization_id = $1 AND uninstalled_at IS NULL
			ORDER BY created_at DESC
			LIMIT $2 OFFSET $3
		`, orgID, perPage, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var inst GitHubInstallation
			var rawPerms []byte
			if err := rows.Scan(
				&inst.ID, &inst.OrganizationID, &inst.GitHubInstallationID, &inst.AccountID, &inst.AccountLogin,
				&inst.AccountType, &inst.RepositorySelection, &rawPerms, &inst.ConnectedByUserID,
				&inst.SuspendedAt, &inst.CreatedAt, &inst.UpdatedAt, &total,
			); err != nil {
				return err
			}
			inst.Permissions = map[string]string{}
			_ = json.Unmarshal(rawPerms, &inst.Permissions)
			out = append(out, inst)
		}
		return rows.Err()
	})
	return out, total, err
}

func (s *PGStore) GetGitHubInstallation(ctx context.Context, orgID, installationID uuid.UUID) (GitHubInstallation, error) {
	var out GitHubInstallation
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		var rawPerms []byte
		err := tx.QueryRow(ctx, `
			SELECT id, organization_id, github_installation_id, account_id, account_login,
			       account_type, repository_selection, permissions_json, connected_by_user_id,
			       suspended_at, created_at, updated_at
			FROM github_installations
			WHERE organization_id = $1 AND id = $2 AND uninstalled_at IS NULL
		`, orgID, installationID).Scan(
			&out.ID, &out.OrganizationID, &out.GitHubInstallationID, &out.AccountID, &out.AccountLogin,
			&out.AccountType, &out.RepositorySelection, &rawPerms, &out.ConnectedByUserID,
			&out.SuspendedAt, &out.CreatedAt, &out.UpdatedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		out.Permissions = map[string]string{}
		_ = json.Unmarshal(rawPerms, &out.Permissions)
		return nil
	})
	return out, err
}

func (s *PGStore) DeactivateGitHubInstallation(ctx context.Context, orgID, installationID uuid.UUID, audit AuditEntry) error {
	return db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		res, err := tx.Exec(ctx, `
			UPDATE github_installations
			SET uninstalled_at = NOW(), updated_at = NOW()
			WHERE organization_id = $1 AND id = $2 AND uninstalled_at IS NULL
		`, orgID, installationID)
		if err != nil {
			return err
		}
		if res.RowsAffected() == 0 {
			return ErrNotFound
		}
		if audit.Action != "" {
			if audit.ResourceID == nil {
				idCopy := installationID
				audit.ResourceID = &idCopy
			}
			metaBytes, _ := json.Marshal(audit.Metadata)
			if _, aerr := tx.Exec(ctx, `
				INSERT INTO audit_logs (organization_id, actor_user_id, action, resource_type, resource_id, ip_address, user_agent, metadata)
				VALUES ($1, $2, $3, $4, $5, NULLIF($6,'')::inet, NULLIF($7,''), $8)
			`, orgID, audit.ActorUserID, audit.Action, audit.ResourceType, audit.ResourceID, audit.IPAddress, audit.UserAgent, metaBytes); aerr != nil {
				return aerr
			}
		}
		return nil
	})
}

func (s *PGStore) RecordAudit(ctx context.Context, entry AuditEntry) error {
	metaBytes, _ := json.Marshal(entry.Metadata)
	if entry.OrganizationID != nil {
		return db.WithTenantTx(ctx, s.pool, *entry.OrganizationID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `
				INSERT INTO audit_logs (organization_id, actor_user_id, action, resource_type, resource_id, ip_address, user_agent, metadata)
				VALUES ($1, $2, $3, $4, $5, NULLIF($6,'')::inet, NULLIF($7,''), $8)
			`, entry.OrganizationID, entry.ActorUserID, entry.Action, entry.ResourceType, entry.ResourceID, entry.IPAddress, entry.UserAgent, metaBytes)
			return err
		})
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO audit_logs (organization_id, actor_user_id, action, resource_type, resource_id, ip_address, user_agent, metadata)
		VALUES (NULL, $1, $2, $3, $4, NULLIF($5,'')::inet, NULLIF($6,''), $7)
	`, entry.ActorUserID, entry.Action, entry.ResourceType, entry.ResourceID, entry.IPAddress, entry.UserAgent, metaBytes)
	return err
}

func (s *PGStore) PurgeRetention(ctx context.Context, softDeleteGrace, tokenRetention, scanRetention, auditRetention time.Duration) error {
	now := time.Now().UTC()
	_, err := s.pool.Exec(ctx, `SELECT public.purge_retention_data($1, $2, $3, $4)`,
		now.Add(-softDeleteGrace),
		now.Add(-tokenRetention),
		now.Add(-scanRetention),
		now.Add(-auditRetention),
	)
	return err
}

func (s *PGStore) CreateDASTTarget(ctx context.Context, t DASTTarget) (DASTTarget, error) {
	var out DASTTarget
	id := t.ID
	if id == uuid.Nil {
		id = uuid.New()
	}
	status := t.Status
	if status == "" {
		status = "pending"
	}
	err := db.WithTenantTx(ctx, s.pool, t.OrganizationID, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM projects WHERE organization_id = $1 AND id = $2 AND deleted_at IS NULL)`, t.OrganizationID, t.ProjectID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		return tx.QueryRow(ctx, `
			INSERT INTO dast_targets (id, organization_id, project_id, origin, hostname, verification_method, verification_token, status, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			RETURNING id, organization_id, project_id, origin, hostname, verification_method, verification_token, status,
			          verified_at, expires_at, last_verified_at, created_by, created_at, updated_at
		`, id, t.OrganizationID, t.ProjectID, t.Origin, t.Hostname, t.VerificationMethod, t.VerificationToken, status, t.CreatedBy).
			Scan(&out.ID, &out.OrganizationID, &out.ProjectID, &out.Origin, &out.Hostname, &out.VerificationMethod,
				&out.VerificationToken, &out.Status, &out.VerifiedAt, &out.ExpiresAt, &out.LastVerifiedAt,
				&out.CreatedBy, &out.CreatedAt, &out.UpdatedAt)
	})
	if isUniqueViolation(err) {
		return out, ErrConflict
	}
	return out, err
}

func (s *PGStore) ListDASTTargets(ctx context.Context, orgID, projectID uuid.UUID) ([]DASTTarget, error) {
	var out []DASTTarget
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT t.id, t.organization_id, t.project_id, t.origin, t.hostname, t.verification_method, t.verification_token,
			       t.status, t.verified_at, t.expires_at, t.last_verified_at, t.created_by, t.created_at, t.updated_at
			FROM dast_targets t
			JOIN projects p ON p.organization_id = t.organization_id AND p.id = t.project_id AND p.deleted_at IS NULL
			WHERE t.organization_id = $1 AND t.project_id = $2
			ORDER BY t.created_at DESC
		`, orgID, projectID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var dt DASTTarget
			if err := rows.Scan(&dt.ID, &dt.OrganizationID, &dt.ProjectID, &dt.Origin, &dt.Hostname, &dt.VerificationMethod,
				&dt.VerificationToken, &dt.Status, &dt.VerifiedAt, &dt.ExpiresAt, &dt.LastVerifiedAt,
				&dt.CreatedBy, &dt.CreatedAt, &dt.UpdatedAt); err != nil {
				return err
			}
			out = append(out, dt)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PGStore) GetDASTTarget(ctx context.Context, orgID, targetID uuid.UUID) (DASTTarget, error) {
	var dt DASTTarget
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT t.id, t.organization_id, t.project_id, t.origin, t.hostname, t.verification_method, t.verification_token,
			       t.status, t.verified_at, t.expires_at, t.last_verified_at, t.created_by, t.created_at, t.updated_at
			FROM dast_targets t
			JOIN projects p ON p.organization_id = t.organization_id AND p.id = t.project_id AND p.deleted_at IS NULL
			WHERE t.organization_id = $1 AND t.id = $2
		`, orgID, targetID).Scan(&dt.ID, &dt.OrganizationID, &dt.ProjectID, &dt.Origin, &dt.Hostname, &dt.VerificationMethod,
			&dt.VerificationToken, &dt.Status, &dt.VerifiedAt, &dt.ExpiresAt, &dt.LastVerifiedAt,
			&dt.CreatedBy, &dt.CreatedAt, &dt.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return dt, ErrNotFound
	}
	return dt, err
}

func (s *PGStore) MarkDASTTargetVerified(ctx context.Context, orgID, targetID uuid.UUID, verifiedAt, expiresAt time.Time) (DASTTarget, error) {
	var dt DASTTarget
	err := db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE dast_targets
			SET status = 'verified',
			    verified_at = COALESCE(verified_at, $3),
			    last_verified_at = $3,
			    expires_at = $4,
			    updated_at = NOW()
			WHERE organization_id = $1 AND id = $2
			RETURNING id, organization_id, project_id, origin, hostname, verification_method, verification_token,
			          status, verified_at, expires_at, last_verified_at, created_by, created_at, updated_at
		`, orgID, targetID, verifiedAt, expiresAt).Scan(&dt.ID, &dt.OrganizationID, &dt.ProjectID, &dt.Origin, &dt.Hostname, &dt.VerificationMethod,
			&dt.VerificationToken, &dt.Status, &dt.VerifiedAt, &dt.ExpiresAt, &dt.LastVerifiedAt,
			&dt.CreatedBy, &dt.CreatedAt, &dt.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return dt, ErrNotFound
	}
	return dt, err
}

func (s *PGStore) DeleteDASTTarget(ctx context.Context, orgID, targetID uuid.UUID) error {
	return db.WithTenantTx(ctx, s.pool, orgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM dast_targets WHERE organization_id = $1 AND id = $2`, orgID, targetID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}
