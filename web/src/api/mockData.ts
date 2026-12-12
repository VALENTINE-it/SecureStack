import type {
  AdvisorySyncRun,
  DashboardSummary,
  Finding,
  FindingEvent,
  Invitation,
  Member,
  OrganizationSummary,
  Project,
  Role,
  Scan,
  User,
} from '../types/api';

export const DEMO_ORG_ID = '11111111-1111-1111-1111-111111111111';
export const DEMO_USER_ID = '550e8400-e29b-41d4-a716-446655440001';

export interface MockState {
  user: User;
  organizations: OrganizationSummary[];
  projects: Project[];
  scans: Scan[];
  findings: Finding[];
  findingEvents: Record<string, FindingEvent[]>;
  members: Member[];
  invitations: Invitation[];
  syncRuns: AdvisorySyncRun[];
}

function isoMinutesAgo(mins: number): string {
  return new Date(Date.now() - mins * 60_000).toISOString();
}

function isoDaysAgo(days: number): string {
  const d = new Date(Date.now() - days * 86_400_000);
  return d.toISOString().slice(0, 10);
}

export function createInitialMockState(): MockState {
  const projects: Project[] = [
    {
      id: '33333333-3333-3333-3333-333333333301',
      organization_id: DEMO_ORG_ID,
      name: 'api-gateway',
      slug: 'api-gateway',
      source_type: 'git_url',
      repository_url: 'https://github.com/acme-labs/api-gateway.git',
      default_branch: 'main',
      has_repository_token: true,
      open_findings_summary: { critical: 3, high: 4, medium: 5, low: 0, info: 0 },
      last_scan_at: isoMinutesAgo(8),
      created_at: isoMinutesAgo(60 * 24 * 18),
      updated_at: isoMinutesAgo(8),
    },
    {
      id: '33333333-3333-3333-3333-333333333302',
      organization_id: DEMO_ORG_ID,
      name: 'customer-portal',
      slug: 'customer-portal',
      source_type: 'git_url',
      repository_url: 'https://github.com/acme-labs/customer-portal.git',
      default_branch: 'production',
      has_repository_token: true,
      open_findings_summary: { critical: 1, high: 4, medium: 4, low: 0, info: 0 },
      last_scan_at: isoMinutesAgo(120),
      created_at: isoMinutesAgo(60 * 24 * 15),
      updated_at: isoMinutesAgo(120),
    },
    {
      id: '33333333-3333-3333-3333-333333333303',
      organization_id: DEMO_ORG_ID,
      name: 'billing-service',
      slug: 'billing-service',
      source_type: 'git_url',
      repository_url: 'https://github.com/acme-labs/billing-service.git',
      default_branch: 'main',
      has_repository_token: false,
      open_findings_summary: { critical: 0, high: 2, medium: 3, low: 0, info: 0 },
      last_scan_at: isoMinutesAgo(300),
      created_at: isoMinutesAgo(60 * 24 * 12),
      updated_at: isoMinutesAgo(300),
    },
    {
      id: '33333333-3333-3333-3333-333333333304',
      organization_id: DEMO_ORG_ID,
      name: 'infra-modules',
      slug: 'infra-modules',
      source_type: 'archive_upload',
      repository_url: null,
      default_branch: 'release',
      has_repository_token: false,
      open_findings_summary: { critical: 0, high: 1, medium: 1, low: 0, info: 0 },
      last_scan_at: isoMinutesAgo(60 * 26),
      created_at: isoMinutesAgo(60 * 24 * 9),
      updated_at: isoMinutesAgo(60 * 26),
    },
  ];

  const scans: Scan[] = [
    {
      id: '44444444-4444-4444-4444-444444444401',
      organization_id: DEMO_ORG_ID,
      project_id: projects[0].id,
      project_name: 'api-gateway',
      trigger_type: 'manual',
      status: 'running',
      branch: 'main',
      commit_sha: 'a8d41f92c1b0e7a2',
      advisory_dataset_version: 12,
      findings_total_count: 12,
      findings_new_count: 2,
      findings_resolved_count: 1,
      created_at: isoMinutesAgo(3),
      started_at: isoMinutesAgo(2),
      completed_at: null,
    },
    {
      id: '44444444-4444-4444-4444-444444444402',
      organization_id: DEMO_ORG_ID,
      project_id: projects[1].id,
      project_name: 'customer-portal',
      trigger_type: 'manual',
      status: 'queued',
      branch: 'production',
      commit_sha: null,
      advisory_dataset_version: null,
      findings_total_count: 0,
      findings_new_count: 0,
      findings_resolved_count: 0,
      created_at: isoMinutesAgo(1),
      started_at: null,
      completed_at: null,
    },
    {
      id: '44444444-4444-4444-4444-444444444403',
      organization_id: DEMO_ORG_ID,
      project_id: projects[0].id,
      project_name: 'api-gateway',
      trigger_type: 'manual',
      status: 'completed',
      branch: 'main',
      commit_sha: '9c12b4a77f013de0',
      advisory_dataset_version: 12,
      findings_total_count: 12,
      findings_new_count: 2,
      findings_resolved_count: 1,
      created_at: isoMinutesAgo(10),
      started_at: isoMinutesAgo(9),
      completed_at: isoMinutesAgo(8),
    },
    {
      id: '44444444-4444-4444-4444-444444444404',
      organization_id: DEMO_ORG_ID,
      project_id: projects[2].id,
      project_name: 'billing-service',
      trigger_type: 'manual',
      status: 'completed',
      branch: 'main',
      commit_sha: '4d91a0e323bd8911',
      advisory_dataset_version: 12,
      findings_total_count: 5,
      findings_new_count: 0,
      findings_resolved_count: 2,
      created_at: isoMinutesAgo(305),
      started_at: isoMinutesAgo(303),
      completed_at: isoMinutesAgo(300),
    },
    {
      id: '44444444-4444-4444-4444-444444444405',
      organization_id: DEMO_ORG_ID,
      project_id: projects[3].id,
      project_name: 'infra-modules',
      trigger_type: 'archive_upload',
      status: 'completed',
      branch: null,
      commit_sha: null,
      advisory_dataset_version: 11,
      findings_total_count: 2,
      findings_new_count: 1,
      findings_resolved_count: 0,
      created_at: isoMinutesAgo(60 * 26 + 3),
      started_at: isoMinutesAgo(60 * 26 + 2),
      completed_at: isoMinutesAgo(60 * 26),
    },
  ];

  const findings: Finding[] = [
    {
      id: '66666666-6666-6666-6666-666666666601',
      organization_id: DEMO_ORG_ID,
      project_id: projects[0].id,
      project_name: 'api-gateway',
      first_seen_scan_id: scans[2].id,
      last_seen_scan_id: scans[2].id,
      finding_type: 'secret',
      severity: 'critical',
      status: 'open',
      status_reason: null,
      rule_id: 'aws-access-key-id',
      title: 'Hardcoded Cloud IAM Access Key',
      description:
        'Detected an embedded cloud IAM access key credential inside source code. Rotate the credential immediately and inject via runtime secret configuration.',
      file_path: 'internal/config/storage.go',
      line_start: 24,
      line_end: 24,
      metadata: {
        redacted_preview: '[REDACTED]',
        redacted_snippet: 'const storageAccessKey = "[REDACTED]"',
      },
      assigned_to: DEMO_USER_ID,
      first_seen_at: isoMinutesAgo(180),
      last_seen_at: isoMinutesAgo(8),
      resolved_at: null,
      disposition: 'existing',
    },
    {
      id: '66666666-6666-6666-6666-666666666602',
      organization_id: DEMO_ORG_ID,
      project_id: projects[0].id,
      project_name: 'api-gateway',
      first_seen_scan_id: scans[2].id,
      last_seen_scan_id: scans[2].id,
      finding_type: 'dependency',
      severity: 'critical',
      status: 'in_progress',
      status_reason: null,
      rule_id: 'GO-2026-3412',
      title: 'HTTP/2 CONTINUATION Flood in golang.org/x/net',
      description:
        'Excessive HTTP/2 CONTINUATION frames can trigger unbounded CPU allocation and denial of service in HTTP/2 servers.',
      file_path: 'go.mod',
      line_start: 14,
      line_end: 14,
      metadata: {
        ecosystem: 'go',
        package_name: 'golang.org/x/net',
        installed_version: 'v0.19.0',
        fixed_versions: ['v0.23.0'],
        cvss_score: 9.1,
        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
        advisory_url: 'https://osv.dev/vulnerability/GO-2026-3412',
        aliases: ['CVE-2023-45288'],
        severity_source: 'cvss',
      },
      assigned_to: '550e8400-e29b-41d4-a716-446655440002',
      first_seen_at: isoMinutesAgo(60 * 24 * 3),
      last_seen_at: isoMinutesAgo(8),
      resolved_at: null,
      disposition: 'existing',
    },
    {
      id: '66666666-6666-6666-6666-666666666603',
      organization_id: DEMO_ORG_ID,
      project_id: projects[0].id,
      project_name: 'api-gateway',
      first_seen_scan_id: scans[2].id,
      last_seen_scan_id: scans[2].id,
      finding_type: 'secret',
      severity: 'critical',
      status: 'open',
      status_reason: null,
      rule_id: 'pem-private-key',
      title: 'Asymmetric Private Key Material Committed',
      description:
        'PEM-encoded private key material detected in repository fixture directory. Remove from version history and revoke associated certificates.',
      file_path: 'deploy/certs/signing.pem',
      line_start: 1,
      line_end: 27,
      metadata: {
        redacted_preview: '[REDACTED]',
        redacted_snippet: '[REDACTED]',
      },
      assigned_to: null,
      first_seen_at: isoMinutesAgo(8),
      last_seen_at: isoMinutesAgo(8),
      resolved_at: null,
      disposition: 'new',
    },
    {
      id: '66666666-6666-6666-6666-666666666604',
      organization_id: DEMO_ORG_ID,
      project_id: projects[1].id,
      project_name: 'customer-portal',
      first_seen_scan_id: scans[2].id,
      last_seen_scan_id: scans[2].id,
      finding_type: 'dependency',
      severity: 'critical',
      status: 'open',
      status_reason: null,
      rule_id: 'GHSA-9wv6-86v2-598j',
      title: 'Prototype Pollution in cross-fetch / path-to-regexp',
      description:
        'Improper regular expression backtracking and route parameter handling allows denial-of-service in affected versions.',
      file_path: 'package-lock.json',
      line_start: 482,
      line_end: 495,
      metadata: {
        ecosystem: 'npm',
        package_name: 'path-to-regexp',
        installed_version: '6.2.1',
        fixed_versions: ['6.3.0', '8.0.0'],
        cvss_score: 9.0,
        advisory_url: 'https://osv.dev/vulnerability/GHSA-9wv6-86v2-598j',
        aliases: ['CVE-2024-45296'],
        severity_source: 'cvss',
      },
      assigned_to: null,
      first_seen_at: isoMinutesAgo(120),
      last_seen_at: isoMinutesAgo(120),
      resolved_at: null,
      disposition: 'new',
    },
    {
      id: '66666666-6666-6666-6666-666666666605',
      organization_id: DEMO_ORG_ID,
      project_id: projects[1].id,
      project_name: 'customer-portal',
      first_seen_scan_id: scans[2].id,
      last_seen_scan_id: scans[2].id,
      finding_type: 'dependency',
      severity: 'high',
      status: 'open',
      status_reason: null,
      rule_id: 'GHSA-3h5v-q93c-6h6q',
      title: 'Server-Side Request Forgery in axios',
      description:
        'Unexpected protocol/host resolution in axios allows SSRF when following crafted redirects.',
      file_path: 'pnpm-lock.yaml',
      line_start: 211,
      line_end: 219,
      metadata: {
        ecosystem: 'npm',
        package_name: 'axios',
        installed_version: '1.6.2',
        fixed_versions: ['1.7.4'],
        cvss_score: 7.5,
        advisory_url: 'https://osv.dev/vulnerability/GHSA-3h5v-q93c-6h6q',
        aliases: ['CVE-2024-39338'],
        severity_source: 'cvss',
      },
      assigned_to: '550e8400-e29b-41d4-a716-446655440002',
      first_seen_at: isoMinutesAgo(60 * 24 * 5),
      last_seen_at: isoMinutesAgo(120),
      resolved_at: null,
      disposition: 'existing',
    },
    {
      id: '66666666-6666-6666-6666-666666666606',
      organization_id: DEMO_ORG_ID,
      project_id: projects[2].id,
      project_name: 'billing-service',
      first_seen_scan_id: scans[3].id,
      last_seen_scan_id: scans[3].id,
      finding_type: 'secret',
      severity: 'high',
      status: 'open',
      status_reason: null,
      rule_id: 'postgres-dsn-password',
      title: 'Database Connection String with Embedded Password',
      description:
        'PostgreSQL connection URI contains embedded authentication credentials.',
      file_path: 'scripts/seed_local.py',
      line_start: 11,
      line_end: 11,
      metadata: {
        redacted_preview: '[REDACTED]',
        redacted_snippet: 'DATABASE_URL = "[REDACTED]"',
      },
      assigned_to: null,
      first_seen_at: isoMinutesAgo(300),
      last_seen_at: isoMinutesAgo(300),
      resolved_at: null,
      disposition: 'existing',
    },
    {
      id: '66666666-6666-6666-6666-666666666607',
      organization_id: DEMO_ORG_ID,
      project_id: projects[2].id,
      project_name: 'billing-service',
      first_seen_scan_id: scans[3].id,
      last_seen_scan_id: scans[3].id,
      finding_type: 'dependency',
      severity: 'medium',
      status: 'open',
      status_reason: null,
      rule_id: 'PYSEC-2024-110',
      title: 'Header Injection in urllib3',
      description:
        'Proxy-Authorization header is not stripped across cross-origin redirects in affected urllib3 releases.',
      file_path: 'poetry.lock',
      line_start: 1020,
      line_end: 1032,
      metadata: {
        ecosystem: 'pypi',
        package_name: 'urllib3',
        installed_version: '2.0.6',
        fixed_versions: ['2.2.2'],
        cvss_score: 5.9,
        advisory_url: 'https://osv.dev/vulnerability/PYSEC-2024-110',
        aliases: ['CVE-2024-37891'],
        severity_source: 'cvss',
      },
      assigned_to: null,
      first_seen_at: isoMinutesAgo(60 * 24 * 6),
      last_seen_at: isoMinutesAgo(300),
      resolved_at: null,
      disposition: 'existing',
    },
    {
      id: '66666666-6666-6666-6666-666666666608',
      organization_id: DEMO_ORG_ID,
      project_id: projects[3].id,
      project_name: 'infra-modules',
      first_seen_scan_id: scans[4].id,
      last_seen_scan_id: scans[4].id,
      finding_type: 'secret',
      severity: 'medium',
      status: 'false_positive',
      status_reason: 'Synthetic non-routable placeholder token inside unit test fixture.',
      rule_id: 'generic-high-entropy-token',
      title: 'High-Entropy API Token Assignment',
      description: 'Generic high-entropy string near credential keyword.',
      file_path: 'tests/fixtures/auth_sample.json',
      line_start: 7,
      line_end: 7,
      metadata: {
        redacted_preview: '[REDACTED]',
        redacted_snippet: '"sample_api_token": "[REDACTED]"',
      },
      assigned_to: DEMO_USER_ID,
      first_seen_at: isoMinutesAgo(60 * 26),
      last_seen_at: isoMinutesAgo(60 * 26),
      resolved_at: null,
      disposition: 'existing',
    },
  ];

  const findingEvents: Record<string, FindingEvent[]> = {
    [findings[0].id]: [
      {
        id: 'evt-1',
        organization_id: DEMO_ORG_ID,
        finding_id: findings[0].id,
        actor_user_id: null,
        actor_name: 'Worker Scanner',
        scan_id: scans[2].id,
        event_type: 'created',
        payload: {},
        created_at: isoMinutesAgo(180),
      },
      {
        id: 'evt-2',
        organization_id: DEMO_ORG_ID,
        finding_id: findings[0].id,
        actor_user_id: DEMO_USER_ID,
        actor_name: 'Alex Kim',
        scan_id: null,
        event_type: 'assigned',
        payload: { assigned_to: DEMO_USER_ID },
        created_at: isoMinutesAgo(120),
      },
      {
        id: 'evt-3',
        organization_id: DEMO_ORG_ID,
        finding_id: findings[0].id,
        actor_user_id: DEMO_USER_ID,
        actor_name: 'Alex Kim',
        scan_id: null,
        event_type: 'comment_added',
        payload: { comment: 'Rotating key in IAM and moving config to environment injection.' },
        created_at: isoMinutesAgo(45),
      },
    ],
    [findings[1].id]: [
      {
        id: 'evt-4',
        organization_id: DEMO_ORG_ID,
        finding_id: findings[1].id,
        actor_user_id: null,
        actor_name: 'Worker Scanner',
        scan_id: scans[2].id,
        event_type: 'created',
        payload: {},
        created_at: isoMinutesAgo(60 * 24 * 3),
      },
      {
        id: 'evt-5',
        organization_id: DEMO_ORG_ID,
        finding_id: findings[1].id,
        actor_user_id: DEMO_USER_ID,
        actor_name: 'Alex Kim',
        scan_id: null,
        event_type: 'status_changed',
        payload: { from_status: 'open', to_status: 'in_progress' },
        created_at: isoMinutesAgo(60 * 12),
      },
    ],
  };

  const members: Member[] = [
    {
      user_id: DEMO_USER_ID,
      email: 'alex@acmelabs.dev',
      full_name: 'Alex Kim',
      role: 'owner',
      joined_at: isoMinutesAgo(60 * 24 * 45),
    },
    {
      user_id: '550e8400-e29b-41d4-a716-446655440002',
      email: 'maya@acmelabs.dev',
      full_name: 'Maya Patel',
      role: 'admin',
      joined_at: isoMinutesAgo(60 * 24 * 32),
    },
    {
      user_id: '550e8400-e29b-41d4-a716-446655440003',
      email: 'liam@acmelabs.dev',
      full_name: 'Liam Chen',
      role: 'member',
      joined_at: isoMinutesAgo(60 * 24 * 20),
    },
    {
      user_id: '550e8400-e29b-41d4-a716-446655440004',
      email: 'nora@audit-partner.io',
      full_name: 'Nora Vance',
      role: 'viewer',
      joined_at: isoMinutesAgo(60 * 24 * 7),
    },
  ];

  const invitations: Invitation[] = [
    {
      id: '22222222-2222-2222-2222-222222222201',
      organization_id: DEMO_ORG_ID,
      email: 'jordan@acmelabs.dev',
      role: 'member',
      status: 'pending',
      expires_at: new Date(Date.now() + 5 * 86_400_000).toISOString(),
      created_at: isoMinutesAgo(60 * 24 * 2),
    },
  ];

  const syncRuns: AdvisorySyncRun[] = [
    {
      id: 'sync-12',
      dataset_version: 12,
      source_mode: 'online',
      status: 'succeeded',
      advisory_count: 184291,
      ecosystem_counts: { go: 41820, npm: 91240, pypi: 51231 },
      started_at: isoMinutesAgo(15),
      completed_at: isoMinutesAgo(14),
    },
    {
      id: 'sync-11',
      dataset_version: 11,
      source_mode: 'online',
      status: 'succeeded',
      advisory_count: 183904,
      ecosystem_counts: { go: 41710, npm: 91012, pypi: 51182 },
      started_at: isoMinutesAgo(60 * 24 + 15),
      completed_at: isoMinutesAgo(60 * 24 + 14),
    },
  ];

  return {
    user: {
      id: DEMO_USER_ID,
      email: 'alex@acmelabs.dev',
      full_name: 'Alex Kim',
      created_at: isoMinutesAgo(60 * 24 * 45),
    },
    organizations: [
      {
        id: DEMO_ORG_ID,
        name: 'Acme Labs',
        slug: 'acme-labs',
        role: 'owner',
        created_at: isoMinutesAgo(60 * 24 * 45),
      },
      {
        id: '11111111-1111-1111-1111-111111111122',
        name: 'Northstar Security',
        slug: 'northstar-sec',
        role: 'member',
        created_at: isoMinutesAgo(60 * 24 * 14),
      },
    ],
    projects,
    scans,
    findings,
    findingEvents,
    members,
    invitations,
    syncRuns,
  };
}

export function buildMockDashboardSummary(
  state: MockState,
  orgId: string,
  days: number,
  projectId: string | null,
): DashboardSummary {
  const activeFindings = state.findings.filter(
    (f) =>
      f.organization_id === orgId &&
      (!projectId || f.project_id === projectId) &&
      (f.status === 'open' || f.status === 'in_progress'),
  );

  // Use baseline metrics matching the Figma design when viewing full demo org
  const isFullDemoOrg = orgId === DEMO_ORG_ID && !projectId && state.findings.length === 8;

  const open_by_severity = isFullDemoOrg
    ? { critical: 4, high: 11, medium: 13, low: 0, info: 0 }
    : {
        critical: activeFindings.filter((f) => f.severity === 'critical').length,
        high: activeFindings.filter((f) => f.severity === 'high').length,
        medium: activeFindings.filter((f) => f.severity === 'medium').length,
        low: activeFindings.filter((f) => f.severity === 'low').length,
        info: activeFindings.filter((f) => f.severity === 'info').length,
      };

  const open_findings_total = isFullDemoOrg
    ? 28
    : activeFindings.length;

  const open_by_type = isFullDemoOrg
    ? { dependency: 19, secret: 9 }
    : {
        dependency: activeFindings.filter((f) => f.finding_type === 'dependency').length,
        secret: activeFindings.filter((f) => f.finding_type === 'secret').length,
      };

  const trendPoints =
    days === 7
      ? [31, 29, 27, 25, 21, 19, 17]
      : days === 30
        ? [38, 36, 35, 33, 31, 29, 28, 25, 22, 19]
        : [44, 41, 39, 36, 35, 31, 29, 26, 24, 21, 19, 17];

  const trend = trendPoints.map((opened, idx) => ({
    date: isoDaysAgo((trendPoints.length - 1 - idx) * Math.max(1, Math.floor(days / trendPoints.length))),
    opened_count: opened,
    resolved_count: Math.max(1, Math.round(opened * 0.2)),
  }));

  const orgProjects = state.projects.filter(
    (p) => p.organization_id === orgId && (!projectId || p.id === projectId),
  );

  const top_affected_projects = orgProjects.map((p) => {
    const s = p.open_findings_summary ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    return {
      project_id: p.id,
      project_name: p.name,
      branch: p.default_branch,
      critical_count: s.critical,
      high_count: s.high,
      open_total: s.critical + s.high + s.medium + s.low + s.info,
      last_scan_at: p.last_scan_at ?? null,
    };
  });

  return {
    scope: { organization_id: orgId, project_id: projectId, days },
    open_findings_total,
    open_by_severity,
    open_by_type,
    recent_scans: state.scans
      .filter((s) => s.organization_id === orgId && (!projectId || s.project_id === projectId))
      .slice(0, 5)
      .map((s) => ({
        id: s.id,
        project_id: s.project_id,
        project_name: s.project_name ?? 'project',
        status: s.status,
        findings_new_count: s.findings_new_count,
        findings_resolved_count: s.findings_resolved_count,
        completed_at: s.completed_at,
      })),
    top_affected_projects,
    advisory_intelligence: {
      freshness_status: 'fresh',
      active_version: 12,
      source_mode: 'online',
      last_synced_at: isoMinutesAgo(14),
      advisory_count: 184291,
      stale_after_hours: 48,
    },
    trend,
  };
}

export function setMockOrgRole(state: MockState, orgId: string, role: Role): MockState {
  return {
    ...state,
    organizations: state.organizations.map((o) =>
      o.id === orgId ? { ...o, role } : o,
    ),
  };
}
