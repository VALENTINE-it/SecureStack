import { Link } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import { Icon, type IconName } from '../components/Icons';
import { RadarIllustration } from '../components/RadarIllustration';
import { ThemeSwitch } from '../components/ThemeSwitch';
import { useTheme } from '../theme/ThemeContext';

const FEATURES: Array<{
  icon: IconName;
  label: string;
  title: string;
  copy: string;
}> = [
  {
    icon: 'code',
    label: '01 / DEPENDENCIES',
    title: 'Find vulnerable packages',
    copy: 'Check Go, npm, and Python dependencies against OSV advisories without running a package manager.',
  },
  {
    icon: 'lock',
    label: '02 / SECRETS',
    title: 'Catch exposed credentials',
    copy: 'Identify leaked tokens and private keys in repositories or archives. Findings show [REDACTED], not the original secret.',
  },
  {
    icon: 'grid',
    label: '03 / TRIAGE',
    title: 'Prioritize fixes',
    copy: 'Bring findings into one workspace. Filter by project and severity, track progress, and see what still needs attention.',
  },
];

const PIPELINE_CAPABILITIES: Array<{
  icon: IconName;
  label: string;
  detail: string;
}> = [
  {
    icon: 'code',
    label: 'Dependency lockfiles',
    detail: 'Go · npm · PyPI',
  },
  {
    icon: 'lock',
    label: 'Secret redaction',
    detail: '[REDACTED]',
  },
  {
    icon: 'shield',
    label: 'Tenant isolation',
    detail: 'RBAC · RLS',
  },
];

const WORKFLOW_STEPS = [
  'Connect an HTTPS Git repository or upload a .zip / .tar.gz source archive.',
  'Inspect OSV dependency advisories and zero-prefix [REDACTED] secret alerts.',
  'Triage findings, assign owners, and verify fixes across scans.',
];

const CONTAINER_CLS = 'mx-auto max-w-[1250px] px-4 sm:px-8 lg:px-10';
const NAV_LINK_CLS =
  'inline-flex min-h-11 items-center rounded-lg px-2 text-sm font-bold text-[#e3eee6] hover:bg-white/10 sm:px-3';
const SECONDARY_CTA_CLS =
  'inline-flex min-h-11 items-center justify-center rounded-lg border border-[#4d6d59] px-3 text-sm font-bold text-[#e3eee6] transition hover:bg-white/10 sm:px-4';
const PRIMARY_CTA_CLS =
  'inline-flex min-h-11 items-center justify-center gap-2 rounded-lg bg-[#bcef78] px-4 text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d]';

export function LandingPage() {
  const { authenticated, activeOrg } = useAuth();
  const { theme, setTheme } = useTheme();

  return (
    <div className="min-h-screen bg-[#f3f6f3] text-[#172d25]">
      <div className="bg-[#142a23] text-white">
        <header className="border-b border-[#3a5649]">
          <nav
            aria-label="Landing navigation"
            className={`${CONTAINER_CLS} flex min-h-[72px] items-center justify-between gap-2`}
          >
            <div className="inline-flex min-h-11 items-center gap-2 text-[15px] font-extrabold tracking-tight sm:text-lg">
              <span className="grid size-8 shrink-0 place-items-center rounded-lg bg-[#bcef78] text-[#142a23]">
                <Icon name="shield" size={18} />
              </span>
              SecureStack
            </div>

            <div className="hidden items-center gap-3 md:flex">
              <a className={NAV_LINK_CLS} href="#features">
                Features
              </a>
              <a className={NAV_LINK_CLS} href="#workflow">
                How it works
              </a>
            </div>

            <div className="flex shrink-0 items-center gap-2">
              <ThemeSwitch
                checked={theme === 'light'}
                onChange={(isLight) => setTheme(isLight ? 'light' : 'dark')}
                scale={0.54}
                ariaLabel="Toggle light and dark mode"
              />
              {authenticated && activeOrg ? (
                <Link
                  to={`/orgs/${activeOrg.id}/dashboard`}
                  className={`${PRIMARY_CTA_CLS} px-3 sm:px-4`}
                >
                  Open workspace
                  <Icon name="arrow" size={15} />
                </Link>
              ) : authenticated ? (
                <Link to="/" className={`${PRIMARY_CTA_CLS} px-3 sm:px-4`}>
                  Create workspace
                  <Icon name="arrow" size={15} />
                </Link>
              ) : (
                <>
                  <Link to="/login" className={SECONDARY_CTA_CLS}>
                    Sign in
                  </Link>
                  <Link
                    to="/register"
                    className={`${PRIMARY_CTA_CLS} px-3 sm:px-4`}
                  >
                    Get started
                  </Link>
                </>
              )}
            </div>
          </nav>
        </header>

        <main>
          <section
            id="top"
            tabIndex={-1}
            className={`${CONTAINER_CLS} grid items-center gap-8 py-12 sm:py-16 lg:grid-cols-[1.05fr_1fr] lg:gap-10 lg:py-20`}
          >
            <div>
              <p className="mb-5 inline-flex items-center gap-2 rounded-full border border-[#4d6d59] bg-[#203a2e] px-3 py-1.5 font-mono text-xs font-medium uppercase tracking-[.11em] text-[#d4f1b6]">
                <span className="size-1.5 rounded-full bg-[#bcef78]" />
                Security for small engineering teams
              </p>

              <h1 className="max-w-[13ch] text-[clamp(2.6rem,6vw,5.15rem)] font-extrabold leading-[1.02] tracking-[-.075em]">
                Find risks before{' '}
                <span className="text-[#bcef78]">you ship.</span>
              </h1>

              <p className="mt-5 max-w-[46ch] text-base leading-7 text-[#d4e1d8] sm:text-lg">
                SecureStack helps your team spot vulnerable dependencies and
                exposed secrets, then track what needs fixing in one place.
              </p>

              <p className="mt-5 text-sm text-[#c2d6c9]">
                Static lockfile parsing, zero-prefix{' '}
                <code className="font-mono text-[#d4f1b6]">[REDACTED]</code>{' '}
                secret protection, and tenant-isolated triage.
              </p>
            </div>

            <div className="relative isolate min-w-0 overflow-hidden rounded-2xl border border-[#3c5d4c] bg-[#19372c] px-4 py-5 sm:px-7 sm:py-7">
              <RadarIllustration />
              <div className="relative flex flex-wrap items-center justify-between gap-2 font-mono text-xs uppercase tracking-[.12em] text-[#d6e9dc]">
                <span>Scan pipeline</span>
                <span className="text-[#c4edac]">Zero-execution</span>
              </div>

              <div className="relative mt-12 rounded-xl border border-[#4d6d59] bg-[#142a23] p-4 shadow-[0_18px_46px_#0d211a80] sm:mt-16 sm:p-5">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#3a5649] pb-3">
                  <div className="flex items-center gap-2.5">
                    <span className="grid size-9 place-items-center rounded-lg bg-[#28483a] text-[#bcef78]">
                      <Icon name="code" />
                    </span>
                    <div>
                      <p className="text-sm font-extrabold">
                        Static analysis engine
                      </p>
                      <p className="text-sm text-[#c2d6c9]">
                        Git HTTPS &amp; archive uploads
                      </p>
                    </div>
                  </div>
                  <span className="inline-flex items-center gap-1 rounded-full bg-[#28483a] px-2.5 py-1 text-xs font-bold text-[#d4f1b6]">
                    <Icon name="check" size={14} />
                    Isolated
                  </span>
                </div>

                {PIPELINE_CAPABILITIES.map((item) => (
                  <div
                    key={item.label}
                    className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-b border-[#3a5649] py-3 text-sm last:border-0 last:pb-0"
                  >
                    <span className="flex items-center gap-2 font-bold">
                      <Icon name={item.icon} size={16} />
                      {item.label}
                    </span>
                    <span className="font-mono text-[#c2d6c9]">
                      {item.detail}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </section>

          <div className="bg-[#f3f6f3] text-[#172d25]">
            <section
              id="features"
              className={`${CONTAINER_CLS} scroll-mt-6 py-12 sm:py-16`}
              aria-labelledby="features-heading"
            >
              <p className="mb-2 font-mono text-xs uppercase tracking-[.14em] text-[#50665d]">
                What SecureStack does
              </p>
              <h2
                id="features-heading"
                className="text-3xl font-extrabold tracking-[-.045em] sm:text-4xl"
              >
                From scan to fix, in one workspace.
              </h2>

              <div className="mt-6 grid gap-4 md:grid-cols-3">
                {FEATURES.map((feat) => (
                  <article
                    key={feat.label}
                    className="rounded-2xl border border-[#dfe6e1] bg-white p-5 sm:p-6"
                  >
                    <div className="mb-5 flex items-center justify-between gap-2">
                      <span className="grid size-10 place-items-center rounded-lg bg-[#e7f0e9] text-[#245c43]">
                        <Icon name={feat.icon} size={19} />
                      </span>
                      <span className="font-mono text-xs font-medium tracking-wide text-[#50665d]">
                        {feat.label}
                      </span>
                    </div>
                    <h3 className="text-lg font-extrabold tracking-tight">
                      {feat.title}
                    </h3>
                    <p className="mt-2 text-sm leading-6 text-[#50665d]">
                      {feat.copy}
                    </p>
                  </article>
                ))}
              </div>
            </section>

            <section
              id="workflow"
              className={`${CONTAINER_CLS} scroll-mt-6 pb-12 sm:pb-16`}
              aria-labelledby="workflow-heading"
            >
              <div className="grid gap-6 rounded-2xl border border-[#d2e3d6] bg-[#e7f0e9] p-5 sm:p-8 md:grid-cols-[1fr_1.3fr] md:items-center">
                <div>
                  <h2
                    id="workflow-heading"
                    className="text-2xl font-extrabold tracking-tight text-[#172d25]"
                  >
                    Scan repositories and archives safely.
                  </h2>
                </div>

                <ol className="grid gap-3 text-sm font-semibold text-[#395349]">
                  {WORKFLOW_STEPS.map((step, idx) => (
                    <li key={step} className="flex items-start gap-3">
                      <span className="grid size-6 shrink-0 place-items-center rounded-full bg-[#19372c] font-mono text-xs text-white">
                        {idx + 1}
                      </span>
                      <span className="pt-0.5">{step}</span>
                    </li>
                  ))}
                </ol>
              </div>
            </section>
          </div>
        </main>
      </div>

      <footer
        className={`${CONTAINER_CLS} flex flex-wrap items-center justify-between gap-2 border-t border-[#dfe6e1] py-4 text-sm text-[#50665d]`}
      >
        <span>
          <strong className="text-[#172d25]">SecureStack</strong> · Application
          security for small teams
        </span>
      </footer>
    </div>
  );
}
