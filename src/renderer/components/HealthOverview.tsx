import type { CSSProperties } from 'react';
import type { Finding, ScanModule, ScanScope, ScanSummary, ServiceStatus } from '../../shared/contracts';
import { EmptyState, SectionHeader, SeverityBadge, StatusPill } from './Common';
import { IconAlert, IconCheck, IconKernel, IconPlay } from './Icons';

interface HealthOverviewProps {
  summary: ScanSummary;
  findings: Finding[];
  modules: ScanModule[];
  serviceStatus?: ServiceStatus | undefined;
  scanScope: ScanScope;
  hasScan: boolean;
  scanning: boolean;
  onStartScan: () => void;
  onOpenKernel: () => void;
  onOpenFindings: () => void;
  onOpenPlan: () => void;
  onOpenSettings: () => void;
}

const PROBE_MATRIX = [
  { name: 'Boot & Integrity', detail: 'SystemStartOptions · HVCI · VBS · Verifier' },
  { name: 'Ring-0 Drivers', detail: 'EnumDeviceDrivers · Signed & StartMode' },
  { name: 'Minifilter Stack', detail: 'fltmc filesystem filter altitudes' },
  { name: 'Kernel Memory Pools', detail: 'Nonpaged / Paged pool · Commit · Handles' },
  { name: 'Dump Forensics', detail: 'PAGEDU64 / MDMP & LiveKernelReports' },
  { name: 'Kernel Event Logs', detail: 'WHEA · BugCheck 1001 · TDR 4101 · CI' },
  { name: 'Storage & Dirty Bit', detail: 'Fixed volumes · PhysicalDisk health' },
  { name: 'PnP Device Tree', detail: 'Device Manager problem codes' },
  { name: 'Security Posture', detail: 'Defender · Firewall · TPM · Secure Boot' },
  { name: 'Network & Services', detail: 'Winsock · DNS · Service failures' },
];

function scoreLabel(score: number): string {
  if (score >= 90) return 'Optimal';
  if (score >= 75) return 'Healthy';
  if (score >= 50) return 'Degraded';
  return 'Action needed';
}

function scoreColorVar(score: number): string {
  if (score >= 90) return 'var(--success)';
  if (score >= 75) return 'var(--accent)';
  if (score >= 50) return 'var(--warning)';
  return 'var(--danger)';
}

function findFact(modules: ScanModule[], key: string): string | undefined {
  for (const mod of modules) {
    for (const ev of mod.evidence ?? []) {
      if (ev.facts?.[key] !== undefined) return ev.facts[key];
    }
  }
  return undefined;
}

export default function HealthOverview({
  summary,
  findings,
  modules,
  serviceStatus,
  scanScope,
  hasScan,
  scanning,
  onStartScan,
  onOpenKernel,
  onOpenFindings,
  onOpenPlan,
  onOpenSettings,
}: HealthOverviewProps) {
  const counts = [
    { label: 'Critical', value: summary.criticalFindings, className: 'critical' },
    { label: 'High', value: summary.highFindings, className: 'high' },
    { label: 'Medium', value: summary.mediumFindings, className: 'medium' },
    { label: 'Low', value: summary.lowFindings, className: 'low' },
    { label: 'Info', value: summary.informationalFindings, className: 'info' },
  ];
  const actionable = findings.filter((finding) => !finding.manualOnly && finding.actionIds.length > 0);
  const primaryFinding = actionable[0] ?? findings[0];
  const loadedDrivers = findFact(modules, 'loaded_driver_count');
  const nonpagedMb = findFact(modules, 'kernel_nonpaged_mb');
  const commitPercent = findFact(modules, 'commit_percent');

  return (
    <div className="view-stack">
      <SectionHeader
        eyebrow="System & Kernel Console"
        title="Diagnostics overview"
        description="Read-only evidence collection across Ring-0 drivers, kernel pools, crash dumps, event logs, and Windows subsystems."
        action={
          !hasScan || scanning ? (
            <button className="button primary large" onClick={onStartScan} disabled={scanning}>
              <IconPlay width={15} height={15} />
              <span>{scanning ? 'Scanning…' : 'Start health scan'}</span>
            </button>
          ) : (
            <button className="button secondary" onClick={onOpenKernel}>
              <IconKernel width={15} height={15} />
              <span>Inspect kernel telemetry</span>
            </button>
          )
        }
      />

      {!hasScan ? (
        <section className="console-split">
          <div className="panel console-brief">
            <div className="console-brief-head">
              <StatusPill tone="info">Read-only preflight ready</StatusPill>
              <span className="mono scope-tag">Scope: {scanScope}</span>
            </div>
            <h3>Trace root faults from kernel telemetry to verified fixes.</h3>
            <p>
              Windows System Doctor inspects live Win32 kernel counters, loaded drivers, crash dump headers, hardware event streams, and system files without altering Windows until you explicitly approve a repair.
            </p>
            <div className="console-actions">
              <button className="button primary large" onClick={onStartScan} disabled={scanning}>
                <IconPlay width={15} height={15} />
                <span>Run {scanScope} scan</span>
              </button>
              <button className="button secondary" onClick={onOpenSettings}>
                Configure scope
              </button>
            </div>
            <div className="console-meta-row">
              <div>
                <span>Monitoring Service</span>
                <strong className="mono">
                  {serviceStatus?.running ? 'Active' : serviceStatus?.installed ? 'Stopped' : 'On-demand'}
                </strong>
              </div>
              <div>
                <span>Elevation Model</span>
                <strong className="mono">Least-privilege UI</strong>
              </div>
              <div>
                <span>Data Policy</span>
                <strong className="mono">100% Local</strong>
              </div>
            </div>
          </div>

          <div className="panel console-matrix">
            <div className="panel-heading">
              <div>
                <h3>Diagnostic probe coverage</h3>
                <p>10 correlated kernel & OS telemetry modules</p>
              </div>
              <StatusPill tone="neutral">Ready</StatusPill>
            </div>
            <div className="probe-grid">
              {PROBE_MATRIX.map((probe) => (
                <div className="probe-cell" key={probe.name}>
                  <strong>{probe.name}</strong>
                  <span className="mono">{probe.detail}</span>
                </div>
              ))}
            </div>
          </div>
        </section>
      ) : (
        <>
          <section className="metrics-grid">
            <div className="score-card">
              <div
                className="score-ring"
                style={
                  {
                    '--score': `${summary.healthScore * 3.6}deg`,
                    '--score-color': scoreColorVar(summary.healthScore),
                  } as CSSProperties
                }
                role="img"
                aria-label={`Health score ${summary.healthScore} out of 100, ${scoreLabel(summary.healthScore)}`}
              >
                <div>
                  <strong className="mono">{summary.healthScore}</strong>
                  <span>/ 100</span>
                </div>
              </div>
              <div>
                <span className="muted">System posture</span>
                <h3>{scoreLabel(summary.healthScore)}</h3>
                <p>Weighted by finding severity and evidence confidence.</p>
              </div>
            </div>

            <div className="metric-card">
              <span className="metric-icon blue" aria-hidden="true">
                <IconKernel width={18} height={18} />
              </span>
              <div>
                <strong className="mono">{loadedDrivers ?? '—'}</strong>
                <span>
                  Ring-0 drivers · {nonpagedMb ? `${nonpagedMb} MB pool` : 'Telemetry captured'}
                  {commitPercent ? ` · ${commitPercent}% commit` : ''}
                </span>
              </div>
              <button className="text-button" onClick={onOpenKernel}>
                Open Kernel Inspector
              </button>
            </div>

            <div className="metric-card">
              <span className="metric-icon blue" aria-hidden="true">
                <IconCheck width={18} height={18} />
              </span>
              <div>
                <strong className="mono">{summary.totalFindings}</strong>
                <span>Findings detected</span>
              </div>
              <button className="text-button" onClick={onOpenFindings}>
                Review findings
              </button>
            </div>

            <div className="metric-card">
              <span className="metric-icon amber" aria-hidden="true">
                <IconAlert width={18} height={18} />
              </span>
              <div>
                <strong className="mono">{summary.actionableFindings}</strong>
                <span>Recommended actions</span>
              </div>
              <button className="text-button" onClick={onOpenPlan}>
                View repair plan
              </button>
            </div>
          </section>

          <div className="content-grid two-thirds">
            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Findings by severity</h3>
                  <p>Severity describes potential impact; confidence describes evidence strength.</p>
                </div>
              </div>
              {summary.totalFindings === 0 ? (
                <EmptyState
                  title="No issues found"
                  description="All completed kernel and subsystem checks passed with no actionable faults."
                />
              ) : (
                <div className="severity-list">
                  {counts.map((count) => (
                    <div className="severity-row" key={count.label}>
                      <span className={`severity-dot ${count.className}`} aria-hidden="true" />
                      <span>{count.label}</span>
                      <div className="severity-track">
                        <span
                          className={count.className}
                          style={{ width: `${summary.totalFindings ? (count.value / summary.totalFindings) * 100 : 0}%` }}
                        />
                      </div>
                      <strong className="mono">{count.value}</strong>
                    </div>
                  ))}
                </div>
              )}
            </section>
            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h3>Recommended next step</h3>
                  <p>Nothing changes without your approval.</p>
                </div>
              </div>
              {primaryFinding ? (
                <div className="next-step">
                  <div className="finding-preview">
                    <SeverityBadge severity={primaryFinding.severity} />
                    <h4>{primaryFinding.title}</h4>
                    <p>{primaryFinding.summary}</p>
                  </div>
                  {actionable.length > 0 ? (
                    <button className="button secondary" onClick={onOpenPlan}>
                      Review {actionable.length} proposed {actionable.length === 1 ? 'action' : 'actions'}
                    </button>
                  ) : (
                    <button className="button secondary" onClick={onOpenFindings}>
                      Inspect manual finding
                    </button>
                  )}
                </div>
              ) : (
                <EmptyState
                  title="No automatic repairs needed"
                  description="This scan found no issues requiring automated remediation."
                />
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
