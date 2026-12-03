import type { CSSProperties } from 'react';
import type { Finding, ScanSummary } from '../../shared/contracts';
import { EmptyState, SectionHeader, SeverityBadge, StatusPill } from './Common';

interface HealthOverviewProps {
  summary: ScanSummary;
  findings: Finding[];
  hasScan: boolean;
  scanning: boolean;
  onStartScan: () => void;
  onOpenFindings: () => void;
  onOpenPlan: () => void;
}

function scoreLabel(score: number): string {
  if (score >= 90) return 'Excellent';
  if (score >= 75) return 'Good';
  if (score >= 50) return 'Needs attention';
  return 'Action recommended';
}

export default function HealthOverview({ summary, findings, hasScan, scanning, onStartScan, onOpenFindings, onOpenPlan }: HealthOverviewProps) {
  const counts = [
    { label: 'Critical', value: summary.criticalFindings, className: 'critical' },
    { label: 'High', value: summary.highFindings, className: 'high' },
    { label: 'Medium', value: summary.mediumFindings, className: 'medium' },
    { label: 'Low', value: summary.lowFindings, className: 'low' },
    { label: 'Info', value: summary.informationalFindings, className: 'info' },
  ];
  const actionable = findings.filter((finding) => !finding.manualOnly && finding.actionIds.length > 0);
  const primaryFinding = actionable[0];

  return (
    <div className="view-stack">
      <SectionHeader
        eyebrow="System health"
        title="A clear view of your PC"
        description="Scan locally, understand the evidence, and approve only the repairs you choose."
        action={!hasScan || scanning ? (
          <button className="button primary large" onClick={onStartScan} disabled={scanning}>
            {scanning ? 'Scanning…' : 'Start health scan'}
          </button>
        ) : undefined}
      />

      {!hasScan ? (
        <section className="hero-card">
          <div className="hero-visual" aria-hidden="true">
            <div className="pulse-ring"><span>+</span></div>
          </div>
          <div className="hero-copy">
            <StatusPill tone="info">Ready to inspect</StatusPill>
            <h2>Find the cause, not just the symptom.</h2>
            <p>Windows System Doctor collects evidence across system integrity, devices, storage, security, events, and performance. Diagnostics are read-only until you approve a repair.</p>
            <button className="button primary large" onClick={onStartScan} disabled={scanning}>Begin standard scan</button>
            <small>No changes are made during a scan. Typical duration: 2–5 minutes.</small>
          </div>
        </section>
      ) : (
        <>
          <section className="metrics-grid">
            <div className="score-card">
              <div className="score-ring" style={{ '--score': `${summary.healthScore * 3.6}deg` } as CSSProperties} role="img" aria-label={`Health score ${summary.healthScore} out of 100, ${scoreLabel(summary.healthScore)}`}>
                <div><strong>{summary.healthScore}</strong><span>out of 100</span></div>
              </div>
              <div>
                <span className="muted">Overall health</span>
                <h3>{scoreLabel(summary.healthScore)}</h3>
                <p>Weighted by severity and evidence confidence.</p>
              </div>
            </div>
            <div className="metric-card">
              <span className="metric-icon blue" aria-hidden="true">✓</span>
              <div><strong>{summary.totalFindings}</strong><span>Findings detected</span></div>
              <button className="text-button" onClick={onOpenFindings}>Review findings</button>
            </div>
            <div className="metric-card">
              <span className="metric-icon amber" aria-hidden="true">!</span>
              <div><strong>{summary.actionableFindings}</strong><span>Recommended actions</span></div>
              <button className="text-button" onClick={onOpenPlan}>View repair plan</button>
            </div>
          </section>

          <div className="content-grid two-thirds">
            <section className="panel">
              <div className="panel-heading">
                <div><h3>Findings by severity</h3><p>Severity describes potential impact; confidence describes evidence strength.</p></div>
              </div>
              {summary.totalFindings === 0 ? (
                <EmptyState title="No issues found" description="The completed checks did not uncover actionable problems." />
              ) : (
                <div className="severity-list">
                  {counts.map((count) => (
                    <div className="severity-row" key={count.label}>
                      <span className={`severity-dot ${count.className}`} aria-hidden="true" />
                      <span>{count.label}</span>
                      <div className="severity-track"><span className={count.className} style={{ width: `${summary.totalFindings ? (count.value / summary.totalFindings) * 100 : 0}%` }} /></div>
                      <strong>{count.value}</strong>
                    </div>
                  ))}
                </div>
              )}
            </section>
            <section className="panel">
              <div className="panel-heading"><div><h3>Recommended next step</h3><p>Nothing changes without your approval.</p></div></div>
              {primaryFinding ? (
                <div className="next-step">
                  <div className="finding-preview">
                    <SeverityBadge severity={primaryFinding.severity} />
                    <h4>{primaryFinding.title}</h4>
                    <p>{primaryFinding.summary}</p>
                  </div>
                  <button className="button secondary" onClick={onOpenPlan}>Review {actionable.length} proposed {actionable.length === 1 ? 'action' : 'actions'}</button>
                </div>
              ) : (
                <EmptyState title="No automatic repairs" description="This scan found no issues that map to an approved automated repair." />
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
