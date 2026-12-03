import type { StoredReport } from '../../shared/contracts';
import { EmptyState, SectionHeader, StatusPill } from './Common';
import { IconReports } from './Icons';

interface ReportHistoryProps {
  reports: StoredReport[];
  onExport: (format: 'html' | 'json') => void;
}

export default function ReportHistory({ reports, onExport }: ReportHistoryProps) {
  const latest = reports[0];
  const previous = reports[1];
  const trend = latest && previous ? latest.healthScore - previous.healthScore : undefined;
  const hasReports = reports.length > 0 && latest !== undefined;

  return (
    <div className="view-stack">
      <SectionHeader
        eyebrow="Step 7 · Report"
        title="Scan history"
        description="Compare health over time and export local reports. History never leaves this computer."
        action={
          <div className="button-row">
            <button className="button secondary" onClick={() => onExport('json')}>
              Export JSON
            </button>
            <button className="button primary" onClick={() => onExport('html')}>
              Export HTML
            </button>
          </div>
        }
      />
      {!hasReports ? (
        <EmptyState
          icon={<IconReports width={22} height={22} />}
          title="No saved reports yet"
          description="Completed scans will appear here so you can compare health trends and export evidence."
        />
      ) : (
        <>
          <section className="history-summary">
            <div>
              <span>Latest score</span>
              <strong className="mono">{latest.healthScore}</strong>
              <small className="mono">{new Date(latest.completedAt).toLocaleString()}</small>
            </div>
            <div>
              <span>Findings</span>
              <strong className="mono">{latest.summary.totalFindings}</strong>
              <small className="mono">{latest.summary.actionableFindings} actionable</small>
            </div>
            <div>
              <span>Trend</span>
              <strong className={`mono ${trend !== undefined && trend < 0 ? 'negative' : 'positive'}`}>
                {trend === undefined ? '—' : trend > 0 ? `+${trend}` : trend}
              </strong>
              <small>vs. previous scan</small>
            </div>
          </section>
          <section className="panel history-panel">
            <div className="panel-heading">
              <div>
                <h3>Recent scans</h3>
                <p>Most recent first</p>
              </div>
            </div>
            <div className="history-list">
              {reports.map((report, index) => (
                <article className="history-row" key={report.scanId}>
                  <div className="history-score">
                    <strong className="mono">{report.healthScore}</strong>
                    <span>health</span>
                  </div>
                  <div className="history-info">
                    <h3>{new Date(report.completedAt).toLocaleDateString(undefined, { dateStyle: 'medium' })}</h3>
                    <p className="mono">
                      {new Date(report.completedAt).toLocaleTimeString()} · {report.findings.length} findings
                    </p>
                  </div>
                  <div className="history-counts">
                    <StatusPill
                      tone={
                        report.summary.criticalFindings
                          ? 'danger'
                          : report.summary.highFindings
                            ? 'warning'
                            : 'success'
                      }
                    >
                      {report.summary.criticalFindings + report.summary.highFindings} urgent
                    </StatusPill>
                    <span className="mono">{report.summary.actionableFindings} actionable</span>
                  </div>
                  {index === 0 && <span className="latest-label">Latest</span>}
                </article>
              ))}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
