import type { ScanModule } from '../../shared/contracts';
import { ErrorState, InlineNotice, ProgressBar, SectionHeader, StatusPill } from './Common';
import { IconAlert, IconCheck } from './Icons';

interface ScanProgressProps {
  modules: ScanModule[];
  status: 'idle' | 'scanning' | 'complete' | 'cancelled' | 'error';
  error?: string | undefined;
  onCancel: () => void;
  onRetry: () => void;
}

export default function ScanProgress({ modules, status, error, onCancel, onRetry }: ScanProgressProps) {
  const overall = modules.length
    ? Math.round(modules.reduce((total, module) => total + module.progress, 0) / modules.length)
    : 0;

  return (
    <div className="view-stack">
      <SectionHeader
        eyebrow="Diagnostics"
        title={status === 'scanning' ? 'Scanning kernel & OS subsystems' : 'Scan activity'}
        description="Independent collectors run concurrently while performance sampling stays isolated."
        action={
          status === 'scanning' ? (
            <button className="button danger-subtle" onClick={onCancel}>
              Cancel scan
            </button>
          ) : (
            <button className="button secondary" onClick={onRetry}>
              Run another scan
            </button>
          )
        }
      />
      {status === 'cancelled' && (
        <InlineNotice tone="warning">
          Scan cancelled. Diagnostic collection stopped and no system changes were made.
        </InlineNotice>
      )}
      {status === 'error' && error && (
        <ErrorState
          title="Scan could not finish"
          message={error}
          action={
            <button className="button primary" onClick={onRetry}>
              Try again
            </button>
          }
        />
      )}
      {status === 'scanning' && (
        <section className="scan-summary-card">
          <div>
            <StatusPill tone="info">
              <span className="live-dot" /> Collecting telemetry
            </StatusPill>
            <strong className="mono">{overall}%</strong>
          </div>
          <ProgressBar value={overall} label="Overall scan progress" />
          <p>Collecting read-only kernel and Windows diagnostics. You can cancel safely at any time.</p>
        </section>
      )}
      <section className="panel module-panel">
        <div className="panel-heading">
          <div>
            <h3>Diagnostic modules</h3>
            <p>{modules.length ? `${modules.length} modules reported` : 'Module telemetry will appear here.'}</p>
          </div>
        </div>
        {modules.length === 0 ? (
          <div className="module-placeholder">
            <span className="spinner" />
            <p>Starting native diagnostic worker…</p>
          </div>
        ) : (
          <ol className="module-list">
            {modules.map((module) => (
              <li key={module.id} className={`module-row module-${module.status}`}>
                <span className="module-state" aria-hidden="true">
                  {module.status === 'complete' ? (
                    <IconCheck width={14} height={14} />
                  ) : module.status === 'failed' || module.status === 'warning' ? (
                    <IconAlert width={14} height={14} />
                  ) : null}
                </span>
                <div className="module-main">
                  <div>
                    <strong>{module.label}</strong>
                    <div className="badge-row">
                      {module.durationMs !== undefined && (
                        <span className="mono muted">{module.durationMs} ms</span>
                      )}
                      <StatusPill
                        tone={
                          module.status === 'complete'
                            ? 'success'
                            : module.status === 'warning'
                              ? 'warning'
                              : module.status === 'failed'
                                ? 'danger'
                                : 'neutral'
                        }
                      >
                        {module.status}
                      </StatusPill>
                    </div>
                  </div>
                  <ProgressBar value={module.progress} label={`${module.label} progress`} />
                  <p>
                    {module.summary ??
                      module.error ??
                      (module.status === 'running' ? 'Collecting evidence…' : 'Waiting to start')}
                  </p>
                </div>
                <span className="module-percent mono">{module.progress}%</span>
              </li>
            ))}
          </ol>
        )}
      </section>
    </div>
  );
}
