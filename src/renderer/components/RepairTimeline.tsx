import type { RepairExecution } from '../../shared/contracts';
import { EmptyState, InlineNotice, SectionHeader, StatusPill } from './Common';
import { IconAlert, IconCheck, IconVerify } from './Icons';

interface RepairTimelineProps {
  executions: RepairExecution[];
  status: 'idle' | 'running' | 'complete' | 'cancelled' | 'error';
  restorePointCreated: boolean;
  restorePointMessage: string;
  error?: string | undefined;
  onExport: () => void;
  onNewScan: () => void;
}

function executionTone(status: RepairExecution['status']): 'neutral' | 'success' | 'warning' | 'danger' | 'info' {
  if (status === 'verified') return 'success';
  if (status === 'running') return 'info';
  if (status === 'failed' || status === 'cancelled') return 'danger';
  if (status === 'restart-required' || status === 'unchanged') return 'warning';
  return 'neutral';
}

function verificationCopy(execution: RepairExecution): string {
  if (execution.verification === 'fixed') return 'Issue resolved and confirmed by the targeted probe.';
  if (execution.verification === 'improved') return 'Evidence improved, but some impact remains.';
  if (execution.verification === 'unchanged') return 'The operation completed, but the condition remains.';
  if (execution.verification === 'worsened') return 'The targeted check indicates the condition worsened.';
  if (execution.verification === 'failed') return 'The targeted check did not confirm that the repair succeeded.';
  if (execution.verification === 'restart-required') return 'Repair completed; restart Windows to finish verification.';
  if (execution.verification === 'not-verifiable') return 'The operation completed, but this condition cannot be verified automatically.';
  return 'Verification is pending.';
}

function checkpointNotice(restorePointCreated: boolean, message: string): { tone: 'success' | 'warning' | 'info'; title: string } {
  if (restorePointCreated) return { tone: 'success', title: 'Restore point created.' };
  if (/not required/iu.test(message)) return { tone: 'info', title: 'No restore point required.' };
  if (/waiting|pending/iu.test(message)) return { tone: 'info', title: 'Checkpoint status pending.' };
  return { tone: 'warning', title: 'Rollback checkpoint unavailable.' };
}

export default function RepairTimeline({
  executions,
  status,
  error,
  restorePointCreated,
  restorePointMessage,
  onExport,
  onNewScan,
}: RepairTimelineProps) {
  const verified = executions.filter((execution) => execution.status === 'verified').length;
  const checkpoint = checkpointNotice(restorePointCreated, restorePointMessage);
  return (
    <div className="view-stack">
      <SectionHeader
        eyebrow="Steps 4–6 · Repair & verify"
        title="Repair timeline"
        description="Each approved operation and its independent verification result are recorded here."
        action={
          status === 'complete' ? (
            <button className="button primary" onClick={onExport}>
              Export report
            </button>
          ) : undefined
        }
      />
      {status === 'running' && (
        <InlineNotice tone="info">
          <strong>Repairs in progress.</strong> Do not close the app. Windows may show an administrator approval prompt.
        </InlineNotice>
      )}
      {status === 'error' && error && <InlineNotice tone="danger">{error}</InlineNotice>}
      {status === 'cancelled' && (
        <InlineNotice tone="warning">
          Repair run cancelled. Review the completed operations before trying again.
        </InlineNotice>
      )}
      {status === 'complete' && (
        <InlineNotice tone="success">
          <strong>Repair run complete.</strong> {verified} of {executions.length} operations were verified.
        </InlineNotice>
      )}
      {status !== 'idle' && restorePointMessage && (
        <InlineNotice tone={checkpoint.tone}>
          <strong>{checkpoint.title}</strong> {restorePointMessage}
        </InlineNotice>
      )}
      <section className="panel timeline-panel">
        {!executions.length ? (
          <EmptyState
            icon={<IconVerify width={22} height={22} />}
            title="No repair activity yet"
            description="Approved operations and verification results will appear in this timeline."
            action={
              <button className="button secondary" onClick={onNewScan}>
                Return to scan
              </button>
            }
          />
        ) : (
          <ol className="timeline">
            {executions.map((execution) => (
              <li key={execution.actionId} className={`timeline-item timeline-${execution.status}`}>
                <span className="timeline-node" aria-hidden="true">
                  {execution.status === 'verified' ? (
                    <IconCheck width={15} height={15} />
                  ) : execution.status === 'failed' ? (
                    <IconAlert width={15} height={15} />
                  ) : (
                    <span className="timeline-dot" />
                  )}
                </span>
                <div className="timeline-card">
                  <div className="timeline-head">
                    <div>
                      <h3>{execution.title}</h3>
                      <span className="mono">
                        {execution.startedAt ? new Date(execution.startedAt).toLocaleTimeString() : 'Queued'}
                      </span>
                    </div>
                    <StatusPill tone={executionTone(execution.status)}>
                      {execution.status.replace('-', ' ')}
                    </StatusPill>
                  </div>
                  <p>{execution.message}</p>
                  {execution.verification && (
                    <div className="verification-result">
                      <strong>Verification · {execution.verification.replace('-', ' ')}</strong>
                      <span>{execution.verificationMessage ?? verificationCopy(execution)}</span>
                    </div>
                  )}
                  {execution.exitCode !== undefined && (
                    <small className="mono">Exit code: {execution.exitCode}</small>
                  )}
                </div>
              </li>
            ))}
          </ol>
        )}
      </section>
      {status === 'complete' && (
        <section className="panel report-summary-card">
          <div>
            <span className="eyebrow">Final report</span>
            <h2>{verified === executions.length ? 'Approved repairs verified' : 'Repair results ready'}</h2>
            <p>
              Your report contains the original evidence, selected actions, execution outcomes, verification results, and any remaining manual work.
            </p>
          </div>
          <div className="report-actions">
            <button className="button primary" onClick={onExport}>
              Export HTML report
            </button>
            <button className="button secondary" onClick={onNewScan}>
              Run verification scan
            </button>
          </div>
        </section>
      )}
    </div>
  );
}
