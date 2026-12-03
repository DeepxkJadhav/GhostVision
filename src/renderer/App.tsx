import { useEffect, useMemo, useState } from 'react';
import FindingDetails from './components/FindingDetails';
import HealthOverview from './components/HealthOverview';
import {
  IconActivity,
  IconAlert,
  IconBrandShield,
  IconCheck,
  IconFindings,
  IconKernel,
  IconMoon,
  IconOverview,
  IconPlan,
  IconReports,
  IconSettings,
  IconSun,
  IconVerify,
} from './components/Icons';
import KernelInspector from './components/KernelInspector';
import RepairPlan from './components/RepairPlan';
import RepairTimeline from './components/RepairTimeline';
import ReportHistory from './components/ReportHistory';
import ScanProgress from './components/ScanProgress';
import Settings from './components/Settings';
import { ConfidenceBadge, EmptyState, ErrorState, InlineNotice, SeverityBadge } from './components/Common';
import { useAppStore, type AppView } from './state/store';

const navItems: { view: AppView; label: string; icon: typeof IconOverview }[] = [
  { view: 'overview', label: 'Overview', icon: IconOverview },
  { view: 'scan', label: 'Scan activity', icon: IconActivity },
  { view: 'kernel', label: 'Kernel & drivers', icon: IconKernel },
  { view: 'findings', label: 'Findings', icon: IconFindings },
  { view: 'plan', label: 'Repair plan', icon: IconPlan },
  { view: 'repairs', label: 'Repair & verify', icon: IconVerify },
  { view: 'reports', label: 'Reports', icon: IconReports },
];

const workflow = ['Scan', 'Explain', 'Plan', 'Approve', 'Repair', 'Verify', 'Report'];

export default function App() {
  const { state, actions } = useAppStore();
  const [approvalOpen, setApprovalOpen] = useState(false);
  const [approvalChecked, setApprovalChecked] = useState(false);
  const [advancedChecked, setAdvancedChecked] = useState(false);
  const [checkpointChecked, setCheckpointChecked] = useState(false);

  const selectedFinding = state.findings.find((finding) => finding.id === state.selectedFindingId);
  const selectedActions = useMemo(
    () => state.actions.filter((action) => state.selectedActionIds.includes(action.id)),
    [state.actions, state.selectedActionIds],
  );
  const includesAdvanced = selectedActions.some((action) => action.risk === 'advanced');
  const requiresCheckpoint = selectedActions.some((action) => action.requiresCheckpoint);
  const advancedMustRunAlone = includesAdvanced && selectedActions.length > 1;
  const repairRunning = state.repairStatus === 'running';

  useEffect(() => {
    if (state.scanStatus === 'scanning' && state.view !== 'scan') actions.setView('scan');
  }, [state.scanStatus, state.view, actions]);

  useEffect(() => {
    if (!approvalOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setApprovalOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [approvalOpen]);

  function startScan() {
    actions.setView('scan');
    void actions.startScan();
  }

  function openApproval() {
    setApprovalChecked(false);
    setAdvancedChecked(false);
    setCheckpointChecked(false);
    setApprovalOpen(true);
  }

  async function approveAndRun() {
    if (!approvalChecked || !selectedActions.length || advancedMustRunAlone) return;
    if (includesAdvanced && !advancedChecked) return;
    if (requiresCheckpoint && !checkpointChecked) return;
    setApprovalOpen(false);
    actions.setView('repairs');
    await actions.executeRepairs(
      selectedActions.map((action) => action.id),
      {
        allowAdvanced: advancedChecked,
        allowWithoutRestorePoint: checkpointChecked,
      },
    );
  }

  function renderView() {
    switch (state.view) {
      case 'scan':
        return (
          <ScanProgress
            modules={state.modules}
            status={state.scanStatus}
            error={state.error}
            onCancel={() => void actions.cancelScan()}
            onRetry={startScan}
          />
        );
      case 'kernel':
        return (
          <KernelInspector
            modules={state.modules}
            hasScan={state.scanStatus !== 'idle' && state.modules.length > 0}
            scanning={state.scanStatus === 'scanning'}
            onStartScan={startScan}
          />
        );
      case 'findings':
        return state.findings.length ? (
          <div className="view-stack">
            <div className="section-header">
              <div>
                <p className="eyebrow">Step 2 · Explain</p>
                <h2>Findings</h2>
                <p className="section-description">Evidence-backed issues, ordered by impact and confidence.</p>
              </div>
            </div>
            <div className="findings-layout">
              <section className="panel findings-list-panel" aria-label="Finding list">
                <div className="finding-list">
                  {state.findings.map((finding) => (
                    <button
                      key={finding.id}
                      className={`finding-list-item ${state.selectedFindingId === finding.id ? 'active' : ''}`}
                      onClick={() => actions.selectFinding(finding.id)}
                      aria-pressed={state.selectedFindingId === finding.id}
                    >
                      <div className="finding-list-title">
                        <strong>{finding.title}</strong>
                        <span>{finding.category}</span>
                      </div>
                      <div className="badge-row">
                        <SeverityBadge severity={finding.severity} />
                        <ConfidenceBadge confidence={finding.confidence} />
                      </div>
                    </button>
                  ))}
                </div>
              </section>
              <section className="panel findings-detail-panel">
                <FindingDetails
                  finding={selectedFinding}
                  actions={state.actions}
                  onOpenPlan={() => actions.setView('plan')}
                />
              </section>
            </div>
          </div>
        ) : (
          <div className="view-stack">
            <EmptyState
              icon={<IconFindings width={22} height={22} />}
              title="No findings to explain"
              description="Run a scan to collect kernel and subsystem evidence and identify potential issues."
              action={
                <button className="button primary" onClick={startScan}>
                  Start scan
                </button>
              }
            />
          </div>
        );
      case 'plan':
        return (
          <RepairPlan
            actions={state.actions}
            selectedIds={state.selectedActionIds}
            onToggle={actions.toggleAction}
            onApprove={openApproval}
          />
        );
      case 'repairs':
        return (
          <RepairTimeline
            executions={state.executions}
            status={state.repairStatus}
            error={state.error}
            restorePointCreated={state.restorePointCreated}
            restorePointMessage={state.restorePointMessage}
            onExport={() => void actions.exportReport('html')}
            onNewScan={startScan}
          />
        );
      case 'reports':
        return (
          <ReportHistory
            reports={state.history}
            onExport={(format) => void actions.exportReport(format)}
          />
        );
      case 'settings':
        return (
          <Settings
            settings={state.settings}
            serviceStatus={state.serviceStatus}
            serviceBusy={state.serviceBusy}
            onSave={(settings) => void actions.updateSettings(settings)}
            onRefreshService={() => void actions.refreshServiceStatus()}
            onInstallService={() => void actions.installService()}
            onUninstallService={() => void actions.uninstallService()}
          />
        );
      case 'overview':
      default:
        return (
          <HealthOverview
            summary={state.summary}
            findings={state.findings}
            modules={state.modules}
            serviceStatus={state.serviceStatus}
            scanScope={state.settings.scanScope}
            hasScan={state.scanStatus !== 'idle'}
            scanning={state.scanStatus === 'scanning'}
            onStartScan={startScan}
            onOpenKernel={() => actions.setView('kernel')}
            onOpenFindings={() => actions.setView('findings')}
            onOpenPlan={() => actions.setView('plan')}
            onOpenSettings={() => actions.setView('settings')}
          />
        );
    }
  }

  const currentStep =
    state.scanStatus === 'idle'
      ? 0
      : state.view === 'plan'
        ? 2
        : state.view === 'repairs'
          ? state.repairStatus === 'complete'
            ? 6
            : 3
          : state.findings.length
            ? 1
            : 0;

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            <IconBrandShield width={19} height={19} />
          </span>
          <div>
            <strong>System Doctor</strong>
            <span>Kernel Diagnostics</span>
          </div>
        </div>
        <nav aria-label="Primary navigation">
          <p className="nav-label">Console</p>
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = state.view === item.view;
            return (
              <button
                key={item.view}
                className={active ? 'active' : ''}
                aria-current={active ? 'page' : undefined}
                onClick={() => actions.setView(item.view)}
              >
                <span className="nav-icon" aria-hidden="true">
                  <Icon width={16} height={16} />
                </span>
                <span className="nav-text">{item.label}</span>
                {item.view === 'findings' && state.findings.length > 0 && (
                  <em className="mono">{state.findings.length}</em>
                )}
              </button>
            );
          })}
          <p className="nav-label secondary-label">Preferences</p>
          <button
            className={state.view === 'settings' ? 'active' : ''}
            aria-current={state.view === 'settings' ? 'page' : undefined}
            onClick={() => actions.setView('settings')}
          >
            <span className="nav-icon" aria-hidden="true">
              <IconSettings width={16} height={16} />
            </span>
            <span className="nav-text">Settings</span>
          </button>
        </nav>
        <div className="sidebar-foot">
          <span className={`connection-dot ${state.usingMock ? 'mock' : ''}`} />
          <div>
            <strong>{state.usingMock ? 'Preview mode' : 'Native worker ready'}</strong>
            <span>
              {state.serviceStatus?.running
                ? 'Monitor service active'
                : state.usingMock
                  ? 'Representative local data'
                  : 'Read-only local bridge'}
            </span>
          </div>
        </div>
      </aside>
      <div className="workspace">
        <header className="topbar">
          <div className="workflow" aria-label="Repair workflow">
            {workflow.map((step, index) => (
              <div
                key={step}
                className={`${index === currentStep ? 'current' : ''} ${index < currentStep ? 'done' : ''}`}
              >
                <span>
                  {index < currentStep ? <IconCheck width={12} height={12} /> : index + 1}
                </span>
                <small>{step}</small>
              </div>
            ))}
          </div>
          <div className="topbar-actions">
            <div className="theme-switch" role="group" aria-label="Color theme">
              <button
                type="button"
                className={state.theme === 'dark' ? 'active' : ''}
                onClick={() => actions.setTheme('dark')}
                title="Dark theme"
                aria-label="Dark theme"
              >
                <IconMoon width={14} height={14} />
              </button>
              <button
                type="button"
                className={state.theme === 'light' ? 'active' : ''}
                onClick={() => actions.setTheme('light')}
                title="Light theme"
                aria-label="Light theme"
              >
                <IconSun width={14} height={14} />
              </button>
            </div>
            <button
              className="top-scan-button"
              onClick={startScan}
              disabled={state.scanStatus === 'scanning' || repairRunning}
            >
              <IconActivity width={15} height={15} />
              <span>{state.scanStatus === 'scanning' ? 'Scanning…' : 'New scan'}</span>
            </button>
          </div>
        </header>
        <main id="main-content" className="main-content" tabIndex={-1}>
          {state.error && state.view !== 'scan' && state.view !== 'repairs' && (
            <ErrorState message={state.error} />
          )}
          {state.notice && <InlineNotice tone="success">{state.notice}</InlineNotice>}
          {renderView()}
        </main>
        <footer className="app-footer">
          <span>All diagnostics, kernel telemetry, and audit logs remain local to this computer.</span>
          <span className="mono">Windows 10/11 · Contract v1</span>
        </footer>
      </div>
      {approvalOpen && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) setApprovalOpen(false);
          }}
        >
          <section
            className="approval-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="approval-title"
            aria-describedby="approval-description"
          >
            <span className="modal-icon" aria-hidden="true">
              <IconAlert width={20} height={20} />
            </span>
            <p className="eyebrow">Step 4 · Approve</p>
            <h2 id="approval-title">Approve these repairs?</h2>
            <p id="approval-description">
              Windows may request administrator approval. Repairs run one at a time and are verified afterward. Save open work before proceeding.
            </p>
            <div className="modal-action-list">
              {selectedActions.map((action) => (
                <div key={action.id}>
                  <span>{action.title}</span>
                  <small className="mono">
                    {action.requiresRestart ? 'Restart required' : 'No restart expected'} · ~{action.estimatedDurationMinutes} min
                  </small>
                </div>
              ))}
            </div>
            <label className="approval-check">
              <input
                type="checkbox"
                checked={approvalChecked}
                onChange={(event) => setApprovalChecked(event.target.checked)}
              />
              <span className="custom-check" aria-hidden="true">
                <IconCheck width={13} height={13} />
              </span>
              <span>I understand these approved operations may change my system.</span>
            </label>
            {includesAdvanced && (
              <label className="approval-check advanced-check">
                <input
                  type="checkbox"
                  checked={advancedChecked}
                  onChange={(event) => setAdvancedChecked(event.target.checked)}
                />
                <span className="custom-check" aria-hidden="true">
                  <IconCheck width={13} height={13} />
                </span>
                <span>
                  I explicitly approve this advanced action and understand its wider system impact. It must run by itself.
                </span>
              </label>
            )}
            {requiresCheckpoint && (
              <label className="approval-check checkpoint-check">
                <input
                  type="checkbox"
                  checked={checkpointChecked}
                  onChange={(event) => setCheckpointChecked(event.target.checked)}
                />
                <span className="custom-check" aria-hidden="true">
                  <IconCheck width={13} height={13} />
                </span>
                <span>
                  If System Protection cannot create a restore point, I understand that rollback may be unavailable and approve proceeding.
                </span>
              </label>
            )}
            {advancedMustRunAlone && (
              <InlineNotice tone="warning">
                Advanced actions cannot be bundled with other repairs. Remove the other selections and approve this action separately.
              </InlineNotice>
            )}
            <div className="modal-actions">
              <button className="button secondary" onClick={() => setApprovalOpen(false)}>
                Cancel
              </button>
              <button
                className="button primary"
                disabled={
                  !approvalChecked ||
                  (includesAdvanced && !advancedChecked) ||
                  (requiresCheckpoint && !checkpointChecked) ||
                  advancedMustRunAlone
                }
                onClick={() => void approveAndRun()}
              >
                Approve and run repairs
              </button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
