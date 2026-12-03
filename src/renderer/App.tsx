import { useEffect, useMemo, useState } from 'react';
import FindingDetails from './components/FindingDetails';
import HealthOverview from './components/HealthOverview';
import RepairPlan from './components/RepairPlan';
import RepairTimeline from './components/RepairTimeline';
import ReportHistory from './components/ReportHistory';
import ScanProgress from './components/ScanProgress';
import Settings from './components/Settings';
import { ConfidenceBadge, EmptyState, ErrorState, InlineNotice, SeverityBadge } from './components/Common';
import { useAppStore, type AppView } from './state/store';

const navItems: { view: AppView; label: string; icon: string }[] = [
  { view: 'overview', label: 'Overview', icon: '⌂' },
  { view: 'scan', label: 'Scan activity', icon: '◌' },
  { view: 'findings', label: 'Findings', icon: '◇' },
  { view: 'plan', label: 'Repair plan', icon: '☑' },
  { view: 'repairs', label: 'Repair & verify', icon: '↻' },
  { view: 'reports', label: 'Reports', icon: '▤' },
];

const workflow = ['Scan', 'Explain', 'Plan', 'Approve', 'Repair', 'Verify', 'Report'];

export default function App() {
  const { state, actions } = useAppStore();
  const [approvalOpen, setApprovalOpen] = useState(false);
  const [approvalChecked, setApprovalChecked] = useState(false);
  const [advancedChecked, setAdvancedChecked] = useState(false);
  const [checkpointChecked, setCheckpointChecked] = useState(false);
  const selectedFinding = state.findings.find((finding) => finding.id === state.selectedFindingId);
  const selectedActions = useMemo(() => state.actions.filter((action) => state.selectedActionIds.includes(action.id)), [state.actions, state.selectedActionIds]);
  const includesAdvanced = selectedActions.some((action) => action.risk === 'advanced');
  const requiresCheckpoint = selectedActions.some((action) => action.requiresCheckpoint);
  const advancedMustRunAlone = includesAdvanced && selectedActions.length > 1;
  const repairRunning = state.repairStatus === 'running';

  useEffect(() => {
    if (state.scanStatus === 'scanning' && state.view !== 'scan') actions.setView('scan');
  }, [state.scanStatus, state.view, actions]);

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
    await actions.executeRepairs(selectedActions.map((action) => action.id), {
      allowAdvanced: advancedChecked,
      allowWithoutRestorePoint: checkpointChecked,
    });
  }

  function renderView() {
    switch (state.view) {
      case 'scan':
        return <ScanProgress modules={state.modules} status={state.scanStatus} error={state.error} onCancel={() => void actions.cancelScan()} onRetry={startScan} />;
      case 'findings':
        return state.findings.length ? (
          <div className="view-stack">
            <div className="section-header"><div><p className="eyebrow">Step 2 · Explain</p><h2>Findings</h2><p className="section-description">Evidence-backed issues, ordered by impact and confidence.</p></div></div>
            <div className="findings-layout">
              <section className="panel findings-list-panel" aria-label="Finding list">
                <div className="finding-list">
                  {state.findings.map((finding) => (
                    <button key={finding.id} className={`finding-list-item ${state.selectedFindingId === finding.id ? 'active' : ''}`} onClick={() => actions.selectFinding(finding.id)} aria-pressed={state.selectedFindingId === finding.id}>
                      <div className="finding-list-title"><strong>{finding.title}</strong><span>{finding.category}</span></div>
                      <div className="badge-row"><SeverityBadge severity={finding.severity} /><ConfidenceBadge confidence={finding.confidence} /></div>
                    </button>
                  ))}
                </div>
              </section>
              <section className="panel findings-detail-panel"><FindingDetails finding={selectedFinding} actions={state.actions} onOpenPlan={() => actions.setView('plan')} /></section>
            </div>
          </div>
        ) : <div className="view-stack"><EmptyState icon="◇" title="No findings to explain" description="Run a scan to collect evidence and identify potential issues." action={<button className="button primary" onClick={startScan}>Start scan</button>} /></div>;
      case 'plan':
        return <RepairPlan actions={state.actions} selectedIds={state.selectedActionIds} onToggle={actions.toggleAction} onApprove={openApproval} />;
      case 'repairs':
        return <RepairTimeline executions={state.executions} status={state.repairStatus} error={state.error} restorePointCreated={state.restorePointCreated} restorePointMessage={state.restorePointMessage} onExport={() => void actions.exportReport('html')} onNewScan={startScan} />;
      case 'reports':
        return <ReportHistory reports={state.history} onExport={(format) => void actions.exportReport(format)} />;
      case 'settings':
        return <Settings settings={state.settings} onSave={(settings) => void actions.updateSettings(settings)} />;
      case 'overview':
      default:
        return <HealthOverview summary={state.summary} findings={state.findings} hasScan={state.scanStatus !== 'idle'} scanning={state.scanStatus === 'scanning'} onStartScan={startScan} onOpenFindings={() => actions.setView('findings')} onOpenPlan={() => actions.setView('plan')} />;
    }
  }

  const currentStep = state.scanStatus === 'idle' ? 0 : state.view === 'plan' ? 2 : state.view === 'repairs' ? state.repairStatus === 'complete' ? 6 : 3 : state.findings.length ? 1 : 0;

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">Skip to main content</a>
      <aside className="sidebar">
        <div className="brand"><span className="brand-mark" aria-hidden="true">✦</span><div><strong>System Doctor</strong><span>for Windows</span></div></div>
        <nav aria-label="Primary navigation">
          <p className="nav-label">Workspace</p>
          {navItems.map((item) => <button key={item.view} className={state.view === item.view ? 'active' : ''} onClick={() => actions.setView(item.view)}><span aria-hidden="true">{item.icon}</span>{item.label}{item.view === 'findings' && state.findings.length > 0 && <em>{state.findings.length}</em>}</button>)}
          <p className="nav-label secondary-label">Preferences</p>
          <button className={state.view === 'settings' ? 'active' : ''} onClick={() => actions.setView('settings')}><span aria-hidden="true">⚙</span>Settings</button>
        </nav>
        <div className="sidebar-foot"><span className={`connection-dot ${state.usingMock ? 'mock' : ''}`} /><div><strong>{state.usingMock ? 'Preview mode' : 'Desktop connected'}</strong><span>{state.usingMock ? 'Representative local data' : 'Local bridge ready'}</span></div></div>
      </aside>
      <div className="workspace">
        <header className="topbar">
          <div className="workflow" aria-label="Repair workflow">
            {workflow.map((step, index) => <div key={step} className={`${index === currentStep ? 'current' : ''} ${index < currentStep ? 'done' : ''}`}><span>{index < currentStep ? '✓' : index + 1}</span><small>{step}</small></div>)}
          </div>
          <button className="top-scan-button" onClick={startScan} disabled={state.scanStatus === 'scanning' || repairRunning}><span aria-hidden="true">◌</span>{state.scanStatus === 'scanning' ? 'Scanning…' : 'New scan'}</button>
        </header>
        <main id="main-content" className="main-content" tabIndex={-1}>
          {state.error && state.view !== 'scan' && state.view !== 'repairs' && <ErrorState message={state.error} />}
          {state.notice && <InlineNotice tone="success">{state.notice}</InlineNotice>}
          {renderView()}
        </main>
        <footer className="app-footer"><span>All diagnostics and reports remain on this device.</span><span>Windows 10/11 · Contract v1</span></footer>
      </div>
      {approvalOpen && (
        <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setApprovalOpen(false); }}>
          <section className="approval-modal" role="dialog" aria-modal="true" aria-labelledby="approval-title" aria-describedby="approval-description">
            <span className="modal-icon" aria-hidden="true">!</span>
            <p className="eyebrow">Step 4 · Approve</p>
            <h2 id="approval-title">Approve these repairs?</h2>
            <p id="approval-description">Windows may request administrator approval. Repairs run one at a time and are verified afterward. Make sure you have saved open work.</p>
            <div className="modal-action-list">{selectedActions.map((action) => <div key={action.id}><span>{action.title}</span><small>{action.requiresRestart ? 'Restart required' : 'No restart expected'} · ~{action.estimatedDurationMinutes} min</small></div>)}</div>
            <label className="approval-check"><input type="checkbox" checked={approvalChecked} onChange={(event) => setApprovalChecked(event.target.checked)} /><span className="custom-check" aria-hidden="true">✓</span><span>I understand these approved operations may change my system.</span></label>
            {includesAdvanced && <label className="approval-check advanced-check"><input type="checkbox" checked={advancedChecked} onChange={(event) => setAdvancedChecked(event.target.checked)} /><span className="custom-check" aria-hidden="true">✓</span><span>I explicitly approve this advanced action and understand its wider system impact. It must run by itself.</span></label>}
            {requiresCheckpoint && <label className="approval-check checkpoint-check"><input type="checkbox" checked={checkpointChecked} onChange={(event) => setCheckpointChecked(event.target.checked)} /><span className="custom-check" aria-hidden="true">✓</span><span>If System Protection cannot create a restore point, I understand that rollback may be unavailable and approve proceeding.</span></label>}
            {advancedMustRunAlone && <InlineNotice tone="warning">Advanced actions cannot be bundled with other repairs. Remove the other selections and approve this action separately.</InlineNotice>}
            <div className="modal-actions"><button className="button secondary" onClick={() => setApprovalOpen(false)}>Cancel</button><button className="button primary" disabled={!approvalChecked || (includesAdvanced && !advancedChecked) || (requiresCheckpoint && !checkpointChecked) || advancedMustRunAlone} onClick={() => void approveAndRun()}>Approve and run repairs</button></div>
          </section>
        </div>
      )}
    </div>
  );
}
