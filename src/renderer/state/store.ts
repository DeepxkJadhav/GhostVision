import { createContext, createElement, useContext, useEffect, useMemo, useReducer, type ReactNode } from 'react';
import type {
  AppSettings,
  DiagnosticBridge,
  Finding,
  RemediationAction,
  RepairBatch,
  RepairEvent,
  RepairExecution,
  RunEvent,
  ScanModule,
  RepairApproval,
  ScanResult,
  ScanSummary,
  StoredReport,
} from '../../shared/contracts';
import { emptySummary } from '../../shared/contracts';
import { calculateHealthScore, sortFindings } from '../../shared/risk';

export type AppView = 'overview' | 'scan' | 'findings' | 'plan' | 'repairs' | 'reports' | 'settings';
export type ScanStatus = 'idle' | 'scanning' | 'complete' | 'cancelled' | 'error';
export type RepairStatus = 'idle' | 'running' | 'complete' | 'cancelled' | 'error';

export interface AppState {
  view: AppView;
  scanStatus: ScanStatus;
  repairStatus: RepairStatus;
  scanId?: string | undefined;
  modules: ScanModule[];
  findings: Finding[];
  actions: RemediationAction[];
  selectedFindingId?: string | undefined;
  selectedActionIds: string[];
  executions: RepairExecution[];
  history: StoredReport[];
  settings: AppSettings;
  summary: ScanSummary;
  usingMock: boolean;
  restorePointCreated: boolean;
  restorePointMessage: string;
  error?: string | undefined;
  notice?: string | undefined;
  persistenceWarning?: string | undefined;
  exportPath?: string | undefined;
}

export type StoreAction =
  | { type: 'initialized'; settings: AppSettings; history: StoredReport[]; usingMock: boolean }
  | { type: 'set-view'; view: AppView }
  | { type: 'scan-start' }
  | { type: 'scan-event'; event: RunEvent }
  | { type: 'scan-complete'; result: ScanResult }
  | { type: 'scan-error'; message: string }
  | { type: 'scan-cancelled' }
  | { type: 'select-finding'; findingId?: string | undefined }
  | { type: 'toggle-action'; actionId: string }
  | { type: 'set-actions'; actionIds: string[] }
  | { type: 'repair-start' }
  | { type: 'repair-event'; event: RepairEvent }
  | { type: 'repair-complete'; batch: RepairBatch }
  | { type: 'repair-error'; message: string }
  | { type: 'repair-cancelled' }
  | { type: 'settings-updated'; settings: AppSettings }
  | { type: 'notice'; message?: string }
  | { type: 'error'; message?: string }
  | { type: 'export-complete'; path: string };

export const DEFAULT_SETTINGS: AppSettings = {
  scanScope: 'standard',
  includePerformanceSample: true,
  includeSecurityStatus: true,
  includeCrashEvidence: true,
  backgroundMonitoring: false,
  retainReports: 20,
  telemetryEnabled: false,
};

export const initialState: AppState = {
  view: 'overview',
  scanStatus: 'idle',
  repairStatus: 'idle',
  modules: [],
  findings: [],
  actions: [],
  selectedActionIds: [],
  executions: [],
  history: [],
  settings: DEFAULT_SETTINGS,
  summary: emptySummary(),
  usingMock: false,
  restorePointCreated: false,
  restorePointMessage: 'No restore point status is available.',
};

export function appReducer(state: AppState, action: StoreAction): AppState {
  switch (action.type) {
    case 'initialized':
      return { ...state, settings: action.settings, history: action.history, usingMock: action.usingMock };
    case 'set-view':
      return { ...state, view: action.view, error: undefined, notice: undefined };
    case 'scan-start':
      return { ...state, scanStatus: 'scanning', modules: [], findings: [], actions: [], selectedFindingId: undefined, selectedActionIds: [], executions: [], restorePointCreated: false, restorePointMessage: 'No restore point status is available.', error: undefined, notice: undefined, summary: emptySummary() };
    case 'scan-event': {
      const event = action.event;
      if (event.kind === 'scan-started') return { ...state, scanId: event.scanId };
      if (event.kind === 'module-started') return { ...state, modules: upsertModule(state.modules, { id: event.moduleId, label: event.label, status: 'running', progress: 0, findingCount: 0 }) };
      if (event.kind === 'module-progress') return { ...state, modules: upsertModule(state.modules, { id: event.moduleId, label: '', status: 'running', progress: event.progress, findingCount: 0 }, event.message) };
      if (event.kind === 'module-completed') return { ...state, modules: upsertModule(state.modules, event.module) };
      if (event.kind === 'finding') return { ...state, findings: upsertFinding(state.findings, event.finding) };
      return state;
    }
    case 'scan-complete':
      return { ...state, scanStatus: 'complete', scanId: action.result.scanId, modules: action.result.modules, findings: sortFindings(action.result.findings), actions: action.result.actions, selectedFindingId: action.result.findings[0]?.id, summary: action.result.summary, view: 'findings' };
    case 'scan-error':
      return { ...state, scanStatus: 'error', error: action.message };
    case 'scan-cancelled':
      return { ...state, scanStatus: 'cancelled', notice: 'Scan cancelled. No system changes were made.' };
    case 'select-finding':
      return { ...state, selectedFindingId: action.findingId };
    case 'toggle-action': {
      const selected = state.selectedActionIds.includes(action.actionId)
        ? state.selectedActionIds.filter((id) => id !== action.actionId)
        : [...state.selectedActionIds, action.actionId];
      return { ...state, selectedActionIds: selected };
    }
    case 'set-actions':
      return { ...state, selectedActionIds: action.actionIds };
    case 'repair-start':
      return { ...state, repairStatus: 'running', executions: [], restorePointCreated: false, restorePointMessage: 'Waiting for restore point status.', error: undefined, notice: undefined };
    case 'repair-event':
      if (action.event.kind === 'checkpoint') {
        return { ...state, restorePointCreated: action.event.restorePointCreated, restorePointMessage: action.event.message };
      }
      if (action.event.execution) return { ...state, executions: upsertExecution(state.executions, action.event.execution) };
      return state;
    case 'repair-complete':
      return { ...state, repairStatus: 'complete', executions: action.batch.executions, restorePointCreated: action.batch.restorePointCreated, restorePointMessage: action.batch.restorePointMessage, view: 'repairs', notice: action.batch.restartRequired ? 'Repairs finished. A Windows restart is required to complete some changes.' : 'Repairs completed and verification results are ready.' };
    case 'repair-error':
      return { ...state, repairStatus: 'error', error: action.message };
    case 'repair-cancelled':
      return { ...state, repairStatus: 'cancelled', notice: 'Repair run cancelled. Completed actions remain listed for review.' };
    case 'settings-updated':
      return { ...state, settings: action.settings, notice: 'Settings saved.' };
    case 'notice':
      return { ...state, notice: action.message };
    case 'error':
      return { ...state, error: action.message };
    case 'export-complete':
      return { ...state, exportPath: action.path, notice: `Report exported to ${action.path}` };
  }
}

function upsertModule(modules: ScanModule[], incoming: ScanModule, message?: string): ScanModule[] {
  const index = modules.findIndex((module) => module.id === incoming.id);
  const next: ScanModule = {
    ...incoming,
    label: incoming.label || modules[index]?.label || incoming.id,
  };
  if (message !== undefined) next.summary = message;
  if (index === -1) return [...modules, next];
  const copy = [...modules];
  copy[index] = next;
  return copy;
}

function upsertFinding(findings: Finding[], finding: Finding): Finding[] {
  const index = findings.findIndex((item) => item.id === finding.id);
  if (index === -1) return [...findings, finding];
  const copy = [...findings];
  copy[index] = finding;
  return copy;
}

function upsertExecution(executions: RepairExecution[], execution: RepairExecution): RepairExecution[] {
  const index = executions.findIndex((item) => item.actionId === execution.actionId);
  if (index === -1) return [...executions, execution];
  const copy = [...executions];
  copy[index] = execution;
  return copy;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

function mockFinding(id: string, title: string, severity: Finding['severity']): Finding {
  return {
    id,
    category: 'System integrity',
    severity,
    confidence: 'confirmed',
    title,
    summary: 'Windows recorded an inconsistency that may affect reliability and system performance.',
    impact: 'Unstable system files can cause update failures, application errors, and unexpected restarts.',
    evidence: [{ source: 'System file checker', observed: 'Repairable file records detected', interpretation: 'The operating system image does not fully match its expected state.', collectedAt: new Date().toISOString() }],
    recommendation: 'Run the supported system image repair, then scan protected files and verify the result.',
    actionIds: ['action-sfc'],
    manualOnly: false,
  };
}

const MOCK_ACTIONS: RemediationAction[] = [
  { id: 'action-sfc', title: 'Repair Windows system files', description: 'Use supported Windows tooling to repair protected operating system files.', category: 'System integrity', risk: 'safe', severity: 'medium', requiresRestart: false, requiresElevation: true, requiresCheckpoint: true, estimatedDurationMinutes: 12, rollbackAvailable: false, verificationDescription: 'Re-scan protected files and confirm no corruption remains.', findingIds: ['finding-files'] },
  { id: 'action-service', title: 'Restart a failed Windows service', description: 'Restart the service after confirming that its dependencies are healthy.', category: 'Services', risk: 'reversible', severity: 'low', requiresRestart: false, requiresElevation: true, requiresCheckpoint: true, estimatedDurationMinutes: 2, rollbackAvailable: true, verificationDescription: 'Confirm the service starts and remains healthy.', findingIds: ['finding-service'] },
];

function mockResult(): ScanResult {
  const findings = [mockFinding('finding-files', 'System file integrity needs attention', 'medium'), { ...mockFinding('finding-service', 'A Windows service is repeatedly failing', 'low'), category: 'Services', actionIds: ['action-service'] }];
  const modules: ScanModule[] = [
    { id: 'system', label: 'System integrity', status: 'complete', progress: 100, findingCount: 1, durationMs: 1450, summary: 'One repairable inconsistency found' },
    { id: 'events', label: 'Event logs', status: 'complete', progress: 100, findingCount: 0, durationMs: 820, summary: 'No correlated critical events' },
    { id: 'services', label: 'Services', status: 'warning', progress: 100, findingCount: 1, durationMs: 530, summary: 'One service needs attention' },
    { id: 'storage', label: 'Storage', status: 'complete', progress: 100, findingCount: 0, durationMs: 760, summary: 'Storage checks passed' },
    { id: 'security', label: 'Security posture', status: 'complete', progress: 100, findingCount: 0, durationMs: 610, summary: 'Core protections enabled' },
  ];
  const summary = { ...emptySummary(), totalFindings: findings.length, actionableFindings: findings.length, mediumFindings: 1, lowFindings: 1, healthScore: calculateHealthScore(findings), unresolvedFindings: findings.length };
  return { contractVersion: 1, scanId: `mock-${Date.now()}`, startedAt: new Date(Date.now() - 2400).toISOString(), completedAt: new Date().toISOString(), durationMs: 2400, elevated: false, modules, findings, actions: MOCK_ACTIONS, summary, limitations: ['Browser preview uses representative sample data.'] };
}

function createMockBridge(): DiagnosticBridge {
  return {
    async startScan(_request, onEvent) {
      const scanId = `mock-${Date.now()}`;
      onEvent({ kind: 'scan-started', scanId, startedAt: new Date().toISOString(), elevated: false });
      const modules = [
        { id: 'system', label: 'System integrity' },
        { id: 'events', label: 'Event logs' },
        { id: 'services', label: 'Services' },
        { id: 'storage', label: 'Storage' },
        { id: 'security', label: 'Security posture' },
      ];
      for (const module of modules) {
        const { id: moduleId, label } = module;
        onEvent({ kind: 'module-started', scanId, moduleId, label });
        await delay(240);
        onEvent({ kind: 'module-progress', scanId, moduleId, progress: 55, message: 'Collecting evidence…' });
        await delay(260);
        onEvent({ kind: 'module-completed', scanId, module: { id: moduleId, label, status: 'complete', progress: 100, findingCount: 0, durationMs: 500 } });
      }
      const result = mockResult();
      onEvent({ kind: 'scan-completed', scanId, result });
      return result;
    },
    async cancelScan() { await delay(50); },
    async executeRepairs(actionIds, onEvent) {
      const batchId = `mock-repair-${Date.now()}`;
      const startedAt = new Date().toISOString();
      const executions: RepairExecution[] = [];
      for (const actionId of actionIds) {
        const action = MOCK_ACTIONS.find((item) => item.id === actionId) ?? MOCK_ACTIONS[0]!;
        const execution: RepairExecution = { actionId, title: action.title, status: 'running', startedAt: new Date().toISOString(), message: 'Running approved operation…' };
        executions.push(execution);
        onEvent({ kind: 'repair-progress', batchId, execution, message: execution.message });
        await delay(700);
        const completed: RepairExecution = { ...execution, status: 'verified', completedAt: new Date().toISOString(), exitCode: 0, message: 'Operation completed successfully.', verification: 'fixed', verificationMessage: action.verificationDescription };
        executions[executions.length - 1] = completed;
        onEvent({ kind: 'repair-completed', batchId, execution: completed, message: completed.message });
      }
      const batch: RepairBatch = { contractVersion: 1, batchId, scanId: 'mock-scan', approvedActionIds: actionIds, startedAt, completedAt: new Date().toISOString(), executions, restorePointCreated: false, restorePointMessage: 'No restore point was needed for this sample repair.', restartRequired: false };
      return batch;
    },
    async listReports() { return []; },
    async getSettings() { return DEFAULT_SETTINGS; },
    async saveSettings(settings) { return settings; },
    async getServiceStatus() { return { installed: false, running: false, monitoringEnabled: false, message: 'Background monitoring is available in the desktop app.' }; },
    async installService() { return { installed: true, running: true, monitoringEnabled: true, message: 'Background monitoring enabled.' }; },
    async uninstallService() { return { installed: false, running: false, monitoringEnabled: false, message: 'Background monitoring disabled.' }; },
    async exportReport(format) { return { path: `C:\\Users\\Demo\\Documents\\Windows-System-Doctor-report.${format}`, format }; },
  };
}

export interface StoreActions {
  initialize(): Promise<void>;
  setView(view: AppView): void;
  startScan(): Promise<void>;
  cancelScan(): Promise<void>;
  selectFinding(findingId?: string): void;
  toggleAction(actionId: string): void;
  setActions(actionIds: string[]): void;
  executeRepairs(actionIds: string[], approval: RepairApproval): Promise<void>;
  updateSettings(settings: AppSettings): Promise<void>;
  exportReport(format: 'html' | 'json'): Promise<void>;
}

interface StoreContextValue {
  state: AppState;
  actions: StoreActions;
}

const StoreContext = createContext<StoreContextValue | undefined>(undefined);

export function AppStoreProvider({ children }: { children: ReactNode }) {
  const [state, dispatch] = useReducer(appReducer, initialState);
  const bridge = useMemo<DiagnosticBridge>(() => window.winDoctor ?? createMockBridge(), []);

  useEffect(() => {
    let active = true;
    void Promise.all([bridge.getSettings(), bridge.listReports()]).then(([settings, history]) => {
      if (active) dispatch({ type: 'initialized', settings, history, usingMock: !window.winDoctor });
    }).catch((error: unknown) => {
      if (active) dispatch({ type: 'error', message: error instanceof Error ? error.message : 'Unable to load application data.' });
    });
    return () => { active = false; };
  }, [bridge]);

  const actions = useMemo<StoreActions>(() => ({
    async initialize() {
      try {
        const [settings, history] = await Promise.all([bridge.getSettings(), bridge.listReports()]);
        dispatch({ type: 'initialized', settings, history, usingMock: !window.winDoctor });
      } catch (error) {
        dispatch({ type: 'error', message: error instanceof Error ? error.message : 'Unable to initialize the application.' });
      }
    },
    setView(view) { dispatch({ type: 'set-view', view }); },
    async startScan() {
      dispatch({ type: 'scan-start' });
      try {
        const request = { scope: state.settings.scanScope, includePerformanceSample: state.settings.includePerformanceSample, includeSecurityStatus: state.settings.includeSecurityStatus, includeCrashEvidence: state.settings.includeCrashEvidence };
        const result = await bridge.startScan(request, (event) => dispatch({ type: 'scan-event', event }));
        dispatch({ type: 'scan-complete', result });
      } catch (error) {
        dispatch({ type: 'scan-error', message: error instanceof Error ? error.message : 'The scan could not be completed.' });
      }
    },
    async cancelScan() {
      try {
        await bridge.cancelScan(state.scanId);
        dispatch({ type: 'scan-cancelled' });
      } catch (error) {
        dispatch({ type: 'scan-error', message: error instanceof Error ? error.message : 'The scan could not be cancelled.' });
      }
    },
    selectFinding(findingId) { dispatch({ type: 'select-finding', findingId }); },
    toggleAction(actionId) { dispatch({ type: 'toggle-action', actionId }); },
    setActions(actionIds) { dispatch({ type: 'set-actions', actionIds }); },
    async executeRepairs(actionIds, approval) {
      dispatch({ type: 'repair-start' });
      try {
        const batch = await bridge.executeRepairs(actionIds, (event) => dispatch({ type: 'repair-event', event }), approval);
        dispatch({ type: 'repair-complete', batch });
      } catch (error) {
        dispatch({ type: 'repair-error', message: error instanceof Error ? error.message : 'The repair run could not be completed.' });
      }
    },
    async updateSettings(settings) {
      try {
        const saved = await bridge.saveSettings(settings);
        dispatch({ type: 'settings-updated', settings: saved });
      } catch (error) {
        dispatch({ type: 'error', message: error instanceof Error ? error.message : 'Settings could not be saved.' });
      }
    },
    async exportReport(format) {
      try {
        const result = await bridge.exportReport(format);
        dispatch({ type: 'export-complete', path: result.path });
      } catch (error) {
        dispatch({ type: 'error', message: error instanceof Error ? error.message : 'The report could not be exported.' });
      }
    },
  }), [bridge, state.scanId, state.settings]);

  return createElement(StoreContext.Provider, { value: { state, actions } }, children);
}

export function useAppStore(): StoreContextValue {
  const context = useContext(StoreContext);
  if (!context) throw new Error('useAppStore must be used within AppStoreProvider.');
  return context;
}


