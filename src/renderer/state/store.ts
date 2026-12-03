import { createContext, createElement, useContext, useEffect, useMemo, useReducer, type ReactNode } from 'react';
import type {
  AppSettings,
  DiagnosticBridge,
  Finding,
  RemediationAction,
  RepairApproval,
  RepairBatch,
  RepairEvent,
  RepairExecution,
  RunEvent,
  ScanModule,
  ScanResult,
  ScanSummary,
  ServiceStatus,
  StoredReport,
} from '../../shared/contracts';
import { emptySummary } from '../../shared/contracts';
import { calculateHealthScore, sortFindings } from '../../shared/risk';

export type AppView = 'overview' | 'scan' | 'kernel' | 'findings' | 'plan' | 'repairs' | 'reports' | 'settings';
export type ScanStatus = 'idle' | 'scanning' | 'complete' | 'cancelled' | 'error';
export type RepairStatus = 'idle' | 'running' | 'complete' | 'cancelled' | 'error';
export type ThemeMode = 'dark' | 'light' | 'system';

export interface AppState {
  view: AppView;
  theme: ThemeMode;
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
  serviceStatus?: ServiceStatus | undefined;
  serviceBusy: boolean;
  summary: ScanSummary;
  usingMock: boolean;
  restorePointCreated: boolean;
  restorePointMessage: string;
  error?: string | undefined;
  notice?: string | undefined;
  exportPath?: string | undefined;
}

export type StoreAction =
  | { type: 'initialized'; settings: AppSettings; history: StoredReport[]; serviceStatus?: ServiceStatus; usingMock: boolean }
  | { type: 'set-view'; view: AppView }
  | { type: 'set-theme'; theme: ThemeMode }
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
  | { type: 'history-updated'; history: StoredReport[] }
  | { type: 'service-busy'; busy: boolean }
  | { type: 'service-status'; status: ServiceStatus; notice?: string }
  | { type: 'settings-updated'; settings: AppSettings }
  | { type: 'notice'; message?: string }
  | { type: 'error'; message?: string }
  | { type: 'export-complete'; path: string };

const THEME_STORAGE_KEY = 'win-doctor-theme';

function loadInitialTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'dark' || saved === 'light' || saved === 'system') return saved;
  } catch {
    // Ignore storage unavailability in non-DOM test environments.
  }
  return 'dark';
}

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
  theme: 'dark',
  scanStatus: 'idle',
  repairStatus: 'idle',
  modules: [],
  findings: [],
  actions: [],
  selectedActionIds: [],
  executions: [],
  history: [],
  settings: DEFAULT_SETTINGS,
  serviceBusy: false,
  summary: emptySummary(),
  usingMock: false,
  restorePointCreated: false,
  restorePointMessage: 'No restore point status is available.',
};

export function appReducer(state: AppState, action: StoreAction): AppState {
  switch (action.type) {
    case 'initialized':
      return {
        ...state,
        settings: action.settings,
        history: action.history,
        serviceStatus: action.serviceStatus ?? state.serviceStatus,
        usingMock: action.usingMock,
      };
    case 'set-view':
      return { ...state, view: action.view, error: undefined, notice: undefined };
    case 'set-theme':
      return { ...state, theme: action.theme };
    case 'scan-start':
      return {
        ...state,
        scanStatus: 'scanning',
        modules: [],
        findings: [],
        actions: [],
        selectedFindingId: undefined,
        selectedActionIds: [],
        executions: [],
        restorePointCreated: false,
        restorePointMessage: 'No restore point status is available.',
        error: undefined,
        notice: undefined,
        summary: emptySummary(),
      };
    case 'scan-event': {
      const event = action.event;
      if (event.kind === 'scan-started') return { ...state, scanId: event.scanId };
      if (event.kind === 'module-started') {
        return {
          ...state,
          modules: upsertModule(state.modules, {
            id: event.moduleId,
            label: event.label,
            status: 'running',
            progress: 0,
            findingCount: 0,
          }),
        };
      }
      if (event.kind === 'module-progress') {
        return {
          ...state,
          modules: upsertModule(
            state.modules,
            {
              id: event.moduleId,
              label: '',
              status: 'running',
              progress: event.progress,
              findingCount: 0,
            },
            event.message,
          ),
        };
      }
      if (event.kind === 'module-completed') {
        return { ...state, modules: upsertModule(state.modules, event.module) };
      }
      if (event.kind === 'finding') {
        return { ...state, findings: upsertFinding(state.findings, event.finding) };
      }
      return state;
    }
    case 'scan-complete': {
      const sorted = sortFindings(action.result.findings);
      return {
        ...state,
        scanStatus: 'complete',
        scanId: action.result.scanId,
        modules: action.result.modules,
        findings: sorted,
        actions: action.result.actions,
        selectedFindingId: sorted[0]?.id,
        summary: action.result.summary,
        view: sorted.length > 0 ? 'findings' : 'kernel',
      };
    }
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
      return {
        ...state,
        repairStatus: 'running',
        executions: [],
        restorePointCreated: false,
        restorePointMessage: 'Waiting for restore point status.',
        error: undefined,
        notice: undefined,
      };
    case 'repair-event':
      if (action.event.kind === 'checkpoint') {
        return {
          ...state,
          restorePointCreated: action.event.restorePointCreated,
          restorePointMessage: action.event.message,
        };
      }
      if (action.event.execution) {
        return { ...state, executions: upsertExecution(state.executions, action.event.execution) };
      }
      return state;
    case 'repair-complete':
      return {
        ...state,
        repairStatus: 'complete',
        executions: action.batch.executions,
        restorePointCreated: action.batch.restorePointCreated,
        restorePointMessage: action.batch.restorePointMessage,
        view: 'repairs',
        notice: action.batch.restartRequired
          ? 'Repairs finished. A Windows restart is required to complete some changes.'
          : 'Repairs completed and verification results are ready.',
      };
    case 'repair-error':
      return { ...state, repairStatus: 'error', error: action.message };
    case 'repair-cancelled':
      return {
        ...state,
        repairStatus: 'cancelled',
        notice: 'Repair run cancelled. Completed actions remain listed for review.',
      };
    case 'history-updated':
      return { ...state, history: action.history };
    case 'service-busy':
      return { ...state, serviceBusy: action.busy };
    case 'service-status':
      return {
        ...state,
        serviceBusy: false,
        serviceStatus: action.status,
        notice: action.notice ?? state.notice,
      };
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
    evidence: [
      {
        source: 'System file checker',
        observed: 'Repairable file records detected',
        interpretation: 'The operating system image does not fully match its expected state.',
        collectedAt: new Date().toISOString(),
      },
    ],
    recommendation: 'Run the supported system image repair, then scan protected files and verify the result.',
    actionIds: ['action-sfc'],
    manualOnly: false,
  };
}

const MOCK_ACTIONS: RemediationAction[] = [
  {
    id: 'action-sfc',
    title: 'Repair Windows system files',
    description: 'Use supported Windows tooling to repair protected operating system files.',
    category: 'System integrity',
    risk: 'safe',
    severity: 'medium',
    requiresRestart: false,
    requiresElevation: true,
    requiresCheckpoint: true,
    estimatedDurationMinutes: 12,
    rollbackAvailable: false,
    verificationDescription: 'Re-scan protected files and confirm no corruption remains.',
    findingIds: ['finding-files'],
  },
  {
    id: 'action-service',
    title: 'Restart service: wuauserv',
    description: 'Restart the service after confirming that its dependencies are healthy.',
    category: 'Services',
    risk: 'reversible',
    severity: 'low',
    requiresRestart: false,
    requiresElevation: true,
    requiresCheckpoint: true,
    estimatedDurationMinutes: 2,
    rollbackAvailable: true,
    verificationDescription: 'Confirm the service starts and remains healthy.',
    findingIds: ['finding-service'],
  },
];

function mockResult(): ScanResult {
  const now = new Date().toISOString();
  const findings = [
    mockFinding('finding-files', 'System file integrity needs attention', 'medium'),
    {
      ...mockFinding('finding-service', 'Windows service wuauserv reported a failure', 'low'),
      category: 'Services',
      actionIds: ['action-service'],
    },
  ];
  const modules: ScanModule[] = [
    {
      id: 'system',
      label: 'System and boot state',
      status: 'complete',
      progress: 100,
      findingCount: 1,
      durationMs: 920,
      summary: 'Windows 11 Pro · Boot posture hardened',
      evidence: [
        {
          source: 'Kernel boot, integrity & pending reboot posture',
          observed: 'Boot options: default; HVCI=enabled, VBS=enabled, driver blocklist=enabled, Driver Verifier=inactive, pending reboot=no.',
          interpretation: 'Kernel integrity policies are enforced.',
          collectedAt: now,
          facts: {
            boot_options: 'NOEXECUTE=OPTIN',
            test_signing: 'false',
            kernel_debug: 'false',
            no_integrity_checks: 'false',
            safe_boot: 'false',
            hvci_enabled: 'enabled',
            vbs_enabled: 'enabled',
            vulnerable_driver_blocklist: 'enabled',
            driver_verifier_active: 'false',
            driver_verifier_targets: '',
            pending_reboot: 'false',
            pending_reboot_reasons: 'none',
          },
        },
      ],
    },
    {
      id: 'drivers',
      label: 'Drivers and firmware',
      status: 'complete',
      progress: 100,
      findingCount: 0,
      durationMs: 680,
      summary: '188 Ring-0 drivers loaded (preview)',
      evidence: [
        {
          source: 'Loaded Ring-0 kernel modules',
          observed: 'Enumerated 188 loaded kernel modules via EnumDeviceDrivers (6 outside System32\\drivers).',
          interpretation: 'Core kernel drivers loaded.',
          collectedAt: now,
          facts: {
            loaded_driver_count: '188',
            non_system32_driver_count: '6',
            non_system32_drivers: 'nvlddmkm.sys@0xfffff80312000000, WdFilter.sys@0xfffff80314100000',
            non_system32_paths: 'nvlddmkm.sys (C:\\Windows\\System32\\DriverStore\\FileRepository\\nvlddmkm.sys); WdFilter.sys (C:\\Windows\\System32\\drivers\\WdFilter.sys)',
          },
        },
      ],
    },
    {
      id: 'memory_crash',
      label: 'Memory and crash evidence',
      status: 'complete',
      progress: 100,
      findingCount: 0,
      durationMs: 410,
      summary: 'Commit 38% · Nonpaged pool 212 MB',
      evidence: [
        {
          source: 'Kernel pool, commit charge & handles',
          observed: 'Commit charge 38%, kernel nonpaged pool 212 MB, paged pool 468 MB, handles 84210.',
          interpretation: 'Kernel memory pools within normal envelope.',
          collectedAt: now,
          facts: {
            kernel_nonpaged_mb: '212',
            kernel_paged_mb: '468',
            kernel_total_mb: '680',
            system_cache_mb: '3840',
            commit_percent: '38',
            commit_total_bytes: '13099650252',
            commit_limit_bytes: '34359738368',
            handle_count: '84210',
            thread_count: '3240',
            process_count: '218',
            uptime_seconds: '21600',
          },
        },
      ],
    },
    { id: 'events', label: 'Windows event logs', status: 'complete', progress: 100, findingCount: 0, durationMs: 580, summary: 'No correlated critical events' },
    { id: 'services', label: 'Windows services', status: 'warning', progress: 100, findingCount: 1, durationMs: 530, summary: 'One service needs attention' },
    { id: 'storage', label: 'Storage and disks', status: 'complete', progress: 100, findingCount: 0, durationMs: 460, summary: 'Storage checks passed' },
    { id: 'security', label: 'Security enforcement', status: 'complete', progress: 100, findingCount: 0, durationMs: 510, summary: 'Defender, TPM, Secure Boot active' },
  ];
  const summary = {
    ...emptySummary(),
    totalFindings: findings.length,
    actionableFindings: findings.length,
    mediumFindings: 1,
    lowFindings: 1,
    healthScore: calculateHealthScore(findings),
    unresolvedFindings: findings.length,
  };
  return {
    contractVersion: 1,
    scanId: `mock-${Date.now()}`,
    startedAt: new Date(Date.now() - 2400).toISOString(),
    completedAt: now,
    durationMs: 2400,
    elevated: false,
    modules,
    findings,
    actions: MOCK_ACTIONS,
    summary,
    limitations: ['Browser preview uses representative sample data.'],
  };
}

function createMockBridge(): DiagnosticBridge {
  return {
    async startScan(_request, onEvent) {
      const scanId = `mock-${Date.now()}`;
      onEvent({ kind: 'scan-started', scanId, startedAt: new Date().toISOString(), elevated: false });
      const modules = [
        { id: 'system', label: 'System and boot state' },
        { id: 'drivers', label: 'Drivers and firmware' },
        { id: 'memory_crash', label: 'Memory and crash evidence' },
        { id: 'events', label: 'Windows event logs' },
        { id: 'services', label: 'Windows services' },
        { id: 'storage', label: 'Storage and disks' },
        { id: 'security', label: 'Security enforcement' },
      ];
      for (const module of modules) {
        onEvent({ kind: 'module-started', scanId, moduleId: module.id, label: module.label });
        await delay(180);
        onEvent({ kind: 'module-progress', scanId, moduleId: module.id, progress: 55, message: 'Collecting evidence…' });
        await delay(180);
        onEvent({
          kind: 'module-completed',
          scanId,
          module: { id: module.id, label: module.label, status: 'complete', progress: 100, findingCount: 0, durationMs: 360 },
        });
      }
      const result = mockResult();
      onEvent({ kind: 'scan-completed', scanId, result });
      return result;
    },
    async cancelScan() {
      await delay(50);
    },
    async executeRepairs(actionIds, onEvent) {
      const batchId = `mock-repair-${Date.now()}`;
      const startedAt = new Date().toISOString();
      const executions: RepairExecution[] = [];
      for (const actionId of actionIds) {
        const action = MOCK_ACTIONS.find((item) => item.id === actionId) ?? MOCK_ACTIONS[0]!;
        const execution: RepairExecution = {
          actionId,
          title: action.title,
          status: 'running',
          startedAt: new Date().toISOString(),
          message: 'Running approved operation…',
        };
        executions.push(execution);
        onEvent({ kind: 'repair-progress', batchId, execution, message: execution.message });
        await delay(700);
        const completed: RepairExecution = {
          ...execution,
          status: 'verified',
          completedAt: new Date().toISOString(),
          exitCode: 0,
          message: 'Operation completed successfully.',
          verification: 'fixed',
          verificationMessage: action.verificationDescription,
        };
        executions[executions.length - 1] = completed;
        onEvent({ kind: 'repair-completed', batchId, execution: completed, message: completed.message });
      }
      return {
        contractVersion: 1,
        batchId,
        scanId: 'mock-scan',
        approvedActionIds: actionIds,
        startedAt,
        completedAt: new Date().toISOString(),
        executions,
        restorePointCreated: false,
        restorePointMessage: 'No restore point was needed for this sample repair.',
        restartRequired: false,
      };
    },
    async listReports() {
      return [];
    },
    async getSettings() {
      return DEFAULT_SETTINGS;
    },
    async saveSettings(settings) {
      return settings;
    },
    async getServiceStatus() {
      return {
        installed: false,
        running: false,
        monitoringEnabled: false,
        message: 'Background monitoring service is available in the desktop app.',
      };
    },
    async installService() {
      return {
        installed: true,
        running: true,
        monitoringEnabled: true,
        message: 'Background monitoring service installed and running.',
      };
    },
    async uninstallService() {
      return {
        installed: false,
        running: false,
        monitoringEnabled: false,
        message: 'Background monitoring service removed.',
      };
    },
    async exportReport(format) {
      return { path: `C:\\Users\\Demo\\Documents\\Windows-System-Doctor-report.${format}`, format };
    },
  };
}

export interface StoreActions {
  initialize(): Promise<void>;
  setView(view: AppView): void;
  setTheme(theme: ThemeMode): void;
  startScan(): Promise<void>;
  cancelScan(): Promise<void>;
  selectFinding(findingId?: string): void;
  toggleAction(actionId: string): void;
  setActions(actionIds: string[]): void;
  executeRepairs(actionIds: string[], approval: RepairApproval): Promise<void>;
  updateSettings(settings: AppSettings): Promise<void>;
  refreshServiceStatus(): Promise<void>;
  installService(): Promise<void>;
  uninstallService(): Promise<void>;
  exportReport(format: 'html' | 'json'): Promise<void>;
}

interface StoreContextValue {
  state: AppState;
  actions: StoreActions;
}

const StoreContext = createContext<StoreContextValue | undefined>(undefined);

export function AppStoreProvider({ children }: { children: ReactNode }) {
  const [state, dispatch] = useReducer(appReducer, initialState, (base) => ({
    ...base,
    theme: loadInitialTheme(),
  }));
  const bridge = useMemo<DiagnosticBridge>(() => window.winDoctor ?? createMockBridge(), []);

  useEffect(() => {
    document.documentElement.dataset.theme = state.theme;
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, state.theme);
    } catch {
      // Ignore storage persistence failures.
    }
  }, [state.theme]);

  useEffect(() => {
    let active = true;
    void Promise.all([bridge.getSettings(), bridge.listReports(), bridge.getServiceStatus()])
      .then(([settings, history, serviceStatus]) => {
        if (active) {
          dispatch({
            type: 'initialized',
            settings,
            history,
            serviceStatus,
            usingMock: !window.winDoctor,
          });
        }
      })
      .catch((error: unknown) => {
        if (active) {
          dispatch({
            type: 'error',
            message: error instanceof Error ? error.message : 'Unable to load application data.',
          });
        }
      });
    return () => {
      active = false;
    };
  }, [bridge]);

  const actions = useMemo<StoreActions>(
    () => ({
      async initialize() {
        try {
          const [settings, history, serviceStatus] = await Promise.all([
            bridge.getSettings(),
            bridge.listReports(),
            bridge.getServiceStatus(),
          ]);
          dispatch({
            type: 'initialized',
            settings,
            history,
            serviceStatus,
            usingMock: !window.winDoctor,
          });
        } catch (error) {
          dispatch({
            type: 'error',
            message: error instanceof Error ? error.message : 'Unable to initialize the application.',
          });
        }
      },
      setView(view) {
        dispatch({ type: 'set-view', view });
      },
      setTheme(theme) {
        dispatch({ type: 'set-theme', theme });
      },
      async startScan() {
        dispatch({ type: 'scan-start' });
        try {
          const request = {
            scope: state.settings.scanScope,
            includePerformanceSample: state.settings.includePerformanceSample,
            includeSecurityStatus: state.settings.includeSecurityStatus,
            includeCrashEvidence: state.settings.includeCrashEvidence,
          };
          const result = await bridge.startScan(request, (event) => dispatch({ type: 'scan-event', event }));
          dispatch({ type: 'scan-complete', result });
          const history = await bridge.listReports().catch(() => undefined);
          if (history) dispatch({ type: 'history-updated', history });
        } catch (error) {
          dispatch({
            type: 'scan-error',
            message: error instanceof Error ? error.message : 'The scan could not be completed.',
          });
        }
      },
      async cancelScan() {
        try {
          await bridge.cancelScan(state.scanId);
          dispatch({ type: 'scan-cancelled' });
        } catch (error) {
          dispatch({
            type: 'scan-error',
            message: error instanceof Error ? error.message : 'The scan could not be cancelled.',
          });
        }
      },
      selectFinding(findingId) {
        dispatch({ type: 'select-finding', findingId });
      },
      toggleAction(actionId) {
        dispatch({ type: 'toggle-action', actionId });
      },
      setActions(actionIds) {
        dispatch({ type: 'set-actions', actionIds });
      },
      async executeRepairs(actionIds, approval) {
        dispatch({ type: 'repair-start' });
        try {
          const batch = await bridge.executeRepairs(
            actionIds,
            (event) => dispatch({ type: 'repair-event', event }),
            approval,
          );
          dispatch({ type: 'repair-complete', batch });
        } catch (error) {
          dispatch({
            type: 'repair-error',
            message: error instanceof Error ? error.message : 'The repair run could not be completed.',
          });
        }
      },
      async updateSettings(settings) {
        try {
          const saved = await bridge.saveSettings(settings);
          dispatch({ type: 'settings-updated', settings: saved });
        } catch (error) {
          dispatch({
            type: 'error',
            message: error instanceof Error ? error.message : 'Settings could not be saved.',
          });
        }
      },
      async refreshServiceStatus() {
        dispatch({ type: 'service-busy', busy: true });
        try {
          const status = await bridge.getServiceStatus();
          dispatch({ type: 'service-status', status });
        } catch (error) {
          dispatch({ type: 'service-busy', busy: false });
          dispatch({
            type: 'error',
            message: error instanceof Error ? error.message : 'Unable to query monitoring service status.',
          });
        }
      },
      async installService() {
        dispatch({ type: 'service-busy', busy: true });
        try {
          const status = await bridge.installService();
          dispatch({ type: 'service-status', status, notice: status.message });
        } catch (error) {
          dispatch({ type: 'service-busy', busy: false });
          dispatch({
            type: 'error',
            message: error instanceof Error ? error.message : 'Unable to install monitoring service.',
          });
        }
      },
      async uninstallService() {
        dispatch({ type: 'service-busy', busy: true });
        try {
          const status = await bridge.uninstallService();
          dispatch({ type: 'service-status', status, notice: status.message });
        } catch (error) {
          dispatch({ type: 'service-busy', busy: false });
          dispatch({
            type: 'error',
            message: error instanceof Error ? error.message : 'Unable to remove monitoring service.',
          });
        }
      },
      async exportReport(format) {
        try {
          const result = await bridge.exportReport(format);
          dispatch({ type: 'export-complete', path: result.path });
        } catch (error) {
          dispatch({
            type: 'error',
            message: error instanceof Error ? error.message : 'The report could not be exported.',
          });
        }
      },
    }),
    [bridge, state.scanId, state.settings],
  );

  return createElement(StoreContext.Provider, { value: { state, actions } }, children);
}

export function useAppStore(): StoreContextValue {
  const context = useContext(StoreContext);
  if (!context) throw new Error('useAppStore must be used within AppStoreProvider.');
  return context;
}
