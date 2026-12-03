export const CONTRACT_VERSION = 1 as const;

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type Confidence = 'possible' | 'probable' | 'confirmed';
export type RiskLevel = 'safe' | 'reversible' | 'caution' | 'advanced' | 'manual';
export type ScanScope = 'quick' | 'standard' | 'comprehensive';
export type ModuleStatus = 'pending' | 'running' | 'complete' | 'warning' | 'failed' | 'skipped';
export type RepairStatus = 'pending' | 'approved' | 'running' | 'verified' | 'unchanged' | 'failed' | 'restart-required' | 'cancelled';
export type VerificationStatus = 'fixed' | 'improved' | 'unchanged' | 'worsened' | 'failed' | 'restart-required' | 'not-verifiable';

export interface Evidence {
  source: string;
  observed: string;
  interpretation: string;
  collectedAt: string;
  facts?: Record<string, string>;
}

export interface Finding {
  id: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  title: string;
  summary: string;
  impact: string;
  evidence: Evidence[];
  recommendation: string;
  actionIds: string[];
  manualOnly: boolean;
}

export interface RepairApproval {
  allowAdvanced: boolean;
  allowWithoutRestorePoint: boolean;
}

export interface RemediationAction {
  id: string;
  title: string;
  description: string;
  category: string;
  risk: RiskLevel;
  severity: Severity;
  requiresRestart: boolean;
  requiresElevation: boolean;
  requiresCheckpoint: boolean;
  estimatedDurationMinutes: number;
  rollbackAvailable: boolean;
  verificationDescription: string;
  findingIds: string[];
}

export interface ScanModule {
  id: string;
  label: string;
  status: ModuleStatus;
  progress: number;
  findingCount: number;
  durationMs?: number;
  summary?: string;
  error?: string;
  evidence?: Evidence[];
  notes?: string[];
}

export interface ScanSummary {
  totalFindings: number;
  actionableFindings: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  informationalFindings: number;
  healthScore: number;
  unresolvedFindings: number;
}

export interface ScanResult {
  contractVersion: typeof CONTRACT_VERSION;
  scanId: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  elevated: boolean;
  modules: ScanModule[];
  findings: Finding[];
  actions: RemediationAction[];
  summary: ScanSummary;
  limitations: string[];
}

export type RunEvent =
  | { kind: 'scan-started'; scanId: string; startedAt: string; elevated: boolean }
  | { kind: 'module-started'; scanId: string; moduleId: string; label: string }
  | { kind: 'module-progress'; scanId: string; moduleId: string; progress: number; message?: string }
  | { kind: 'module-completed'; scanId: string; module: ScanModule }
  | { kind: 'finding'; scanId: string; finding: Finding }
  | { kind: 'log'; scanId: string; level: 'info' | 'warning' | 'error'; message: string }
  | { kind: 'scan-completed'; scanId: string; result: ScanResult }
  | { kind: 'scan-failed'; scanId: string; error: string };

export interface ScanRequest {
  scope: ScanScope;
  includePerformanceSample: boolean;
  includeSecurityStatus: boolean;
  includeCrashEvidence: boolean;
}

export interface RepairExecution {
  actionId: string;
  title: string;
  status: RepairStatus;
  startedAt?: string;
  completedAt?: string;
  exitCode?: number;
  message: string;
  verification?: VerificationStatus;
  verificationMessage?: string;
  output?: string;
}

export interface RepairBatch {
  contractVersion: typeof CONTRACT_VERSION;
  batchId: string;
  scanId: string;
  approvedActionIds: string[];
  startedAt: string;
  completedAt?: string;
  executions: RepairExecution[];
  restorePointCreated: boolean;
  restorePointMessage: string;
  restartRequired: boolean;
}

export type RepairEvent =
  | {
      kind: 'repair-started' | 'repair-progress' | 'repair-completed' | 'repair-failed';
      batchId: string;
      execution?: RepairExecution;
      message: string;
    }
  | {
      kind: 'checkpoint';
      batchId: string;
      restorePointCreated: boolean;
      message: string;
    };

export interface StoredReport {
  scanId: string;
  completedAt: string;
  healthScore: number;
  summary: ScanSummary;
  findings: Finding[];
}

export interface AppSettings {
  scanScope: ScanScope;
  includePerformanceSample: boolean;
  includeSecurityStatus: boolean;
  includeCrashEvidence: boolean;
  backgroundMonitoring: boolean;
  retainReports: number;
  telemetryEnabled: false;
}

export interface ServiceStatus {
  installed: boolean;
  running: boolean;
  monitoringEnabled: boolean;
  lastSnapshotAt?: string;
  message: string;
}

export interface ExportResult {
  path: string;
  format: 'html' | 'json';
}

export interface DiagnosticBridge {
  startScan(request: ScanRequest, onEvent: (event: RunEvent) => void): Promise<ScanResult>;
  cancelScan(scanId?: string): Promise<void>;
  executeRepairs(actionIds: string[], onEvent: (event: RepairEvent) => void, approval: RepairApproval): Promise<RepairBatch>;
  listReports(): Promise<StoredReport[]>;
  getSettings(): Promise<AppSettings>;
  saveSettings(settings: AppSettings): Promise<AppSettings>;
  getServiceStatus(): Promise<ServiceStatus>;
  installService(): Promise<ServiceStatus>;
  uninstallService(): Promise<ServiceStatus>;
  exportReport(format: 'html' | 'json'): Promise<ExportResult>;
}

export function emptySummary(): ScanSummary {
  return {
    totalFindings: 0,
    actionableFindings: 0,
    criticalFindings: 0,
    highFindings: 0,
    mediumFindings: 0,
    lowFindings: 0,
    informationalFindings: 0,
    healthScore: 100,
    unresolvedFindings: 0,
  };
}

export function isRunEvent(value: unknown): value is RunEvent {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as { kind?: unknown; scanId?: unknown };
  return typeof candidate.kind === 'string' && typeof candidate.scanId === 'string';
}

export function isRepairEvent(value: unknown): value is RepairEvent {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as { kind?: unknown; batchId?: unknown; message?: unknown };
  return (
    typeof candidate.kind === 'string' &&
    typeof candidate.batchId === 'string' &&
    typeof candidate.message === 'string'
  );
}
