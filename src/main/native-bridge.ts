import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { access, mkdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { app } from 'electron';
import {
  CONTRACT_VERSION,
  type Finding,
  type RemediationAction,
  type RepairBatch,
  type RepairEvent,
  type RepairApproval,
  type RepairExecution,
  type RunEvent,
  type ScanModule,
  type ScanRequest,
  type ScanResult,
} from '../shared/contracts';
import { calculateHealthScore } from '../shared/risk';
import { ElevationBroker, type ElevatedRun } from './elevation';
import type { ReportStore } from './report-store';

type UnknownRecord = Record<string, unknown>;

const MODULE_LABELS: Record<string, string> = {
  system: 'System and boot state',
  events: 'Windows event logs',
  drivers: 'Drivers and firmware',
  devices: 'Devices and PnP',
  storage: 'Storage and disks',
  memory_crash: 'Memory and crash evidence',
  security: 'Security enforcement',
  network: 'Network stack',
  services: 'Windows services',
  performance: 'Performance sample',
};

function record(value: unknown): UnknownRecord {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as UnknownRecord)
    : {};
}

function value(input: unknown, ...keys: string[]): unknown {
  const item = record(input);
  for (const key of keys) {
    if (item[key] !== undefined) return item[key];
  }
  return undefined;
}

function stringValue(input: unknown, fallback: string, ...keys: string[]): string {
  const result = value(input, ...keys);
  return typeof result === 'string' ? result : fallback;
}

function numberValue(input: unknown, fallback: number, ...keys: string[]): number {
  const result = value(input, ...keys);
  return typeof result === 'number' && Number.isFinite(result) ? result : fallback;
}

function booleanValue(input: unknown, fallback: boolean, ...keys: string[]): boolean {
  const result = value(input, ...keys);
  return typeof result === 'boolean' ? result : fallback;
}

function arrayValue(input: unknown, ...keys: string[]): unknown[] {
  const result = value(input, ...keys);
  return Array.isArray(result) ? result : [];
}

function stringArray(input: unknown, ...keys: string[]): string[] {
  return arrayValue(input, ...keys).filter((item): item is string => typeof item === 'string');
}

function moduleLabel(id: string): string {
  return MODULE_LABELS[id] ?? id.replaceAll('_', ' ');
}

function normalizeSeverity(input: unknown): Finding['severity'] {
  const severity = stringValue(input, 'info', 'severity').toLowerCase();
  if (severity === 'low' || severity === 'medium' || severity === 'high' || severity === 'critical') {
    return severity;
  }
  if (severity === 'informational' || severity === 'information') return 'info';
  return 'info';
}

function normalizeConfidence(input: unknown): Finding['confidence'] {
  const confidence = stringValue(input, 'possible', 'confidence').toLowerCase();
  if (confidence === 'possible' || confidence === 'probable' || confidence === 'confirmed') {
    return confidence;
  }
  if (confidence === 'low') return 'possible';
  if (confidence === 'medium') return 'probable';
  if (confidence === 'high') return 'confirmed';
  return 'possible';
}

function normalizeRisk(input: unknown): RemediationAction['risk'] {
  const risk = stringValue(input, 'safe', 'risk').toLowerCase();
  if (risk === 'safe' || risk === 'reversible' || risk === 'caution' || risk === 'advanced' || risk === 'manual') {
    return risk;
  }
  return 'safe';
}

function normalizeModule(input: unknown): ScanModule {
  const id = stringValue(input, 'unknown', 'id', 'module', 'module_id', 'moduleId');
  const rawStatus = stringValue(input, 'complete', 'status');
  const status: ScanModule['status'] =
    rawStatus === 'partial' || rawStatus === 'warning'
      ? 'warning'
      : rawStatus === 'failed'
        ? 'failed'
        : rawStatus === 'running'
          ? 'running'
          : rawStatus === 'pending'
            ? 'pending'
            : rawStatus === 'skipped'
              ? 'skipped'
              : 'complete';
  const notes = stringArray(input, 'notes');
  const summary = stringValue(input, notes.join('; '), 'summary');
  const rawEvidence = arrayValue(input, 'evidence');
  const evidence = rawEvidence.length ? rawEvidence.map(normalizeEvidence) : undefined;
  const module: ScanModule = {
    id,
    label: stringValue(input, moduleLabel(id), 'label', 'name'),
    status,
    progress: Math.max(0, Math.min(100, numberValue(input, 100, 'progress'))),
    findingCount: numberValue(input, 0, 'finding_count', 'findingCount'),
  };
  const duration = value(input, 'duration_ms', 'durationMs');
  const error = value(input, 'error');
  if (typeof duration === 'number') module.durationMs = duration;
  if (summary) module.summary = summary;
  if (typeof error === 'string') module.error = error;
  if (evidence && evidence.length > 0) module.evidence = evidence;
  if (notes.length > 0) module.notes = notes;
  return module;
}

function normalizeEvidence(input: unknown): Finding['evidence'][number] {
  const raw = record(input);
  const module = stringValue(raw, 'unknown', 'module');
  const rawFacts = record(value(raw, 'facts'));
  const facts: Record<string, string> = {};
  for (const [key, fact] of Object.entries(rawFacts)) {
    if (fact !== undefined && fact !== null) {
      facts[key] = String(fact);
    }
  }
  const factSummary = Object.entries(facts)
    .map(([key, fact]) => `${key}: ${fact}`)
    .join('; ');
  const item: Finding['evidence'][number] = {
    source: stringValue(raw, moduleLabel(module), 'source', 'title', 'module'),
    observed: stringValue(raw, 'No observation was recorded.', 'observed', 'observation'),
    interpretation: stringValue(raw, factSummary || 'No additional interpretation was recorded.', 'interpretation'),
    collectedAt: stringValue(raw, new Date().toISOString(), 'collected_at', 'collectedAt', 'observed_at'),
  };
  if (Object.keys(facts).length > 0) {
    item.facts = facts;
  }
  return item;
}

function addEvidenceToCatalog(
  catalog: Map<string, Finding['evidence'][number]>,
  modules: unknown[],
): void {
  for (const module of modules) {
    for (const evidence of arrayValue(module, 'evidence')) {
      const id = stringValue(evidence, '', 'id');
      if (id) catalog.set(id, normalizeEvidence(evidence));
    }
  }
}

function buildEvidenceCatalog(modules: unknown[]): Map<string, Finding['evidence'][number]> {
  const catalog = new Map<string, Finding['evidence'][number]>();
  addEvidenceToCatalog(catalog, modules);
  return catalog;
}

function inferFindingCategory(id: string): string {
  if (id.includes('service-')) return 'services';
  if (id.includes('driver-') || id.includes('kernel-') || id.includes('live-kernel-') || id.includes('pending-reboot') || id.includes('gpu-tdr')) {
    return 'drivers';
  }
  if (id.includes('firewall-') || id.includes('defender-') || id.includes('code-integrity')) return 'security';
  if (id.includes('storage-') || id.includes('dirty-volume') || id.includes('low-space')) return 'storage';
  if (id.includes('network-')) return 'network';
  if (id.includes('device-')) return 'devices';
  if (id.includes('memory-') || id.includes('unexpected-shutdown')) return 'memory_crash';
  if (id.includes('whea')) return 'events';
  if (id.includes('performance')) return 'performance';
  return 'system';
}

function normalizeFinding(
  input: unknown,
  evidenceCatalog: ReadonlyMap<string, Finding['evidence'][number]> = new Map(),
): Finding {
  const raw = record(input);
  const directEvidence = arrayValue(raw, 'evidence').map(normalizeEvidence);
  const evidenceIds = stringArray(raw, 'evidence_ids', 'evidenceIds');
  const linkedEvidence = evidenceIds
    .map((id) => evidenceCatalog.get(id))
    .filter((item): item is Finding['evidence'][number] => item !== undefined);
  const id = stringValue(input, 'unknown-finding', 'id');
  const module = stringValue(raw, inferFindingCategory(id), 'category', 'module');
  return {
    id,
    category: moduleLabel(module),
    severity: normalizeSeverity(raw),
    confidence: normalizeConfidence(raw),
    title: stringValue(input, 'System finding', 'title'),
    summary: stringValue(input, 'No additional details were provided.', 'summary', 'description'),
    impact: stringValue(raw, 'The effect on this system has not been quantified.', 'impact'),
    evidence: directEvidence.length ? directEvidence : linkedEvidence,
    recommendation: stringValue(
      raw,
      'Review the observed evidence and consider only the approved remediation actions shown below.',
      'recommendation',
    ),
    actionIds: stringArray(raw, 'action_ids', 'actionIds', 'recommended_action_ids', 'recommendedActionIds'),
    manualOnly: booleanValue(raw, false, 'manual_only', 'manualOnly'),
  };
}

function inferActionCategory(id: string): string {
  if (id.startsWith('service-restart:')) return 'Services';
  if (id.startsWith('device-restart:')) return 'Devices';
  if (id.includes('dism') || id.includes('sfc')) return 'System integrity';
  if (id.includes('chkdsk')) return 'Storage';
  if (id.includes('dns') || id.includes('netsh')) return 'Network';
  if (id.includes('defender')) return 'Security';
  return 'System';
}

function normalizeAction(input: unknown): RemediationAction {
  const id = stringValue(input, 'unknown-action', 'id', 'action_id', 'actionId');
  const durationSeconds = numberValue(input, 300, 'estimated_duration_seconds', 'estimatedDurationSeconds');
  const durationMinutes = numberValue(
    input,
    Math.max(1, Math.ceil(durationSeconds / 60)),
    'estimated_duration_minutes',
    'estimatedDurationMinutes',
  );
  return {
    id,
    title: stringValue(input, 'Remediation action', 'title'),
    description: stringValue(input, 'No description was provided.', 'description'),
    category: stringValue(input, inferActionCategory(id), 'category'),
    risk: normalizeRisk(input),
    severity: normalizeSeverity(input),
    requiresRestart: booleanValue(input, false, 'requires_restart', 'requiresRestart'),
    requiresCheckpoint: booleanValue(input, false, 'requires_checkpoint', 'requiresCheckpoint'),
    requiresElevation: booleanValue(input, true, 'requires_elevation', 'requiresElevation'),
    estimatedDurationMinutes: durationMinutes,
    rollbackAvailable: booleanValue(input, false, 'rollback_available', 'rollbackAvailable'),
    verificationDescription: stringValue(
      input,
      'Recheck the affected subsystem.',
      'verification_description',
      'verificationDescription',
    ),
    findingIds: stringArray(input, 'finding_ids', 'findingIds', 'linked_finding_ids', 'linkedFindingIds'),
  };
}

function normalizeSummary(input: unknown, findings: Finding[]) {
  const raw = record(input);
  const counts = findings.reduce(
    (summary, finding) => {
      summary[finding.severity] += 1;
      return summary;
    },
    { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
  );
  return {
    totalFindings: numberValue(raw, findings.length, 'total_findings', 'totalFindings', 'finding_count'),
    actionableFindings: numberValue(
      raw,
      findings.filter((finding) => !finding.manualOnly && finding.actionIds.length > 0).length,
      'actionable_findings',
      'actionableFindings',
    ),
    criticalFindings: numberValue(raw, counts.critical, 'critical_findings', 'criticalFindings'),
    highFindings: numberValue(raw, counts.high, 'high_findings', 'highFindings'),
    mediumFindings: numberValue(raw, counts.medium, 'medium_findings', 'mediumFindings'),
    lowFindings: numberValue(raw, counts.low, 'low_findings', 'lowFindings'),
    informationalFindings: numberValue(raw, counts.info, 'informational_findings', 'informationalFindings'),
    healthScore: numberValue(raw, calculateHealthScore(findings), 'health_score', 'healthScore'),
    unresolvedFindings: numberValue(raw, findings.length, 'unresolved_findings', 'unresolvedFindings'),
  };
}

function isVerificationStatus(input: string): input is NonNullable<RepairExecution['verification']> {
  return ['fixed', 'improved', 'unchanged', 'worsened', 'restart-required', 'not-verifiable'].includes(input);
}

function normalizeVerification(input: unknown): NonNullable<RepairExecution['verification']> | undefined {
  const verification = stringValue(input, '', 'verification').toLowerCase();
  if (isVerificationStatus(verification)) return verification;
  if (verification === 'passed' || verification === 'verification_succeeded') return 'fixed';
  if (verification === 'improved') return 'improved';
  if (verification === 'unchanged' || verification === 'verification_failed') return 'unchanged';
  if (verification === 'worsened') return 'worsened';
  if (verification === 'requires_restart' || verification === 'requires-restart') return 'restart-required';
  if (verification === 'not_applicable' || verification === 'not-verifiable') return 'not-verifiable';
  return undefined;
}

function normalizeExecution(
  input: unknown,
  actionTitles: ReadonlyMap<string, string> = new Map(),
): RepairExecution {
  const raw = record(input);
  const actionId = stringValue(raw, 'unknown-action', 'action_id', 'actionId');
  const rawStatus = stringValue(raw, 'pending', 'status', 'state').toLowerCase();
  const status: RepairExecution['status'] =
    rawStatus === 'approved' || rawStatus === 'validated'
      ? 'approved'
      : rawStatus === 'started' || rawStatus === 'running' || rawStatus === 'succeeded'
        ? 'running'
        : rawStatus === 'verification_succeeded'
          ? 'verified'
          : rawStatus === 'failed' || rawStatus === 'timed_out' || rawStatus === 'verification_failed'
            ? 'failed'
            : rawStatus === 'requires_restart'
              ? 'restart-required'
              : rawStatus === 'cancelled'
                ? 'cancelled'
                : rawStatus === 'unchanged'
                  ? 'unchanged'
                  : 'pending';
  const execution: RepairExecution = {
    actionId,
    title: stringValue(raw, actionTitles.get(actionId) ?? 'Remediation action', 'title'),
    status,
    message: stringValue(raw, 'No status message was provided.', 'message'),
  };
  const startedAt = value(raw, 'started_at', 'startedAt');
  const completedAt = value(raw, 'completed_at', 'completedAt');
  const exitCode = value(raw, 'exit_code', 'exitCode');
  const verification = normalizeVerification(value(raw, 'verification'));
  const verificationMessage = value(raw, 'verification_message', 'verificationMessage');
  const output = value(raw, 'output');
  if (typeof startedAt === 'string') execution.startedAt = startedAt;
  if (typeof completedAt === 'string') execution.completedAt = completedAt;
  if (typeof exitCode === 'number') execution.exitCode = exitCode;
  if (verification) execution.verification = verification;
  if (typeof verificationMessage === 'string') execution.verificationMessage = verificationMessage;
  if (typeof output === 'string') execution.output = output.slice(-20_000);
  return execution;
}

function normalizeScanResult(input: unknown, fallbackScanId: string): ScanResult {
  const rawModules = arrayValue(input, 'modules');
  const evidenceCatalog = buildEvidenceCatalog(rawModules);
  const findings = arrayValue(input, 'findings').map((finding) => normalizeFinding(finding, evidenceCatalog));
  const actions = arrayValue(input, 'actions').map(normalizeAction);
  const startedAt = stringValue(input, new Date().toISOString(), 'started_at', 'startedAt');
  const completedAt = stringValue(input, new Date().toISOString(), 'completed_at', 'completedAt');
  const parsedDuration = numberValue(input, 0, 'duration_ms', 'durationMs');
  const derivedDuration = Math.max(0, Date.parse(completedAt) - Date.parse(startedAt));
  return {
    contractVersion: CONTRACT_VERSION,
    scanId: stringValue(input, fallbackScanId, 'scan_id', 'scanId', 'report_id', 'reportId'),
    startedAt,
    completedAt,
    durationMs: parsedDuration || derivedDuration,
    elevated: booleanValue(input, false, 'elevated'),
    modules: rawModules.map(normalizeModule),
    findings,
    actions,
    summary: normalizeSummary(value(input, 'summary'), findings),
    limitations: stringArray(input, 'limitations'),
  };
}

function normalizeScanEvent(
  rawValue: unknown,
  fallbackScanId: string,
  evidenceCatalog: ReadonlyMap<string, Finding['evidence'][number]> = new Map(),
): RunEvent | undefined {
  const raw = record(rawValue);
  const type = stringValue(raw, '', 'type', 'kind', 'event').toLowerCase().replaceAll('_', '-');
  const scanId = stringValue(raw, fallbackScanId, 'scan_id', 'scanId', 'report_id', 'reportId');
  switch (type) {
    case 'scan-started':
      return {
        kind: 'scan-started',
        scanId,
        startedAt: stringValue(raw, new Date().toISOString(), 'started_at', 'startedAt'),
        elevated: booleanValue(raw, false, 'elevated'),
      };
    case 'module-started': {
      const moduleId = stringValue(raw, 'unknown', 'module_id', 'moduleId', 'module');
      return {
        kind: 'module-started',
        scanId,
        moduleId,
        label: stringValue(raw, moduleLabel(moduleId), 'label'),
      };
    }
    case 'module-progress': {
      const moduleId = stringValue(raw, 'unknown', 'module_id', 'moduleId', 'module');
      const completed = numberValue(raw, 0, 'completed');
      const total = numberValue(raw, 0, 'total');
      const derivedProgress = total > 0 ? Math.round((completed / total) * 100) : 0;
      const event: RunEvent = {
        kind: 'module-progress',
        scanId,
        moduleId,
        progress: Math.max(0, Math.min(100, numberValue(raw, derivedProgress, 'progress'))),
      };
      const message = value(raw, 'message');
      if (typeof message === 'string') event.message = message;
      return event;
    }
    case 'module-completed':
      return {
        kind: 'module-completed',
        scanId,
        module: normalizeModule(value(raw, 'module', 'snapshot')),
      };
    case 'finding':
      return { kind: 'finding', scanId, finding: normalizeFinding(value(raw, 'finding'), evidenceCatalog) };
    case 'log': {
      const rawLevel = stringValue(raw, 'info', 'level');
      const level: 'info' | 'warning' | 'error' =
        rawLevel === 'error' ? 'error' : rawLevel === 'warning' ? 'warning' : 'info';
      return { kind: 'log', scanId, level, message: stringValue(raw, '', 'message') };
    }
    case 'scan-completed':
      return {
        kind: 'scan-completed',
        scanId,
        result: normalizeScanResult(value(raw, 'result'), scanId),
      };
    case 'error':
    case 'scan-failed':
      return {
        kind: 'scan-failed',
        scanId,
        error: stringValue(raw, 'The diagnostic worker reported an unknown error.', 'error', 'message'),
      };
    default:
      return undefined;
  }
}

const TERMINAL_REPAIR_STATUSES: ReadonlySet<RepairExecution['status']> = new Set([
  'verified',
  'unchanged',
  'restart-required',
  'failed',
  'cancelled',
]);

export interface RepairStreamValidation {
  batchId: string;
  approvedActionIds: readonly string[];
  eventCount: number;
  correlationMismatch: boolean;
  terminalEventSeen: boolean;
  executions: ReadonlyMap<string, RepairExecution>;
}

/**
 * Fail-closed validation of the elevated event stream. A repair is only
 * reported as completed when the stream proves that the run happened, that it
 * belongs to this batch, and that every approved action reached a final
 * status. An empty, truncated, or mismatched stream is rejected instead of
 * being reported as a successful repair.
 */
export function validateRepairStream(stream: RepairStreamValidation): string | undefined {
  if (stream.eventCount === 0) {
    return 'The elevated remediation worker produced no repair events; the result was rejected.';
  }
  if (stream.correlationMismatch) {
    return `The elevated remediation worker reported events that do not belong to repair batch ${stream.batchId}; the result was rejected.`;
  }
  if (!stream.terminalEventSeen) {
    return 'The elevated remediation worker did not report a completed repair; the result was rejected.';
  }
  const incomplete = stream.approvedActionIds.filter((actionId) => {
    const execution = stream.executions.get(actionId);
    return !execution || !TERMINAL_REPAIR_STATUSES.has(execution.status);
  });
  if (incomplete.length > 0) {
    return `The elevated remediation worker did not report a final result for: ${incomplete.join(', ')}.`;
  }
  return undefined;
}

export function normalizeRepairEvent(
  rawValue: unknown,
  fallbackBatchId: string,
  actionTitles: ReadonlyMap<string, string> = new Map(),
): RepairEvent | undefined {
  const raw = record(rawValue);
  const type = stringValue(raw, '', 'type', 'kind', 'event').toLowerCase().replaceAll('_', '-');
  const batchId = stringValue(raw, fallbackBatchId, 'batch_id', 'batchId', 'correlation_id');
  const message = stringValue(
    raw,
    type === 'repair-failed'
      ? 'The remediation failed.'
      : type === 'checkpoint'
        ? 'Restore point update.'
        : 'Remediation update.',
    'message',
  );
  let executionInput = value(raw, 'execution');
  if (type === 'repair-completed') {
    const result = record(value(raw, 'result'));
    executionInput = value(result, 'action') ?? result;
  }
  if (!executionInput && (type === 'repair-progress' || type === 'repair-started' || type === 'repair-failed')) {
    const actionId = stringValue(raw, 'unknown-action', 'action_id', 'actionId');
    executionInput = {
      action_id: actionId,
      title: actionTitles.get(actionId),
      status:
        value(raw, 'state') ??
        (type === 'repair-failed' ? 'failed' : type === 'repair-started' ? 'validated' : 'started'),
      message,
      started_at: type === 'repair-started' ? value(raw, 'timestamp') : undefined,
    };
  }
  const execution = executionInput ? normalizeExecution(executionInput, actionTitles) : undefined;
  if (type === 'checkpoint') {
    return {
      kind: 'checkpoint',
      batchId,
      restorePointCreated: booleanValue(raw, false, 'created'),
      message,
    };
  }
  if (type === 'action-state-changed') {
    const actionId = stringValue(raw, 'unknown-action', 'action_id', 'actionId');
    const progressExecution = normalizeExecution(
      {
        action_id: actionId,
        state: stringValue(raw, '', 'state', 'status'),
        message,
      },
      actionTitles,
    );
    return { kind: 'repair-progress', batchId, message, execution: progressExecution };
  }
  if (type === 'repair-started' || type === 'repair-progress' || type === 'repair-completed' || type === 'repair-failed') {
    const event: RepairEvent = { kind: type, batchId, message };
    if (execution) event.execution = execution;
    return event;
  }
  return undefined;
}

function parseNdjson(content: string): unknown[] {
  return content
    .split(/\r?\n/u)
    .map((line) => line.trim())
    .filter(Boolean)
    .flatMap((line) => {
      try {
        return [JSON.parse(line) as unknown];
      } catch {
        return [];
      }
    });
}

async function fileExists(path: string): Promise<boolean> {
  try {
    await access(path);
    return true;
  } catch {
    return false;
  }
}

function nativeScope(scope: ScanRequest['scope']): 'quick' | 'core' | 'full' {
  if (scope === 'quick') return 'quick';
  if (scope === 'comprehensive') return 'full';
  return 'core';
}

function eventIdentity(rawValue: unknown): string {
  const raw = record(rawValue);
  const eventId = value(raw, 'event_id', 'eventId');
  if (typeof eventId === 'string') return eventId;
  const type = stringValue(raw, '', 'type', 'kind', 'event');
  const actionId = stringValue(raw, '', 'action_id', 'actionId');
  const timestamp = stringValue(raw, '', 'timestamp');
  return `${type}:${actionId}:${timestamp}`;
}

export class NativeBridge {
  private activeScan: ChildProcess | undefined;
  private latestResult?: ScanResult;
  private readonly elevation: ElevationBroker;

  constructor(private readonly reportStore: ReportStore, elevation?: ElevationBroker) {
    this.elevation = elevation ?? new ElevationBroker(this.helperPath());
  }

  helperPath(): string {
    if (app.isPackaged) return join(process.resourcesPath, 'win-doctor-helper.exe');
    const developmentRoot = app.getAppPath();
    const releasePath = resolve(developmentRoot, 'native/target/release/win-doctor-helper.exe');
    const debugPath = resolve(developmentRoot, 'native/target/debug/win-doctor-helper.exe');
    const resourcesPath = resolve(developmentRoot, 'resources/win-doctor-helper.exe');
    if (existsSync(releasePath)) return releasePath;
    if (existsSync(debugPath)) return debugPath;
    return resourcesPath;
  }

  async startScan(request: ScanRequest, onEvent: (event: RunEvent) => void): Promise<ScanResult> {
    const helperPath = this.helperPath();
    if (!(await fileExists(helperPath))) {
      throw new Error('The native diagnostic worker is missing. Rebuild the application or run "npm run build:native".');
    }

    const scanId = `scan-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    const runDirectory = this.reportStore.runDirectory(scanId);
    await mkdir(runDirectory, { recursive: true });
    const requestPath = join(runDirectory, 'scan-request.json');
    const outputPath = join(runDirectory, 'scan-output.ndjson');
    await writeFile(
      requestPath,
      JSON.stringify({
        protocol_version: CONTRACT_VERSION,
        correlation_id: scanId,
        request_id: scanId,
        scope: nativeScope(request.scope),
        include_performance_sample: request.includePerformanceSample,
        include_security_status: request.includeSecurityStatus,
        include_crash_evidence: request.includeCrashEvidence,
      }),
      'utf8',
    );

    const child = spawn(helperPath, ['scan', '--request', requestPath, '--output', outputPath], {
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    this.activeScan = child;

    let finalResult: ScanResult | undefined;
    let stderr = '';
    let stdoutBuffer = '';
    const seenEvents = new Set<string>();
    const evidenceCatalog = new Map<string, Finding['evidence'][number]>();

    const emitRaw = (rawValue: unknown): void => {
      const raw = record(rawValue);
      const type = stringValue(raw, '', 'type', 'kind', 'event');
      const candidate = type
        ? raw
        : Array.isArray(raw.findings) || Array.isArray(raw.modules)
          ? { type: 'scan_completed', result: raw }
          : raw;
      const identity = eventIdentity(candidate);
      if (seenEvents.has(identity)) return;
      seenEvents.add(identity);

      const snapshot = value(candidate, 'snapshot');
      if (snapshot) {
        addEvidenceToCatalog(evidenceCatalog, [snapshot]);
      }
      const result = value(candidate, 'result');
      if (result) {
        addEvidenceToCatalog(evidenceCatalog, arrayValue(result, 'modules'));
      } else if (Array.isArray(value(candidate, 'modules'))) {
        addEvidenceToCatalog(evidenceCatalog, arrayValue(candidate, 'modules'));
      }

      const event = normalizeScanEvent(candidate, scanId, evidenceCatalog);
      if (!event) return;
      if (event.kind === 'scan-completed') finalResult = event.result;
      onEvent(event);
    };

    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.stdout.on('data', (chunk: Buffer) => {
      stdoutBuffer += chunk.toString();
      const lines = stdoutBuffer.split(/\r?\n/u);
      stdoutBuffer = lines.pop() ?? '';
      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          emitRaw(JSON.parse(line) as unknown);
        } catch {
          // Ignore malformed progress lines; the final structured result remains authoritative.
        }
      }
    });

    const exitCode = await new Promise<number>((resolveExit, rejectExit) => {
      child.on('error', rejectExit);
      child.on('close', (code) => resolveExit(code ?? -1));
    });
    this.activeScan = undefined;

    if (stdoutBuffer.trim()) {
      try {
        emitRaw(JSON.parse(stdoutBuffer) as unknown);
      } catch {
        // The exit code and output file provide the final error details.
      }
    }
    const outputContent = await readFile(outputPath, 'utf8').catch(() => '');
    for (const raw of parseNdjson(outputContent)) emitRaw(raw);

    if (exitCode !== 0) {
      const error = stderr.trim() || `The native diagnostic worker exited with code ${exitCode}.`;
      onEvent({ kind: 'scan-failed', scanId, error });
      throw new Error(error);
    }
    if (!finalResult) {
      const error = 'The native diagnostic worker completed without producing a scan result.';
      onEvent({ kind: 'scan-failed', scanId, error });
      throw new Error(error);
    }

    this.latestResult = finalResult;
    await this.reportStore.saveScan(finalResult);
    return finalResult;
  }

  cancelScan(): void {
    this.activeScan?.kill();
    this.activeScan = undefined;
  }

  async executeRepairs(
    actionIds: string[],
    onEvent: (event: RepairEvent) => void,
    approval: RepairApproval,
  ): Promise<RepairBatch> {
    const knownActions = new Map((this.latestResult?.actions ?? []).map((action) => [action.id, action]));
    const approvedActionIds = actionIds.filter((id) => knownActions.has(id));
    if (approvedActionIds.length !== actionIds.length || approvedActionIds.length === 0) {
      throw new Error('One or more requested actions are not part of the current scan plan.');
    }
    const selectedActions = approvedActionIds.map((id) => knownActions.get(id)!);
    const includesAdvanced = selectedActions.some((action) => action.risk === 'advanced');
    if (includesAdvanced && !approval.allowAdvanced) {
      throw new Error('Advanced actions require a separate explicit confirmation.');
    }
    if (includesAdvanced && selectedActions.length !== 1) {
      throw new Error('Advanced actions must be approved and run separately from other repairs.');
    }
    const requiresCheckpoint = selectedActions.some((action) => action.requiresCheckpoint);
    if (requiresCheckpoint && !approval.allowWithoutRestorePoint) {
      throw new Error('State-changing repairs require acknowledgement that a restore checkpoint may be unavailable.');
    }

    const batchId = `repair-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    const runDirectory = this.reportStore.runDirectory(batchId);
    await mkdir(runDirectory, { recursive: true });
    const request = {
      protocol_version: CONTRACT_VERSION,
      correlation_id: batchId,
      approved_action_ids: approvedActionIds,
      allow_advanced: approval.allowAdvanced,
      allow_without_restore_point: approval.allowWithoutRestorePoint,
    };
    const startedAt = new Date().toISOString();
    onEvent({ kind: 'repair-started', batchId, message: 'Waiting for administrator approval.' });

    const actionTitles = new Map(
      (this.latestResult?.actions ?? []).map((action) => [action.id, action.title] as const),
    );
    const executions = new Map<string, RepairExecution>();
    const seenEvents = new Set<string>();
    let eventCount = 0;
    let correlationMismatch = false;
    let terminalEventSeen = false;
    let restorePointCreated = false;
    let restorePointMessage = requiresCheckpoint
      ? 'No restore point status was reported.'
      : 'No restore point was required for the approved actions.';

    const emitRaw = (rawValue: unknown): void => {
      const identity = eventIdentity(rawValue);
      if (seenEvents.has(identity)) return;
      seenEvents.add(identity);
      const raw = record(rawValue);
      eventCount += 1;
      const correlation = stringValue(raw, '', 'correlation_id', 'correlationId');
      if (correlation && correlation !== batchId) correlationMismatch = true;
      const message = stringValue(raw, '', 'message');
      const event = normalizeRepairEvent(rawValue, batchId, actionTitles);
      if (event?.kind === 'checkpoint') {
        restorePointCreated = event.restorePointCreated;
        restorePointMessage = event.message;
      } else if (/restore point\s+(?:was\s+)?(?:created|successful)/iu.test(message)) {
        restorePointCreated = true;
        restorePointMessage = message;
      } else if (/restore point/iu.test(message)) {
        restorePointMessage = message;
      }
      if (!event) return;
      if (event.kind === 'repair-completed' || event.kind === 'repair-failed') terminalEventSeen = true;
      if (event.kind !== 'checkpoint' && event.execution) executions.set(event.execution.actionId, event.execution);
      onEvent(event);
    };
    const createBatch = (): RepairBatch => {
      const completedAt = new Date().toISOString();
      const executionList = [...executions.values()];
      const restartRequired = executionList.some(
        (execution) =>
          execution.status === 'restart-required' || execution.verification === 'restart-required',
      );
      return {
        scanId: this.latestResult?.scanId ?? batchId,
        contractVersion: CONTRACT_VERSION,
        batchId,
        approvedActionIds,
        startedAt,
        completedAt,
        executions: executionList,
        restorePointCreated,
        restorePointMessage,
        restartRequired,
      };
    };

    const persistFailure = async (message: string): Promise<never> => {
      let finalMessage = message;
      try {
        await this.reportStore.saveRepair(createBatch());
      } catch (error) {
        const detail = error instanceof Error ? error.message : 'Unknown storage error.';
        finalMessage = `${message} The failed repair record could not be saved: ${detail}`;
      }
      onEvent({ kind: 'repair-failed', batchId, message: finalMessage });
      throw new Error(finalMessage);
    };

    let run: ElevatedRun;
    let content: string;
    try {
      run = await this.elevation.run('repair', request, runDirectory, {
        onOutput: (content) => {
          for (const raw of parseNdjson(content)) emitRaw(raw);
        },
      });
      content = await this.elevation.readOutput(run.outputPath);
    } catch (error) {
      const message =
        error instanceof Error ? error.message : 'The elevated remediation worker could not be started.';
      return persistFailure(message);
    }
    for (const raw of parseNdjson(content)) emitRaw(raw);

    if (run.exitCode !== 0) {
      const message = run.stderr.trim() || `The elevated remediation worker exited with code ${run.exitCode}.`;
      return persistFailure(message);
    }

    const streamError = validateRepairStream({
      batchId,
      approvedActionIds,
      eventCount,
      correlationMismatch,
      terminalEventSeen,
      executions,
    });
    if (streamError) return persistFailure(streamError);

    const batch = createBatch();
    await this.reportStore.saveRepair(batch);
    onEvent({ kind: 'repair-completed', batchId, message: 'All approved remediation actions have finished.' });
    return batch;
  }
}
