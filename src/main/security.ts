import type { AppSettings, RepairApproval, ScanRequest, ScanScope } from '../shared/contracts';

const SCAN_SCOPES: ScanScope[] = ['quick', 'standard', 'comprehensive'];
const ACTION_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9:._&#()\\-]{0,319}$/;

export function validateScanRequest(value: unknown): ScanRequest {
  if (!value || typeof value !== 'object') {
    throw new Error('Invalid scan request.');
  }

  const candidate = value as Partial<ScanRequest>;
  if (!candidate.scope || !SCAN_SCOPES.includes(candidate.scope)) {
    throw new Error('Unsupported scan scope.');
  }

  return {
    scope: candidate.scope,
    includePerformanceSample: candidate.includePerformanceSample === true,
    includeSecurityStatus: candidate.includeSecurityStatus === true,
    includeCrashEvidence: candidate.includeCrashEvidence === true,
  };
}

export function validateActionIds(value: unknown): string[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > 16) {
    throw new Error('Select between one and sixteen approved actions.');
  }

  const ids = value.map((item) => (typeof item === 'string' ? item.trim() : ''));
  if (ids.some((id) => !ACTION_ID_PATTERN.test(id))) {
    throw new Error('One or more remediation action identifiers are invalid.');
  }

  return [...new Set(ids)];
}

export function validateRepairApproval(value: unknown): RepairApproval {
  if (!value || typeof value !== 'object') {
    throw new Error('Invalid repair approval.');
  }

  const candidate = value as Partial<RepairApproval>;
  return {
    allowAdvanced: candidate.allowAdvanced === true,
    allowWithoutRestorePoint: candidate.allowWithoutRestorePoint === true,
  };
}

export function validateSettings(value: unknown): AppSettings {
  if (!value || typeof value !== 'object') {
    throw new Error('Invalid settings.');
  }

  const candidate = value as Partial<AppSettings>;
  if (!candidate.scanScope || !SCAN_SCOPES.includes(candidate.scanScope)) {
    throw new Error('Unsupported scan scope.');
  }

  const retention = candidate.retainReports;
  if (typeof retention !== 'number' || !Number.isInteger(retention) || retention < 1 || retention > 100) {
    throw new Error('Report retention must be between 1 and 100.');
  }

  return {
    scanScope: candidate.scanScope,
    includePerformanceSample: candidate.includePerformanceSample === true,
    includeSecurityStatus: candidate.includeSecurityStatus === true,
    includeCrashEvidence: candidate.includeCrashEvidence === true,
    backgroundMonitoring: candidate.backgroundMonitoring === true,
    retainReports: retention,
    telemetryEnabled: false,
  };
}
