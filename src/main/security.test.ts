import { describe, expect, it } from 'vitest';
import { validateActionIds, validateScanRequest, validateSettings } from './security';

describe('main-process security boundaries', () => {
  it('accepts only known scan scopes and normalizes booleans', () => {
    expect(validateScanRequest({ scope: 'standard', includeSecurityStatus: false })).toEqual({
      scope: 'standard',
      includePerformanceSample: false,
      includeSecurityStatus: false,
      includeCrashEvidence: false,
    });
    expect(() => validateScanRequest({ scope: 'unsafe' })).toThrow('Unsupported scan scope');
    expect(() => validateScanRequest(null)).toThrow('Invalid scan request');
  });

  it('rejects shell-like and malformed action identifiers', () => {
    expect(validateActionIds(['dism-restore-health', 'service-restart:Spooler'])).toEqual([
      'dism-restore-health',
      'service-restart:Spooler',
    ]);
    expect(() => validateActionIds(['dism & calc.exe'])).toThrow(/invalid/i);
    expect(() => validateActionIds([])).toThrow(/one and sixteen/i);
    expect(() => validateActionIds(Array.from({ length: 17 }, (_, index) => `action-${index}`))).toThrow(
      /one and sixteen/i,
    );
  });

  it('deduplicates action identifiers', () => {
    expect(validateActionIds(['flush-dns', 'flush-dns'])).toEqual(['flush-dns']);
  });

  it('enforces bounded report retention and disables telemetry', () => {
    const settings = validateSettings({
      scanScope: 'comprehensive',
      includePerformanceSample: true,
      includeSecurityStatus: true,
      includeCrashEvidence: true,
      backgroundMonitoring: true,
      retainReports: 10,
      telemetryEnabled: true,
    });
    expect(settings.retainReports).toBe(10);
    expect(settings.telemetryEnabled).toBe(false);
    expect(validateSettings({ scanScope: 'standard', retainReports: 100 }).retainReports).toBe(100);
    expect(() => validateSettings({ scanScope: 'standard', retainReports: 0 })).toThrow(/retention/i);
    expect(() => validateSettings({ scanScope: 'standard', retainReports: 101 })).toThrow(/retention/i);
    expect(validateSettings({ scanScope: 'standard', retainReports: 5 })).toMatchObject({
      includePerformanceSample: false,
      includeSecurityStatus: false,
      includeCrashEvidence: false,
    });
  });
});
