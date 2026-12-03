import { describe, expect, it } from 'vitest';
import {
  CONTRACT_VERSION,
  emptySummary,
  isRepairEvent,
  isRunEvent,
  type Finding,
} from './contracts';
import { calculateHealthScore, requiresExplicitConfirmation, sortFindings } from './risk';

function finding(overrides: Partial<Finding>): Finding {
  return {
    id: 'finding-1',
    category: 'storage',
    severity: 'medium',
    confidence: 'probable',
    title: 'Test finding',
    summary: 'Summary',
    impact: 'Impact',
    evidence: [],
    recommendation: 'Investigate',
    actionIds: [],
    manualOnly: false,
    ...overrides,
  };
}

describe('shared contracts', () => {
  it('uses a stable contract version', () => {
    expect(CONTRACT_VERSION).toBe(1);
  });

  it('validates run and repair event envelopes', () => {
    expect(isRunEvent({ kind: 'scan-started', scanId: 'scan-1', startedAt: 'now', elevated: false })).toBe(true);
    expect(isRunEvent({ kind: 'scan-started' })).toBe(false);
    expect(isRepairEvent({ kind: 'repair-started', batchId: 'batch-1', message: 'Started' })).toBe(true);
    expect(isRepairEvent({ kind: 'repair-started', batchId: 'batch-1' })).toBe(false);
  });

  it('starts with a healthy empty summary', () => {
    expect(emptySummary().healthScore).toBe(100);
    expect(emptySummary().totalFindings).toBe(0);
  });
});

describe('risk calculations', () => {
  it('reduces the score based on severity and confidence', () => {
    expect(calculateHealthScore([finding({ severity: 'high', confidence: 'confirmed' })])).toBe(70);
    expect(calculateHealthScore([finding({ severity: 'low', confidence: 'possible' })])).toBe(98);
  });

  it('sorts critical findings first', () => {
    const sorted = sortFindings([
      finding({ id: 'low', severity: 'low' }),
      finding({ id: 'critical', severity: 'critical' }),
      finding({ id: 'medium', severity: 'medium' }),
    ]);
    expect(sorted.map((item) => item.id)).toEqual(['critical', 'medium', 'low']);
  });

  it('requires confirmation for consequential actions', () => {
    expect(requiresExplicitConfirmation('safe')).toBe(false);
    expect(requiresExplicitConfirmation('reversible')).toBe(false);
    expect(requiresExplicitConfirmation('caution')).toBe(true);
    expect(requiresExplicitConfirmation('advanced')).toBe(true);
    expect(requiresExplicitConfirmation('manual')).toBe(true);
  });
});
