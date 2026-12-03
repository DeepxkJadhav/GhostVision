import { describe, expect, it } from 'vitest';
import { emptySummary, type Finding, type RemediationAction, type RepairBatch, type ScanResult } from '../../shared/contracts';
import { appReducer, initialState } from './store';

const finding: Finding = {
  id: 'finding-storage',
  category: 'Storage',
  severity: 'high',
  confidence: 'confirmed',
  title: 'Storage volume needs attention',
  summary: 'The volume reported a persistent file-system warning.',
  impact: 'Application writes may fail if the condition remains.',
  evidence: [
    {
      source: 'Storage collector',
      observed: 'The volume was marked dirty.',
      interpretation: 'Windows requested an online file-system scan.',
      collectedAt: '2026-11-28T21:00:00.000Z',
    },
  ],
  recommendation: 'Run the approved volume scan and verify the dirty state afterward.',
  actionIds: ['chkdsk-scan'],
  manualOnly: false,
};

const action: RemediationAction = {
  id: 'chkdsk-scan',
  title: 'Scan the system volume',
  description: 'Run the supported online file-system scan.',
  category: 'Storage',
  risk: 'safe',
  severity: 'high',
  requiresRestart: false,
  requiresCheckpoint: false,
  requiresElevation: true,
  estimatedDurationMinutes: 10,
  rollbackAvailable: false,
  verificationDescription: 'Confirm the volume is no longer marked dirty.',
  findingIds: [finding.id],
};

const result: ScanResult = {
  contractVersion: 1,
  scanId: 'scan-test',
  startedAt: '2026-11-28T21:00:00.000Z',
  completedAt: '2026-11-28T21:00:05.000Z',
  durationMs: 5_000,
  elevated: false,
  modules: [
    {
      id: 'storage',
      label: 'Storage and disks',
      status: 'warning',
      progress: 100,
      findingCount: 1,
      summary: 'One volume warning was observed.',
    },
  ],
  findings: [finding],
  actions: [action],
  summary: {
    ...emptySummary(),
    totalFindings: 1,
    actionableFindings: 1,
    highFindings: 1,
    unresolvedFindings: 1,
    healthScore: 70,
  },
  limitations: ['Coverage is limited to the checks listed in the report.'],
};

describe('renderer application state', () => {
  it('populates findings and actions when a scan completes', () => {
    const state = appReducer(initialState, { type: 'scan-complete', result });

    expect(state.scanStatus).toBe('complete');
    expect(state.view).toBe('findings');
    expect(state.findings[0]?.title).toBe(finding.title);
    expect(state.actions[0]?.id).toBe(action.id);
    expect(state.selectedFindingId).toBe(finding.id);
    expect(state.summary.healthScore).toBe(70);
  });

  it('never selects a remediation action without an explicit user action', () => {
    const scanned = appReducer(initialState, { type: 'scan-complete', result });
    expect(scanned.selectedActionIds).toEqual([]);

    const selected = appReducer(scanned, { type: 'toggle-action', actionId: action.id });
    expect(selected.selectedActionIds).toEqual([action.id]);

    const cleared = appReducer(selected, { type: 'toggle-action', actionId: action.id });
    expect(cleared.selectedActionIds).toEqual([]);
  });

  it('retains verification outcomes and restart notices after repairs', () => {
    const batch: RepairBatch = {
      contractVersion: 1,
      batchId: 'repair-test',
      scanId: result.scanId,
      approvedActionIds: [action.id],
      startedAt: '2026-11-28T21:01:00.000Z',
      completedAt: '2026-11-28T21:02:00.000Z',
      executions: [
        {
          actionId: action.id,
          title: action.title,
          status: 'restart-required',
          exitCode: 0,
          message: 'The scan completed and a restart is required.',
          verification: 'restart-required',
          verificationMessage: action.verificationDescription,
        },
      ],
      restorePointCreated: false,
      restorePointMessage: 'System Protection did not permit a restore point.',
      restartRequired: true,
    };

    const state = appReducer(initialState, { type: 'repair-complete', batch });
    expect(state.repairStatus).toBe('complete');
    expect(state.view).toBe('repairs');
    expect(state.executions[0]?.verification).toBe('restart-required');
    expect(state.restorePointCreated).toBe(false);
    expect(state.restorePointMessage).toMatch(/System Protection/);
    expect(state.notice).toMatch(/restart/i);

  });
  it('records restore point status while a repair is running', () => {
    const running = appReducer(initialState, { type: 'repair-start' });
    const checkpoint = appReducer(running, {
      type: 'repair-event',
      event: {
        kind: 'checkpoint',
        batchId: 'repair-test',
        restorePointCreated: false,
        message: 'System Protection did not permit a restore point. Rollback is unavailable.',
      },
    });

    expect(checkpoint.restorePointCreated).toBe(false);
    expect(checkpoint.restorePointMessage).toMatch(/rollback is unavailable/i);
  });

  it('selects the highest-severity sorted finding on scan completion', () => {
    const lowFinding: Finding = { ...finding, id: 'finding-low', severity: 'low', title: 'Low issue' };
    const criticalFinding: Finding = { ...finding, id: 'finding-critical', severity: 'critical', title: 'Critical issue' };
    const state = appReducer(initialState, {
      type: 'scan-complete',
      result: { ...result, findings: [lowFinding, criticalFinding] },
    });

    expect(state.findings.map((item) => item.id)).toEqual(['finding-critical', 'finding-low']);
    expect(state.selectedFindingId).toBe('finding-critical');
  });
});
