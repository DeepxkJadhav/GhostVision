import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';

vi.mock('electron', () => ({
  app: {
    isPackaged: false,
    getAppPath: () => process.cwd(),
  },
}));

import type {
  RemediationAction,
  RepairBatch,
  RepairEvent,
  RepairExecution,
  ScanResult,
} from '../shared/contracts';
import type { ElevationBroker } from './elevation';
import { NativeBridge, normalizeRepairEvent, validateRepairStream } from './native-bridge';
import type { ReportStore } from './report-store';

async function createScratchDirectory(prefix: string): Promise<string> {
  const base = process.env.PI_SCRATCH_DIR ?? join(tmpdir(), 'win-doctor-tests');
  await mkdir(base, { recursive: true });
  return mkdtemp(join(base, prefix));
}

function createTestAction(): RemediationAction {
  return {
    id: 'flush-dns',
    title: 'Flush the DNS resolver cache',
    description: 'Clear stale resolver entries.',
    category: 'Network',
    risk: 'safe',
    severity: 'low',
    requiresRestart: false,
    requiresElevation: true,
    requiresCheckpoint: false,
    estimatedDurationMinutes: 1,
    rollbackAvailable: false,
    verificationDescription: 'Confirm DNS resolution succeeds.',
    findingIds: ['finding-dns'],
  };
}

function createTestScanResult(action: RemediationAction): ScanResult {
  return {
    contractVersion: 1,
    scanId: 'scan-test',
    startedAt: '2026-01-01T00:00:00.000Z',
    completedAt: '2026-01-01T00:00:01.000Z',
    durationMs: 1_000,
    elevated: false,
    modules: [],
    findings: [],
    actions: [action],
    summary: {
      totalFindings: 0,
      actionableFindings: 0,
      criticalFindings: 0,
      highFindings: 0,
      mediumFindings: 0,
      lowFindings: 0,
      informationalFindings: 0,
      healthScore: 100,
      unresolvedFindings: 0,
    },
    limitations: [],
  };
}

describe('native repair event normalization', () => {
  it('normalizes a structured restore-point checkpoint event', () => {
    const event = normalizeRepairEvent(
      {
        type: 'checkpoint',
        correlation_id: 'batch-123',
        created: true,
        message: 'The restore point was created successfully before state-changing repairs.',
      },
      'fallback-batch',
    );

    expect(event).toEqual({
      kind: 'checkpoint',
      batchId: 'batch-123',
      restorePointCreated: true,
      message: 'The restore point was created successfully before state-changing repairs.',
    });
  });

  it('maps native repair states onto renderer execution statuses', () => {
    const actionTitles = new Map([['flush-dns', 'Flush the DNS resolver cache']]);

    const succeeded = normalizeRepairEvent(
      {
        type: 'repair_progress',
        correlation_id: 'batch-123',
        action_id: 'flush-dns',
        state: 'succeeded',
        message: 'The command completed successfully.',
      },
      'fallback-batch',
      actionTitles,
    );
    const verified = normalizeRepairEvent(
      {
        type: 'repair_progress',
        correlation_id: 'batch-123',
        action_id: 'flush-dns',
        state: 'verification_succeeded',
        message: 'Verification completed.',
      },
      'fallback-batch',
      actionTitles,
    );
    const failed = normalizeRepairEvent(
      {
        type: 'repair_progress',
        correlation_id: 'batch-123',
        action_id: 'flush-dns',
        state: 'verification_failed',
        message: 'Verification did not confirm a repair.',
      },
      'fallback-batch',
      actionTitles,
    );

    expect(succeeded).toMatchObject({
      kind: 'repair-progress',
      execution: { actionId: 'flush-dns', status: 'running' },
    });
    expect(verified).toMatchObject({
      kind: 'repair-progress',
      execution: { actionId: 'flush-dns', status: 'verified' },
    });
    expect(failed).toMatchObject({
      kind: 'repair-progress',
      execution: { actionId: 'flush-dns', status: 'failed' },
    });
  });

  it('persists a failed repair batch before reporting the failure', async () => {
    const root = await createScratchDirectory('native-bridge-');
    try {
      const action: RemediationAction = {
        id: 'flush-dns',
        title: 'Flush the DNS resolver cache',
        description: 'Clear stale resolver entries.',
        category: 'Network',
        risk: 'safe',
        severity: 'low',
        requiresRestart: false,
        requiresElevation: true,
        requiresCheckpoint: false,
        estimatedDurationMinutes: 1,
        rollbackAvailable: false,
        verificationDescription: 'Confirm DNS resolution succeeds.',
        findingIds: ['finding-dns'],
      };
      const scanResult: ScanResult = {
        contractVersion: 1,
        scanId: 'scan-test',
        startedAt: '2026-01-01T00:00:00.000Z',
        completedAt: '2026-01-01T00:00:01.000Z',
        durationMs: 1_000,
        elevated: false,
        modules: [],
        findings: [],
        actions: [action],
        summary: {
          totalFindings: 0,
          actionableFindings: 0,
          criticalFindings: 0,
          highFindings: 0,
          mediumFindings: 0,
          lowFindings: 0,
          informationalFindings: 0,
          healthScore: 100,
          unresolvedFindings: 0,
        },
        limitations: [],
      };
      const saveRepair = vi.fn(async (batch: RepairBatch): Promise<RepairBatch> => batch);
      const reportStore = {
        runDirectory: (runId: string) => join(root, runId),
        saveRepair,
      } as unknown as ReportStore;
      const elevation = {
        run: vi.fn().mockResolvedValue({
          exitCode: 1,
          stdout: '',
          stderr: 'The remediation command failed.',
          outputPath: join(root, 'elevated-output.ndjson'),
        }),
        readOutput: vi.fn().mockResolvedValue(
          `${JSON.stringify({
            type: 'repair_failed',
            event_id: 'event-failed',
            action_id: 'flush-dns',
            state: 'failed',
            message: 'The remediation command failed.',
          })}\n`,
        ),
      } as unknown as ElevationBroker;
      const bridge = new NativeBridge(reportStore, elevation);
      Reflect.set(bridge, 'latestResult', scanResult);
      const events: RepairEvent[] = [];

      await expect(
        bridge.executeRepairs(['flush-dns'], (event) => events.push(event), {
          allowAdvanced: false,
          allowWithoutRestorePoint: false,
        }),
      ).rejects.toThrow('The remediation command failed.');

      expect(saveRepair).toHaveBeenCalledTimes(1);
      const batch = saveRepair.mock.calls[0]?.[0];
      expect(batch).toMatchObject({
        approvedActionIds: ['flush-dns'],
        executions: [{ actionId: 'flush-dns', status: 'failed' }],
      });
      expect(events.at(-1)).toMatchObject({ kind: 'repair-failed' });
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('normalizes native per-action state changes into repair progress', () => {
    const event = normalizeRepairEvent(
      {
        type: 'action_state_changed',
        correlation_id: 'batch-123',
        action_id: 'flush-dns',
        state: 'verification_succeeded',
        message: 'targeted verification completed',
      },
      'fallback-batch',
      new Map([['flush-dns', 'Flush the DNS resolver cache']]),
    );

    expect(event).toMatchObject({
      kind: 'repair-progress',
      execution: { actionId: 'flush-dns', status: 'verified' },
    });
  });

  it('fails closed when the repair stream cannot prove completion', () => {
    const approvedActionIds = ['flush-dns'];
    const verified = new Map<string, RepairExecution>([
      [
        'flush-dns',
        {
          actionId: 'flush-dns',
          title: 'Flush the DNS resolver cache',
          status: 'verified',
          message: 'Verification completed.',
        },
      ],
    ]);

    expect(
      validateRepairStream({
        batchId: 'batch-123',
        approvedActionIds,
        eventCount: 0,
        correlationMismatch: false,
        terminalEventSeen: false,
        executions: verified,
      }),
    ).toMatch(/produced no repair events/u);

    expect(
      validateRepairStream({
        batchId: 'batch-123',
        approvedActionIds,
        eventCount: 2,
        correlationMismatch: true,
        terminalEventSeen: true,
        executions: verified,
      }),
    ).toMatch(/do not belong to repair batch batch-123/u);

    expect(
      validateRepairStream({
        batchId: 'batch-123',
        approvedActionIds,
        eventCount: 2,
        correlationMismatch: false,
        terminalEventSeen: false,
        executions: verified,
      }),
    ).toMatch(/did not report a completed repair/u);

    expect(
      validateRepairStream({
        batchId: 'batch-123',
        approvedActionIds,
        eventCount: 2,
        correlationMismatch: false,
        terminalEventSeen: true,
        executions: new Map(),
      }),
    ).toMatch(/did not report a final result for: flush-dns/u);

    expect(
      validateRepairStream({
        batchId: 'batch-123',
        approvedActionIds,
        eventCount: 2,
        correlationMismatch: false,
        terminalEventSeen: true,
        executions: verified,
      }),
    ).toBeUndefined();
  });

  it('rejects a zero exit code when the elevated worker produced no events', async () => {
    const root = await createScratchDirectory('native-bridge-stream-');
    try {
      const action = createTestAction();
      const scanResult = createTestScanResult(action);
      const saveRepair = vi.fn(async (batch: RepairBatch): Promise<RepairBatch> => batch);
      const reportStore = {
        runDirectory: (runId: string) => join(root, runId),
        saveRepair,
      } as unknown as ReportStore;
      const elevation = {
        run: vi.fn().mockResolvedValue({
          exitCode: 0,
          stdout: '',
          stderr: '',
          outputPath: join(root, 'elevated-output.ndjson'),
        }),
        readOutput: vi.fn().mockResolvedValue(''),
      } as unknown as ElevationBroker;
      const bridge = new NativeBridge(reportStore, elevation);
      Reflect.set(bridge, 'latestResult', scanResult);
      const events: RepairEvent[] = [];

      await expect(
        bridge.executeRepairs(['flush-dns'], (event) => events.push(event), {
          allowAdvanced: false,
          allowWithoutRestorePoint: false,
        }),
      ).rejects.toThrow(
        'The elevated remediation worker produced no repair events; the result was rejected.',
      );

      expect(saveRepair).toHaveBeenCalledTimes(1);
      expect(events.at(-1)).toMatchObject({ kind: 'repair-failed' });
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
