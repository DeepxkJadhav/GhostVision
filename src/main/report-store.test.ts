import { mkdtemp, mkdir, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('electron', () => ({
  app: {
    getPath: () => tmpdir(),
  },
}));

import type { AppSettings, RepairBatch, ScanResult } from '../shared/contracts';
import { ReportStore } from './report-store';

const scratchDirectories: string[] = [];

async function createScratchDirectory(): Promise<string> {
  const base = process.env.PI_SCRATCH_DIR ?? join(tmpdir(), 'win-doctor-tests');
  await mkdir(base, { recursive: true });
  const root = await mkdtemp(join(base, 'report-store-'));
  scratchDirectories.push(root);
  return root;
}

function repairBatch(batchId: string, startedAt: string): RepairBatch {
  return {
    contractVersion: 1,
    batchId,
    scanId: 'scan-test',
    approvedActionIds: ['flush-dns'],
    startedAt,
    completedAt: startedAt,
    executions: [],
    restorePointCreated: false,
    restorePointMessage: 'No restore point was required for the approved actions.',
    restartRequired: false,
  };
}

afterEach(async () => {
  await Promise.all(
    scratchDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })),
  );
});

describe('report store retention', () => {
  it('keeps the newest repair batches when filenames are not chronological', async () => {
    const root = await createScratchDirectory();
    const store = new ReportStore(root);
    const settings: AppSettings = {
      scanScope: 'standard',
      includePerformanceSample: true,
      includeSecurityStatus: true,
      includeCrashEvidence: true,
      backgroundMonitoring: false,
      retainReports: 2,
      telemetryEnabled: false,
    };
    await store.initialize();
    await store.saveSettings(settings);

    await store.saveRepair(repairBatch('a', '2026-01-01T00:00:00.000Z'));
    await store.saveRepair(repairBatch('m', '2026-02-01T00:00:00.000Z'));
    await store.saveRepair(repairBatch('z', '2026-03-01T00:00:00.000Z'));

    const repairFiles = (await readdir(store.repairsDirectory))
      .filter((name) => /^repair-.+\.json$/i.test(name))
      .sort();
    expect(repairFiles).toEqual(['repair-m.json', 'repair-z.json']);
  });

  it('includes escaped evidence in the self-contained HTML report', async () => {
    const root = await createScratchDirectory();
    const store = new ReportStore(root);
    const scan: ScanResult = {
      contractVersion: 1,
      scanId: 'scan-evidence',
      startedAt: '2026-01-01T00:00:00.000Z',
      completedAt: '2026-01-01T00:00:01.000Z',
      durationMs: 1_000,
      elevated: false,
      modules: [],
      findings: [
        {
          id: 'finding-evidence',
          category: 'System',
          severity: 'medium',
          confidence: 'confirmed',
          title: 'Observed inconsistency',
          summary: 'A collected observation requires review.',
          impact: 'The affected subsystem may be unreliable.',
          evidence: [
            {
              source: 'System collector',
              observed: '<script>alert("unsafe")</script>',
              interpretation: 'The observation is actionable.',
              collectedAt: '2026-01-01T00:00:00.500Z',
            },
          ],
          recommendation: 'Review the linked action catalog.',
          actionIds: [],
          manualOnly: true,
        },
      ],
      actions: [],
      summary: {
        totalFindings: 1,
        actionableFindings: 0,
        criticalFindings: 0,
        highFindings: 0,
        mediumFindings: 1,
        lowFindings: 0,
        informationalFindings: 0,
        healthScore: 80,
        unresolvedFindings: 1,
      },
      limitations: ['Coverage is limited to collected evidence.'],
    };

    await store.saveScan(scan);
    const exported = await store.exportReport('html');
    const html = await readFile(exported.path, 'utf8');

    expect(html).toContain('<h4>Evidence</h4>');
    const escapedScript = `${String.fromCharCode(38, 108, 116, 59)}script${String.fromCharCode(38, 103, 116, 59)}alert`;
    expect(html).toContain(escapedScript);
    expect(html).not.toContain('<script>alert');
  });
});
