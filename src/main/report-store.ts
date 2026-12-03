import { app } from 'electron';
import { createHash } from 'node:crypto';
import { mkdir, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type {
  AppSettings,
  ExportResult,
  RepairBatch,
  ScanResult,
  StoredReport,
} from '../shared/contracts';

const DEFAULT_SETTINGS: AppSettings = {
  scanScope: 'standard',
  includePerformanceSample: true,
  includeSecurityStatus: true,
  includeCrashEvidence: true,
  backgroundMonitoring: false,
  retainReports: 20,
  telemetryEnabled: false,
};

interface ReportBundle {
  reportVersion: 1;
  generatedAt: string;
  scan: ScanResult;
  repairs: RepairBatch[];
}

interface StoredRepairRecord {
  fileName: string;
  batch: RepairBatch;
}

function safeSegment(value: string): string {
  return value.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 120);
}

function escapeHtml(value: unknown): string {
  return String(value)
    .replaceAll('&', String.fromCharCode(38, 97, 109, 112, 59))
    .replaceAll('<', String.fromCharCode(38, 108, 116, 59))
    .replaceAll('>', String.fromCharCode(38, 103, 116, 59))
    .replaceAll('"', String.fromCharCode(38, 113, 117, 111, 116, 59))
    .replaceAll("'", String.fromCharCode(38, 35, 48, 51, 57, 59));
}

export class ReportStore {
  readonly root: string;
  readonly reportsDirectory: string;
  readonly repairsDirectory: string;
  readonly settingsPath: string;
  private latestResult: ScanResult | undefined;

  constructor(rootOverride?: string) {
    const localAppData = process.env.LOCALAPPDATA;
    const root = rootOverride ?? join(localAppData ?? app.getPath('appData'), 'WinDoctor');
    this.root = root;
    this.reportsDirectory = join(root, 'reports');
    this.repairsDirectory = join(root, 'repairs');
    this.settingsPath = join(root, 'settings.json');
  }

  async initialize(): Promise<void> {
    await mkdir(this.reportsDirectory, { recursive: true });
    await mkdir(this.repairsDirectory, { recursive: true });
  }

  async saveScan(result: ScanResult): Promise<StoredReport> {
    await this.initialize();
    this.latestResult = result;
    const fileName = `report-${safeSegment(result.scanId)}.json`;
    const target = join(this.reportsDirectory, fileName);
    const temporary = `${target}.tmp`;
    await writeFile(temporary, JSON.stringify(result, null, 2), 'utf8');
    await rename(temporary, target);
    await this.applyRetention();
    return this.toStoredReport(result);
  }

  async saveRepair(batch: RepairBatch): Promise<RepairBatch> {
    await this.initialize();
    const fileName = `repair-${safeSegment(batch.batchId)}.json`;
    const target = join(this.repairsDirectory, fileName);
    const temporary = `${target}.tmp`;
    await writeFile(temporary, JSON.stringify(batch, null, 2), 'utf8');
    await rename(temporary, target);
    await this.applyRetention();
    return batch;
  }

  async listReports(): Promise<StoredReport[]> {
    await this.initialize();
    const files = (await readdir(this.reportsDirectory)).filter((name) => /^report-.+\.json$/i.test(name));
    const reports: StoredReport[] = [];

    for (const file of files) {
      try {
        const content = await readFile(join(this.reportsDirectory, file), 'utf8');
        const result = JSON.parse(content) as ScanResult;
        if (result && typeof result.scanId === 'string' && result.summary) {
          reports.push(this.toStoredReport(result));
        }
      } catch {
        // A partially written or externally modified report must not break history.
      }
    }

    return reports.sort((left, right) => right.completedAt.localeCompare(left.completedAt));
  }

  async getSettings(): Promise<AppSettings> {
    try {
      const content = await readFile(this.settingsPath, 'utf8');
      const parsed = JSON.parse(content) as Partial<AppSettings>;
      return {
        ...DEFAULT_SETTINGS,
        ...parsed,
        scanScope: parsed.scanScope ?? DEFAULT_SETTINGS.scanScope,
        retainReports:
          typeof parsed.retainReports === 'number' ? parsed.retainReports : DEFAULT_SETTINGS.retainReports,
        telemetryEnabled: false,
      };
    } catch {
      return { ...DEFAULT_SETTINGS };
    }
  }

  async saveSettings(settings: AppSettings): Promise<AppSettings> {
    await mkdir(this.root, { recursive: true });
    const temporary = `${this.settingsPath}.tmp`;
    await writeFile(temporary, JSON.stringify(settings, null, 2), 'utf8');
    await rename(temporary, this.settingsPath);
    return settings;
  }

  async exportReport(format: 'html' | 'json'): Promise<ExportResult> {
    const storedSummary = this.latestResult ?? (await this.listReports())[0];
    if (!storedSummary) {
      throw new Error('Run a scan before exporting a report.');
    }

    const scan = this.latestResult ?? (await this.readScan(storedSummary.scanId));
    if (!scan) {
      throw new Error('The scan report could not be read.');
    }
    const repairs = await this.listRepairs(scan.scanId);
    const bundle: ReportBundle = {
      reportVersion: 1,
      generatedAt: new Date().toISOString(),
      scan,
      repairs,
    };

    const exportDirectory = join(this.root, 'exports');
    await mkdir(exportDirectory, { recursive: true });
    const stamp = new Date().toISOString().replaceAll(/[:.]/g, '-');
    const target = join(exportDirectory, `win-doctor-${stamp}.${format}`);

    if (format === 'json') {
      await writeFile(target, JSON.stringify(bundle, null, 2), 'utf8');
      return { path: target, format };
    }

    const findings = scan.findings
      .map((finding) => {
        const evidenceItems = Array.isArray(finding.evidence) ? finding.evidence : [];
        const evidence = evidenceItems
          .map(
            (item) => `
            <li><strong>${escapeHtml(item.source)}</strong><br>
              <span>Observed:</span> ${escapeHtml(item.observed)}<br>
              <span>Interpretation:</span> ${escapeHtml(item.interpretation)}<br>
              <span>Collected:</span> ${escapeHtml(item.collectedAt)}
            </li>`,
          )
          .join('');
        return `
        <article class="finding ${escapeHtml(finding.severity)}">
          <div class="meta">${escapeHtml(finding.severity)} · ${escapeHtml(finding.confidence)} · ${escapeHtml(finding.category)}</div>
          <h3>${escapeHtml(finding.title)}</h3>
          <p>${escapeHtml(finding.summary)}</p>
          <p><strong>Impact:</strong> ${escapeHtml(finding.impact)}</p>
          ${evidence ? `<h4>Evidence</h4><ul class="evidence">${evidence}</ul>` : '<p>No linked evidence was recorded.</p>'}
          <p><strong>Recommendation:</strong> ${escapeHtml(finding.recommendation)}</p>
        </article>`;
      })
      .join('');
    const actions = scan.actions
      .map(
        (action) => `
        <article class="action">
          <div class="meta">${escapeHtml(action.risk)} risk${action.requiresRestart ? ' · restart required' : ''}</div>
          <h3>${escapeHtml(action.title)}</h3>
          <p>${escapeHtml(action.description)}</p>
          <p><strong>Verification:</strong> ${escapeHtml(action.verificationDescription)}</p>
        </article>`,
      )
      .join('');
    const repairRows = repairs
      .flatMap((batch) =>
        batch.executions.map(
          (execution) => `
          <tr><td>${escapeHtml(execution.title)}</td><td>${escapeHtml(execution.status)}</td><td>${escapeHtml(execution.verification ?? 'not-verifiable')}</td><td>${escapeHtml(execution.message)}</td></tr>`,
        ),
      )
      .join('');
    const summary = scan.summary;
    const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Windows System Doctor report</title>
<style>
body{font:15px/1.55 system-ui,sans-serif;color:#172033;background:#f4f7fb;margin:0}main{max-width:1000px;margin:40px auto;padding:32px;background:white;border-radius:18px;box-shadow:0 12px 40px #17203318}
h1{margin-bottom:4px}.score{font-size:48px;font-weight:750;color:#0b7a55}.meta{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:#61708a}
.finding,.action{border-left:4px solid #94a3b8;margin:14px 0;padding:14px 18px;background:#f8fafc;border-radius:8px}.critical{border-color:#b42318}.high{border-color:#d97706}.medium{border-color:#2563eb}.low{border-color:#0b7a55}
.evidence li{margin:7px 0}
table{width:100%;border-collapse:collapse;margin:12px 0}th,td{text-align:left;border-bottom:1px solid #dbe3ee;padding:9px;vertical-align:top}footer{margin-top:28px;color:#61708a;font-size:12px}
</style></head><body><main><h1>Windows System Doctor report</h1>
<p>Completed ${escapeHtml(scan.completedAt)}</p><div class="score">${escapeHtml(summary.healthScore)}<span style="font-size:18px"> / 100</span></div>
<p>${escapeHtml(summary.totalFindings)} findings · ${escapeHtml(summary.actionableFindings)} actionable</p>
<h2>Findings</h2>${findings || '<p>No findings were recorded in this scan.</p>'}
<h2>Approved action catalog</h2>${actions || '<p>No automated remediation actions were available.</p>'}
<h2>Repair and verification log</h2>${repairRows ? `<table><thead><tr><th>Action</th><th>Status</th><th>Verification</th><th>Details</th></tr></thead><tbody>${repairRows}</tbody></table>` : '<p>No repairs were executed for this scan.</p>'}
<h2>Coverage limits</h2><ul>${scan.limitations.map((item) => `<li>${escapeHtml(item)}</li>`).join('')}</ul>
<footer>This report reflects the evidence collected during this scan and the explicitly approved actions that followed. It is not a guarantee that every possible hardware or software defect has been discovered.</footer>
</main></body></html>`;
    await writeFile(target, html, 'utf8');
    return { path: target, format };
  }

  private async readScan(scanId: string): Promise<ScanResult | undefined> {
    try {
      const content = await readFile(
        join(this.reportsDirectory, `report-${safeSegment(scanId)}.json`),
        'utf8',
      );
      const result = JSON.parse(content) as ScanResult;
      return result && typeof result.scanId === 'string' && result.summary ? result : undefined;
    } catch {
      return undefined;
    }
  }

  private async listRepairRecords(): Promise<StoredRepairRecord[]> {
    await this.initialize();
    const files = (await readdir(this.repairsDirectory)).filter((name) => /^repair-.+\.json$/i.test(name));
    const records: StoredRepairRecord[] = [];
    for (const fileName of files) {
      try {
        const content = await readFile(join(this.repairsDirectory, fileName), 'utf8');
        const batch = JSON.parse(content) as RepairBatch;
        if (
          batch &&
          typeof batch.batchId === 'string' &&
          typeof batch.startedAt === 'string' &&
          Array.isArray(batch.executions)
        ) {
          records.push({ fileName, batch });
        }
      } catch {
        // Ignore incomplete repair records; the native audit log remains authoritative.
      }
    }
    return records.sort((left, right) => right.batch.startedAt.localeCompare(left.batch.startedAt));
  }

  private async listRepairs(scanId: string): Promise<RepairBatch[]> {
    const records = (await this.listRepairRecords()).filter(({ batch }) => batch.scanId === scanId);
    return records
      .map(({ batch }) => batch)
      .sort((left, right) => left.startedAt.localeCompare(right.startedAt));
  }

  private toStoredReport(result: ScanResult): StoredReport {
    return {
      scanId: result.scanId,
      completedAt: result.completedAt,
      healthScore: result.summary.healthScore,
      summary: result.summary,
      findings: result.findings,
    };
  }

  private async applyRetention(): Promise<void> {
    const settings = await this.getSettings();
    const reports = await this.listReports();
    for (const report of reports.slice(settings.retainReports)) {
      await rm(join(this.reportsDirectory, `report-${safeSegment(report.scanId)}.json`), { force: true });
    }

    const repairRecords = await this.listRepairRecords();
    for (const { fileName } of repairRecords.slice(settings.retainReports)) {
      await rm(join(this.repairsDirectory, fileName), { force: true });
    }
  }

  runDirectory(runId: string): string {
    return join(this.root, 'runs', safeSegment(runId));
  }

  runFingerprint(runId: string): string {
    return createHash('sha256').update(safeSegment(runId)).digest('hex').slice(0, 16);
  }
}
