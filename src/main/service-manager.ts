import { spawn } from 'node:child_process';
import { access } from 'node:fs/promises';
import { join } from 'node:path';
import type { ServiceStatus } from '../shared/contracts';
import type { ElevationBroker } from './elevation';

const SERVICE_NAME = 'WinDoctorHelper';

function runPowerShellJson(script: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(
      'powershell.exe',
      ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
      { windowsHide: true },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) resolve(stdout);
      else reject(new Error(stderr.trim() || `PowerShell exited with code ${code ?? -1}.`));
    });
  });
}

export class ServiceManager {
  constructor(
    private readonly helperPath: string,
    private readonly elevation: ElevationBroker,
    private readonly runRoot: string,
  ) {}

  async status(): Promise<ServiceStatus> {
    const script = [
      `$service = Get-Service -Name '${SERVICE_NAME}' -ErrorAction SilentlyContinue`,
      'if ($null -eq $service) { exit 3 }',
      "[pscustomobject]@{ Running = ($service.Status -eq 'Running'); Status = $service.Status.ToString() } | ConvertTo-Json -Compress",
    ].join('; ');
    try {
      const output = await runPowerShellJson(script);
      const parsed = JSON.parse(output) as { Running?: boolean; Status?: string };
      return {
        installed: true,
        running: parsed.Running === true,
        monitoringEnabled: parsed.Running === true,
        message: `Monitoring service is ${parsed.Status ?? 'installed'}.`,
      };
    } catch {
      return {
        installed: false,
        running: false,
        monitoringEnabled: false,
        message: 'Background monitoring is not installed. On-demand scans remain available.',
      };
    }
  }

  async install(): Promise<ServiceStatus> {
    const runDirectory = join(this.runRoot, 'service-install');
    const result = await this.elevation.run('install-service', {}, runDirectory);
    if (result.exitCode !== 0) {
      throw new Error(result.stderr.trim() || 'Service installation was declined or failed.');
    }
    return this.status();
  }

  async uninstall(): Promise<ServiceStatus> {
    const runDirectory = join(this.runRoot, 'service-uninstall');
    const result = await this.elevation.run('uninstall-service', {}, runDirectory);
    if (result.exitCode !== 0) {
      throw new Error(result.stderr.trim() || 'Service removal was declined or failed.');
    }
    return {
      installed: false,
      running: false,
      monitoringEnabled: false,
      message: 'Background monitoring has been removed.',
    };
  }

  async helperExists(): Promise<boolean> {
    try {
      await access(this.helperPath);
      return true;
    } catch {
      return false;
    }
  }
}
