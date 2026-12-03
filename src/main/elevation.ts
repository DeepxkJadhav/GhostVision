import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const DEFAULT_TIMEOUT_MS = 65 * 60 * 1000;
const TIMEOUT_GRACE_MS = 60 * 1000;
const TIMEOUT_EXIT_CODE = 124;

export interface ElevatedRun {
  exitCode: number;
  stdout: string;
  stderr: string;
  outputPath: string;
  /** SHA-256 digest of the audit copy of the approved request. */
  requestSha256: string;
}

export interface ElevationOptions {
  timeoutMs?: number;
  onOutput?: (content: string) => void;
}

function encodePowerShell(script: string): string {
  return Buffer.from(script, 'utf16le').toString('base64');
}

/**
 * Encode the approved request as base64 so it can travel on the fixed
 * command line. The request is never read back from a user-writable file:
 * another process could swap the approved action list while the UAC prompt
 * is pending. Base64 also avoids every quoting problem in the elevated
 * `Start-Process` argument list.
 */
export function encodeInlineRequest(request: unknown): string {
  return Buffer.from(JSON.stringify(request), 'utf8').toString('base64');
}

export class ElevationBroker {
  constructor(private readonly helperPath: string) {}

  async run(
    command: 'repair' | 'install-service' | 'uninstall-service',
    request: unknown,
    workingDirectory: string,
    options: ElevationOptions = {},
  ): Promise<ElevatedRun> {
    await mkdir(workingDirectory, { recursive: true });
    const requestPath = join(workingDirectory, 'elevated-request.json');
    const outputPath = join(workingDirectory, 'elevated-output.ndjson');
    const requestJson = JSON.stringify(request);
    // The file is an audit copy of what the user approved. The request that
    // is actually executed travels inline on the fixed command line.
    await writeFile(requestPath, requestJson, 'utf8');
    const requestSha256 = createHash('sha256').update(requestJson, 'utf8').digest('hex');
    const requestInline = encodeInlineRequest(request);

    const timeoutMs = Math.max(1_000, options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    const elevatedTimeoutMs = Math.max(1_000, timeoutMs - TIMEOUT_GRACE_MS);
    const script = [
      "$ErrorActionPreference = 'Stop'",
      "$helper = $env:WIN_DOCTOR_HELPER",
      "$requestInline = $env:WIN_DOCTOR_REQUEST_INLINE",
      "$output = $env:WIN_DOCTOR_OUTPUT",
      "$command = $env:WIN_DOCTOR_COMMAND",
      "$timeoutMs = [int]$env:WIN_DOCTOR_TIMEOUT_MS",
      "$requestInlineArgument = '\"' + $requestInline + '\"'",
      "$outputArgument = '\"' + $output + '\"'",
      "$arguments = @($command, '--request-inline', $requestInlineArgument, '--output', $outputArgument)",
      "$process = Start-Process -FilePath $helper -ArgumentList $arguments -Verb RunAs -PassThru",
      "$exited = $process.WaitForExit($timeoutMs)",
      "if (-not $exited) { try { & (Join-Path $env:SystemRoot 'System32\\taskkill.exe') /PID $process.Id /T /F | Out-Null } catch {}; try { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue; $null = $process.WaitForExit(5000) } catch {}; exit 124 }",
      "exit $process.ExitCode",
    ].join('; ');

    let previousOutput = '';
    let outputPollActive = false;
    const pollOutput = async (): Promise<void> => {
      if (!options.onOutput || outputPollActive) return;
      outputPollActive = true;
      try {
        const content = await readFile(outputPath, 'utf8').catch(() => '');
        if (!content || content === previousOutput) return;
        const appended = content.startsWith(previousOutput)
          ? content.slice(previousOutput.length)
          : content;
        previousOutput = content;
        options.onOutput(appended);
      } finally {
        outputPollActive = false;
      }
    };

    return new Promise<ElevatedRun>((resolve, reject) => {
      const child = spawn(
        'powershell.exe',
        [
          '-NoLogo',
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'Bypass',
          '-EncodedCommand',
          encodePowerShell(script),
        ],
        {
          windowsHide: true,
          env: {
            ...process.env,
            WIN_DOCTOR_HELPER: this.helperPath,
            WIN_DOCTOR_REQUEST_INLINE: requestInline,
            WIN_DOCTOR_OUTPUT: outputPath,
            WIN_DOCTOR_COMMAND: command,
            WIN_DOCTOR_TIMEOUT_MS: String(elevatedTimeoutMs),
          },
        },
      );

      let stdout = '';
      let stderr = '';
      let settled = false;
      const timeout = setTimeout(() => {
        if (settled) return;
        settled = true;
        clearInterval(outputPoll);
        child.kill();
        reject(new Error('The elevated operation timed out.'));
      }, timeoutMs);
      const outputPoll = setInterval(() => void pollOutput().catch(() => undefined), 250);

      child.stdout.on('data', (chunk: Buffer) => {
        stdout += chunk.toString();
      });
      child.stderr.on('data', (chunk: Buffer) => {
        stderr += chunk.toString();
      });
      child.on('error', (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        clearInterval(outputPoll);
        reject(error);
      });
      child.on('close', (code) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        clearInterval(outputPoll);
        void (async () => {
          try {
            await pollOutput();
          } catch {
            // The output file is read by the caller after the process exits.
          }
          if (code === TIMEOUT_EXIT_CODE) {
            reject(new Error('The elevated operation timed out.'));
            return;
          }
          resolve({
            exitCode: code ?? -1,
            stdout,
            stderr,
            outputPath,
            requestSha256,
          });
        })();
      });
    });
  }

  async readOutput(outputPath: string): Promise<string> {
    try {
      return await readFile(outputPath, 'utf8');
    } catch {
      return '';
    }
  }
}
