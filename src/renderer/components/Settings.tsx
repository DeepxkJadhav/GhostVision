import { useEffect, useState, type FormEvent } from 'react';
import type { AppSettings, ScanScope, ServiceStatus } from '../../shared/contracts';
import { InlineNotice, SectionHeader, StatusPill } from './Common';

interface SettingsProps {
  settings: AppSettings;
  serviceStatus?: ServiceStatus | undefined;
  serviceBusy: boolean;
  onSave: (settings: AppSettings) => void;
  onRefreshService: () => void;
  onInstallService: () => void;
  onUninstallService: () => void;
}

const scopes: { value: ScanScope; label: string; description: string }[] = [
  { value: 'quick', label: 'Quick', description: 'Core checks in about 1 minute.' },
  { value: 'standard', label: 'Standard', description: 'Recommended balance of coverage and time.' },
  { value: 'comprehensive', label: 'Comprehensive', description: 'All kernel & subsystem checks plus longer sampling.' },
];

export default function Settings({
  settings,
  serviceStatus,
  serviceBusy,
  onSave,
  onRefreshService,
  onInstallService,
  onUninstallService,
}: SettingsProps) {
  const [draft, setDraft] = useState(settings);
  useEffect(() => setDraft(settings), [settings]);

  function submit(event: FormEvent) {
    event.preventDefault();
    onSave(draft);
  }

  return (
    <div className="view-stack">
      <SectionHeader
        eyebrow="Preferences"
        title="Settings"
        description="Configure scan coverage, read-only background monitoring service, and local data retention."
      />
      <form onSubmit={submit} className="settings-form">
        <section className="panel settings-section">
          <div className="panel-heading">
            <div>
              <h3>Scan scope</h3>
              <p>Choose how much of the system to inspect.</p>
            </div>
          </div>
          <fieldset className="scope-options">
            <legend className="sr-only">Scan scope</legend>
            {scopes.map((scope) => (
              <label
                className={`scope-option ${draft.scanScope === scope.value ? 'selected' : ''}`}
                key={scope.value}
              >
                <input
                  type="radio"
                  name="scanScope"
                  value={scope.value}
                  checked={draft.scanScope === scope.value}
                  onChange={() => setDraft((current) => ({ ...current, scanScope: scope.value }))}
                />
                <span className="radio-mark" aria-hidden="true" />
                <span>
                  <strong>{scope.label}</strong>
                  <small>{scope.description}</small>
                </span>
              </label>
            ))}
          </fieldset>
        </section>

        <section className="panel settings-section">
          <div className="panel-heading">
            <div>
              <h3>Diagnostics</h3>
              <p>Optional read-only checks used during scans.</p>
            </div>
          </div>
          <div className="toggle-list">
            <label className="toggle-row">
              <span>
                <strong>Performance sampling</strong>
                <small>Measure CPU, memory, and disk responsiveness after concurrent probes complete.</small>
              </span>
              <input
                type="checkbox"
                role="switch"
                checked={draft.includePerformanceSample}
                onChange={(event) =>
                  setDraft((current) => ({ ...current, includePerformanceSample: event.target.checked }))
                }
              />
            </label>
            <label className="toggle-row">
              <span>
                <strong>Security posture</strong>
                <small>Inspect Defender, firewall, TPM, Secure Boot, HVCI, VBS, and encryption status.</small>
              </span>
              <input
                type="checkbox"
                role="switch"
                checked={draft.includeSecurityStatus}
                onChange={(event) =>
                  setDraft((current) => ({ ...current, includeSecurityStatus: event.target.checked }))
                }
              />
            </label>
            <label className="toggle-row">
              <span>
                <strong>Crash & kernel dump evidence</strong>
                <small>Parse PAGEDU64/MDMP minidumps and LiveKernelReports stop codes.</small>
              </span>
              <input
                type="checkbox"
                role="switch"
                checked={draft.includeCrashEvidence}
                onChange={(event) =>
                  setDraft((current) => ({ ...current, includeCrashEvidence: event.target.checked }))
                }
              />
            </label>
            <label className="toggle-row">
              <span>
                <strong>Background monitoring preference</strong>
                <small>Record read-only periodic snapshots when the WinDoctorHelper service is installed.</small>
              </span>
              <input
                type="checkbox"
                role="switch"
                checked={draft.backgroundMonitoring}
                onChange={(event) =>
                  setDraft((current) => ({ ...current, backgroundMonitoring: event.target.checked }))
                }
              />
            </label>
          </div>
        </section>

        <section className="panel settings-section">
          <div className="panel-heading">
            <div>
              <h3>Read-only Windows monitoring service</h3>
              <p>Optional LocalSystem service (`WinDoctorHelper`) with restricted named-pipe snapshot telemetry.</p>
            </div>
            <StatusPill
              tone={
                serviceStatus?.running
                  ? 'success'
                  : serviceStatus?.installed
                    ? 'warning'
                    : 'neutral'
              }
            >
              {serviceStatus?.running
                ? 'Running'
                : serviceStatus?.installed
                  ? 'Installed (stopped)'
                  : 'Not installed'}
            </StatusPill>
          </div>
          <div className="service-control-row">
            <p className="muted">
              {serviceStatus?.message ?? 'Service status has not been checked yet.'}
            </p>
            <div className="button-row">
              <button
                type="button"
                className="button secondary"
                disabled={serviceBusy}
                onClick={onRefreshService}
              >
                Refresh status
              </button>
              {!serviceStatus?.installed ? (
                <button
                  type="button"
                  className="button secondary"
                  disabled={serviceBusy}
                  onClick={onInstallService}
                >
                  Install & start service
                </button>
              ) : (
                <button
                  type="button"
                  className="button danger-subtle"
                  disabled={serviceBusy}
                  onClick={onUninstallService}
                >
                  Remove service
                </button>
              )}
            </div>
          </div>
        </section>

        <section className="panel settings-section">
          <div className="panel-heading">
            <div>
              <h3>Reports & privacy</h3>
              <p>Reports stay in your local application data folder.</p>
            </div>
          </div>
          <div className="retention-field">
            <label htmlFor="retention">Keep scan reports for</label>
            <select
              id="retention"
              value={draft.retainReports}
              onChange={(event) =>
                setDraft((current) => ({ ...current, retainReports: Number(event.target.value) }))
              }
            >
              <option value={5}>5 scans</option>
              <option value={20}>20 scans</option>
              <option value={50}>50 scans</option>
              <option value={100}>100 scans</option>
            </select>
          </div>
          <InlineNotice tone="info">
            <strong>Private by design.</strong> Telemetry is permanently disabled and no diagnostic data is uploaded.
          </InlineNotice>
        </section>
        <div className="settings-actions">
          <button type="button" className="button secondary" onClick={() => setDraft(settings)}>
            Discard changes
          </button>
          <button type="submit" className="button primary">
            Save settings
          </button>
        </div>
      </form>
    </div>
  );
}
