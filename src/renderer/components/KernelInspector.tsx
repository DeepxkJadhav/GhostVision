import type { Evidence, ScanModule } from '../../shared/contracts';
import { EmptyState, SectionHeader, StatusPill } from './Common';
import { IconKernel } from './Icons';

interface KernelInspectorProps {
  modules: ScanModule[];
  hasScan: boolean;
  scanning: boolean;
  onStartScan: () => void;
}

function findFactSource(modules: ScanModule[], predicate: (ev: Evidence) => boolean): Evidence | undefined {
  for (const mod of modules) {
    for (const ev of mod.evidence ?? []) {
      if (predicate(ev)) return ev;
    }
  }
  return undefined;
}

function collectEvidence(modules: ScanModule[], predicate: (ev: Evidence) => boolean): Evidence[] {
  const out: Evidence[] = [];
  for (const mod of modules) {
    for (const ev of mod.evidence ?? []) {
      if (predicate(ev)) out.push(ev);
    }
  }
  return out;
}

function formatGigabytes(bytesText?: string): string {
  const bytes = Number(bytesText);
  if (!Number.isFinite(bytes) || bytes <= 0) return '—';
  return `${(bytes / (1024 ** 3)).toFixed(1)} GB`;
}

function formatUptime(secondsText?: string): string {
  const sec = Number(secondsText);
  if (!Number.isFinite(sec) || sec < 0) return '—';
  const days = Math.floor(sec / 86400);
  const hours = Math.floor((sec % 86400) / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  return days > 0 ? `${days}d ${hours}h ${mins}m` : `${hours}h ${mins}m`;
}

function boolTone(value: string | undefined, expectedTrue: boolean): 'success' | 'warning' | 'danger' | 'neutral' {
  if (!value || value === 'unknown') return 'neutral';
  const isTrue = value === 'true' || value === 'enabled';
  if (expectedTrue) return isTrue ? 'success' : 'warning';
  return isTrue ? 'danger' : 'success';
}

export default function KernelInspector({ modules, hasScan, scanning, onStartScan }: KernelInspectorProps) {
  if (!hasScan) {
    return (
      <div className="view-stack">
        <SectionHeader
          eyebrow="Ring-0 & Subsystem Telemetry"
          title="Kernel & driver inspector"
          description="Live kernel pools, loaded device drivers, boot integrity policies, minifilters, and crash dump stop codes."
        />
        <EmptyState
          icon={<IconKernel width={22} height={22} />}
          title="No kernel telemetry captured yet"
          description="Run a scan to enumerate loaded Ring-0 modules, inspect HVCI/VBS/Driver Verifier flags, measure kernel pool usage, and decode any crash dump headers."
          action={
            <button className="button primary" onClick={onStartScan} disabled={scanning}>
              {scanning ? 'Scanning…' : 'Start kernel scan'}
            </button>
          }
        />
      </div>
    );
  }

  const bootEvidence = findFactSource(modules, (ev) => ev.facts?.boot_options !== undefined || ev.facts?.hvci_enabled !== undefined);
  const poolEvidence = findFactSource(modules, (ev) => ev.facts?.kernel_nonpaged_mb !== undefined);
  const driverSummary = findFactSource(modules, (ev) => ev.facts?.loaded_driver_count !== undefined);
  const minifilterSummary = findFactSource(modules, (ev) => ev.facts?.minifilter_count !== undefined);
  const secModule = modules.find((m) => m.id === 'security');
  const secureBootEv = findFactSource(modules, (ev) => ev.facts?.secure_boot !== undefined);
  const tpmEv = findFactSource(modules, (ev) => ev.facts?.tpm_ready !== undefined);

  const stoppedDrivers = collectEvidence(modules, (ev) => ev.facts?.driver_critical_stopped === 'true');
  const unsignedDrivers = collectEvidence(modules, (ev) => ev.facts?.inf_name !== undefined && ev.facts?.device_name !== undefined);
  const crashDumps = collectEvidence(modules, (ev) => ev.facts?.dump_name !== undefined);
  const driverModuleNotes = modules.find((m) => m.id === 'drivers')?.notes ?? [];
  const secNotes = secModule?.notes ?? [];

  const boot = bootEvidence?.facts ?? {};
  const pools = poolEvidence?.facts ?? {};
  const drv = driverSummary?.facts ?? {};
  const flt = minifilterSummary?.facts ?? {};

  const thirdPartyList = (drv.non_system32_paths || drv.non_system32_drivers || '')
    .split(/;\s*/u)
    .map((s) => s.trim())
    .filter(Boolean);

  const postureRows = [
    {
      label: 'Boot Start Options',
      probe: 'SystemStartOptions',
      value: boot.boot_options || 'default',
      status: boot.test_signing === 'true' || boot.no_integrity_checks === 'true' ? 'Weakened' : 'Standard',
      tone: boot.test_signing === 'true' || boot.no_integrity_checks === 'true' ? ('danger' as const) : ('success' as const),
    },
    {
      label: 'Memory Integrity (HVCI)',
      probe: 'DeviceGuard\\HVCI',
      value: boot.hvci_enabled ?? 'unknown',
      status: boot.hvci_enabled === 'enabled' ? 'Enforced' : boot.hvci_enabled === 'disabled' ? 'Disabled' : 'Unavailable',
      tone: boolTone(boot.hvci_enabled, true),
    },
    {
      label: 'Virtualization Security (VBS)',
      probe: 'DeviceGuard\\VBS',
      value: boot.vbs_enabled ?? 'unknown',
      status: boot.vbs_enabled === 'enabled' ? 'Enabled' : boot.vbs_enabled === 'disabled' ? 'Disabled' : 'Unavailable',
      tone: boolTone(boot.vbs_enabled, true),
    },
    {
      label: 'Driver Blocklist',
      probe: 'CI\\VulnerableDriverBlocklist',
      value: boot.vulnerable_driver_blocklist ?? 'unknown',
      status: boot.vulnerable_driver_blocklist === 'enabled' ? 'Enabled' : 'Not enforced',
      tone: boolTone(boot.vulnerable_driver_blocklist, true),
    },
    {
      label: 'Driver Verifier',
      probe: 'Memory Management\\VerifyDrivers',
      value: boot.driver_verifier_active === 'true' ? boot.driver_verifier_targets || 'Active' : 'Inactive',
      status: boot.driver_verifier_active === 'true' ? 'Active' : 'Clean',
      tone: boolTone(boot.driver_verifier_active, false),
    },
    {
      label: 'Secure Boot & TPM',
      probe: 'UEFI / TPM 2.0',
      value: `SecureBoot=${secureBootEv?.facts?.secure_boot || 'n/a'} · TPM Ready=${tpmEv?.facts?.tpm_ready || 'admin req.'}`,
      status: secureBootEv?.facts?.secure_boot === 'true' ? 'Verified' : 'Check policy',
      tone: secureBootEv?.facts?.secure_boot === 'true' ? ('success' as const) : ('neutral' as const),
    },
    {
      label: 'Pending Kernel Reboot',
      probe: 'CBS / WU / FileRename',
      value: boot.pending_reboot === 'true' ? boot.pending_reboot_reasons || 'Reboot pending' : 'None',
      status: boot.pending_reboot === 'true' ? 'Restart queued' : 'Clear',
      tone: boolTone(boot.pending_reboot, false),
    },
  ];

  return (
    <div className="view-stack">
      <SectionHeader
        eyebrow="Ring-0 & Subsystem Telemetry"
        title="Kernel & driver inspector"
        description="Direct Win32 kernel counters, driver inventory, boot integrity posture, and decoded crash dump headers."
        action={
          <button className="button secondary" onClick={onStartScan} disabled={scanning}>
            {scanning ? 'Scanning…' : 'Refresh telemetry'}
          </button>
        }
      />

      <section className="kernel-kpi-grid" aria-label="Kernel memory and object pools">
        <div className="kpi-tile">
          <span>Nonpaged Pool</span>
          <strong className="mono">{pools.kernel_nonpaged_mb ? `${pools.kernel_nonpaged_mb} MB` : '—'}</strong>
          <small className="mono">Paged: {pools.kernel_paged_mb ?? '—'} MB</small>
        </div>
        <div className="kpi-tile">
          <span>Commit Charge</span>
          <strong className="mono">{pools.commit_percent ? `${pools.commit_percent}%` : '—'}</strong>
          <small className="mono">
            {formatGigabytes(pools.commit_total_bytes)} / {formatGigabytes(pools.commit_limit_bytes)}
          </small>
        </div>
        <div className="kpi-tile">
          <span>Kernel Handles</span>
          <strong className="mono">
            {pools.handle_count ? Number(pools.handle_count).toLocaleString() : '—'}
          </strong>
          <small className="mono">
            {pools.thread_count ?? '—'} threads · {pools.process_count ?? '—'} procs
          </small>
        </div>
        <div className="kpi-tile">
          <span>Ring-0 Modules</span>
          <strong className="mono">{drv.loaded_driver_count ?? '—'}</strong>
          <small className="mono">
            {drv.non_system32_driver_count ?? '0'} third-party · Up {formatUptime(pools.uptime_seconds)}
          </small>
        </div>
      </section>

      <div className="content-grid two-thirds">
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h3>Boot & kernel integrity posture</h3>
              <p>Read directly from NT boot parameters, Device Guard, Code Integrity, and servicing keys.</p>
            </div>
          </div>
          <div className="table-scroll">
            <table className="telemetry-table">
              <thead>
                <tr>
                  <th>Control</th>
                  <th>Source</th>
                  <th>Observed</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {postureRows.map((row) => (
                  <tr key={row.label}>
                    <td><strong>{row.label}</strong></td>
                    <td className="mono muted">{row.probe}</td>
                    <td className="mono">{row.value}</td>
                    <td><StatusPill tone={row.tone}>{row.status}</StatusPill></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {secNotes.length > 0 && <p className="panel-footnote">{secNotes.join(' · ')}</p>}
        </section>

        <section className="panel">
          <div className="panel-heading">
            <div>
              <h3>Crash dumps & LiveKernelReports</h3>
              <p>Parsed PAGEDU64 / MDMP headers and watchdog stop codes.</p>
            </div>
            <StatusPill tone={crashDumps.length > 0 ? 'warning' : 'success'}>
              {crashDumps.length} {crashDumps.length === 1 ? 'dump' : 'dumps'}
            </StatusPill>
          </div>
          {crashDumps.length === 0 ? (
            <div className="panel-body-pad">
              <p className="muted">No Minidump, MEMORY.DMP, or LiveKernelReports crash dumps were found.</p>
            </div>
          ) : (
            <div className="dump-list">
              {crashDumps.map((dump, idx) => (
                <div className="dump-item" key={`${dump.facts?.dump_name ?? 'dump'}-${idx}`}>
                  <div className="dump-head">
                    <strong className="mono">{dump.facts?.dump_name}</strong>
                    <StatusPill tone={dump.facts?.live_kernel_report === 'true' ? 'warning' : 'danger'}>
                      {dump.facts?.live_kernel_report === 'true' ? 'LiveKernelReport' : 'BugCheck Dump'}
                    </StatusPill>
                  </div>
                  {dump.facts?.bugcheck_code && (
                    <div className="dump-stop mono">
                      Stop {dump.facts.bugcheck_code} {dump.facts.bugcheck_name ? `· ${dump.facts.bugcheck_name}` : ''}
                    </div>
                  )}
                  <p>{dump.observed}</p>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <div className="content-grid equal-split">
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h3>Non-core Ring-0 kernel drivers</h3>
              <p>Loaded modules outside System32\drivers (third-party GPU, storage, AV, or overlay drivers).</p>
            </div>
            <StatusPill tone="neutral">{drv.non_system32_driver_count ?? thirdPartyList.length}</StatusPill>
          </div>
          <div className="panel-body-pad">
            {thirdPartyList.length > 0 ? (
              <ul className="mono-list">
                {thirdPartyList.map((entry, idx) => (
                  <li key={`${entry}-${idx}`}>{entry}</li>
                ))}
              </ul>
            ) : (
              <p className="muted">No third-party loaded kernel modules reported outside System32\drivers.</p>
            )}
            {flt.minifilters && (
              <div className="subblock">
                <h4>Active filesystem minifilters ({flt.minifilter_count ?? '0'})</h4>
                <p className="mono muted">{flt.minifilters}</p>
              </div>
            )}
            {driverModuleNotes.length > 0 && <p className="panel-footnote">{driverModuleNotes.join(' · ')}</p>}
          </div>
        </section>

        <section className="panel">
          <div className="panel-heading">
            <div>
              <h3>Driver exceptions & unsigned inventory</h3>
              <p>Stopped Boot/System/Auto drivers and unsigned PnP entries.</p>
            </div>
            <StatusPill tone={stoppedDrivers.length + unsignedDrivers.length > 0 ? 'danger' : 'success'}>
              {stoppedDrivers.length + unsignedDrivers.length} flagged
            </StatusPill>
          </div>
          <div className="panel-body-pad">
            {stoppedDrivers.length === 0 && unsignedDrivers.length === 0 ? (
              <p className="muted">All Boot/System/Auto kernel drivers are running and no unsigned PnP drivers were flagged.</p>
            ) : (
              <div className="driver-flag-list">
                {stoppedDrivers.map((ev, idx) => (
                  <div className="driver-flag-item" key={`stopped-${idx}`}>
                    <strong className="mono">{ev.facts?.driver_name}</strong>
                    <span>
                      StartMode: <code className="mono">{ev.facts?.start_mode}</code> · State:{' '}
                      <code className="mono">{ev.facts?.driver_state}</code> · Exit: <code className="mono">{ev.facts?.exit_code}</code>
                    </span>
                  </div>
                ))}
                {unsignedDrivers.map((ev, idx) => (
                  <div className="driver-flag-item" key={`unsigned-${idx}`}>
                    <strong>{ev.facts?.device_name}</strong>
                    <span className="mono">
                      Unsigned INF: {ev.facts?.inf_name} · Version {ev.facts?.driver_version}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
