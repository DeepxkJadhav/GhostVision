# Windows System Doctor

Windows System Doctor is a local-first Windows 10/11 desktop application for evidence-based diagnostics, guided remediation, and post-repair verification.

It inspects kernel-adjacent and operating-system subsystems, correlates the evidence into confidence-rated findings, presents an explicit repair plan, and verifies each approved action. It does **not** claim that every possible kernel defect can be discovered, and it never runs a generic “PC booster” or silently changes the system.

## Live Demo

![Windows System Doctor live kernel and OS diagnostics walkthrough](docs/demo.gif)

**[Watch the full 720p MP4 walkthrough](docs/demo.mp4)** — live capture showing `Settings` (`Comprehensive` scan profile), concurrent Rust/Win32 subsystem scanning, the **Kernel & driver inspector** (nonpaged/paged pools, kernel handles, Ring-0 driver inventory, HVCI/VBS boot posture, and crash dump headers), evidence-backed findings, local report history, and Dark/Light theme switching.

## What it checks

- Direct Win32 kernel counters (`Nonpaged Pool`, `Paged Pool`, commit charge, handles, threads, processes), loaded Ring-0 driver modules, NT boot parameters, HVCI/VBS/Vulnerable Driver Blocklist posture, and decoded Minidump/`LiveKernelReports` headers
- Windows build, boot state, hardware inventory, memory pressure, and paging indicators
- System/Application event evidence for WHEA, Kernel-Power, disk/storage, drivers, devices, and service failures
- PnP device and driver state, including failed device starts and filter/block driver signals
- Disk, volume, file-system, controller, and SMART availability
- Crash dump/minidump evidence
- Microsoft Defender, firewall, TPM, Secure Boot, BitLocker, and update-service state
- Network adapter, DNS, proxy, and Winsock state
- Windows service state and conservative restart candidates
- Bounded CPU, memory, and disk-latency sampling

Some checks require administrator rights. The desktop interface itself remains unelevated; only an explicitly approved remediation or service-management operation requests UAC elevation.

## Repair workflow

1. **Scan** collects bounded evidence from each diagnostic module.
2. **Explain** turns evidence into findings with severity, confidence, impact, and source observations.
3. **Plan** groups supported actions by risk and explains duration, restart requirements, and rollback.
4. **Approve** requires the user to select the actions to execute. Advanced actions (network-stack resets) must be approved separately and are never bundled with other repairs.
5. **Checkpoint** creates a System Restore point before state-changing repairs. If System Protection cannot create one, the app records that rollback is unavailable and requires an explicit acknowledgement before anything runs.
6. **Repair** launches a fixed, allow-listed native helper through Windows `runas`.
7. **Verify** re-runs the relevant probe and reports `fixed`, `improved`, `unchanged`, `worsened`, or `restart-required`.
8. **Report** stores a bounded local history and exports self-contained HTML or JSON.

The repair catalog is intentionally limited to supported Windows operations such as DISM, SFC, online `chkdsk /scan`, conservative service restarts, DNS cache flush, explicitly approved network-stack resets, Defender quick scan, and PnP device restart. It does not automatically enable Driver Verifier, delete arbitrary drivers, edit arbitrary registry keys, disable security controls, wipe data, or perform an in-place upgrade.

## Architecture

- `src/renderer` — React/TypeScript desktop workflow (*Obsidian Telemetry* UI with explicit Dark/Light themes, `KernelInspector.tsx`, and token system in `tokens.css` / `design-tokens.json` / `DESIGN.md`)
- `src/main` — Electron security policy, IPC, report persistence, elevation, and native bridge
- `src/preload` — narrow typed preload API
- `src/shared` — versioned contracts and shared risk calculations
- `native` — Rust Windows worker and read-only monitoring service

The renderer has no Node.js integration. The preload exposes only the operations in `DiagnosticBridge`. The native repair worker accepts only action IDs from the current scan catalog; arbitrary executable paths and shell text are not accepted.

Reports and settings live under `%LOCALAPPDATA%\WinDoctor` (`reports\`, `repairs\`, `exports\`, `runs\`). Background snapshots and service state live under `%ProgramData%\WinDoctor`. Telemetry is disabled and cannot be enabled by settings.

## Prerequisites

- Windows 10 or Windows 11, x64
- Node.js 20.19 or newer
- Rust stable with the GNU Windows target
- Visual C++/GNU linker toolchain available to Rust
- npm network access for the initial dependency install

## Development

```powershell
npm install --legacy-peer-deps
npm run build:native
npm run dev
```

The Electron main process is compiled to `dist/main`, the renderer to `dist/renderer`, and the native worker to `native/target/release/win-doctor-helper.exe`.

## Verification

```powershell
npm run typecheck
npm run lint
npm test
npm run build
npm run package:win
```

Rust-only checks:

```powershell
cargo fmt --manifest-path native/Cargo.toml -- --check
cargo clippy --manifest-path native/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path native/Cargo.toml
```

The native test suite never performs destructive remediation. Repairs are exercised through mocked/fixture command runners and action-gating tests.

## Background monitoring

Background monitoring is optional and read-only. When enabled, the Windows service records bounded snapshots and trends under `%ProgramData%\WinDoctor`. Its named pipe accepts read-only commands; it has no repair operation. If the service is unavailable, on-demand scans continue to work.

## Packaging

`npm run package:win` produces unsigned NSIS and portable x64 builds in `release/`. Signing and code-signing certificate configuration are deployment concerns and are intentionally not included.

## Limitations

A health score is a transparent severity/confidence summary, not a hardware benchmark or a guarantee of stability. Some faults are intermittent and can only be captured when they occur. Crash dumps may require Microsoft WinDbg or another debugger for symbol-level analysis. The final report explicitly lists evidence, changes, verification results, and unresolved items.
