import { BrowserWindow, ipcMain } from 'electron';
import type {
  AppSettings,
  RepairEvent,
  RunEvent,
  ScanRequest,
} from '../shared/contracts';
import type { NativeBridge } from './native-bridge';
import type { ReportStore } from './report-store';
import type { ServiceManager } from './service-manager';
import { validateActionIds, validateRepairApproval, validateScanRequest, validateSettings } from './security';

function sendToWindow(window: BrowserWindow, channel: string, payload: unknown): void {
  if (!window.isDestroyed()) {
    window.webContents.send(channel, payload);
  }
}

export function registerIpcHandlers(
  nativeBridge: NativeBridge,
  reportStore: ReportStore,
  serviceManager: ServiceManager,
): void {
  ipcMain.handle('diagnostics:start-scan', async (event, rawRequest: unknown) => {
    const request: ScanRequest = validateScanRequest(rawRequest);
    const window = BrowserWindow.fromWebContents(event.sender);
    if (!window) throw new Error('The scan window is no longer available.');
    return nativeBridge.startScan(request, (scanEvent: RunEvent) => {
      sendToWindow(window, 'diagnostics:scan-event', scanEvent);
    });
  });

  ipcMain.handle('diagnostics:cancel-scan', async () => {
    nativeBridge.cancelScan();
  });

  ipcMain.handle('diagnostics:execute-repairs', async (event, rawRequest: unknown) => {
    if (!rawRequest || typeof rawRequest !== 'object') {
      throw new Error('Invalid repair approval request.');
    }
    const request = rawRequest as { actionIds?: unknown; approval?: unknown };
    const actionIds = validateActionIds(request.actionIds);
    const approval = validateRepairApproval(request.approval);
    const window = BrowserWindow.fromWebContents(event.sender);
    if (!window) throw new Error('The repair window is no longer available.');
    return nativeBridge.executeRepairs(actionIds, (repairEvent: RepairEvent) => {
      sendToWindow(window, 'diagnostics:repair-event', repairEvent);
    }, approval);
  });

  ipcMain.handle('reports:list', async () => reportStore.listReports());
  ipcMain.handle('settings:get', async () => reportStore.getSettings());
  ipcMain.handle('settings:save', async (_event, rawSettings: unknown) => {
    const settings: AppSettings = validateSettings(rawSettings);
    return reportStore.saveSettings(settings);
  });
  ipcMain.handle('service:status', async () => serviceManager.status());
  ipcMain.handle('service:install', async () => serviceManager.install());
  ipcMain.handle('service:uninstall', async () => serviceManager.uninstall());
  ipcMain.handle('reports:export', async (_event, rawFormat: unknown) => {
    if (rawFormat !== 'html' && rawFormat !== 'json') {
      throw new Error('The report format must be HTML or JSON.');
    }
    return reportStore.exportReport(rawFormat);
  });
}
