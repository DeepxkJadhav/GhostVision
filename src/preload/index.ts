import { contextBridge, ipcRenderer } from 'electron';
import type {
  AppSettings,
  DiagnosticBridge,
  ExportResult,
  RepairApproval,
  RepairBatch,
  RepairEvent,
  RunEvent,
  ScanRequest,
  ScanResult,
  ServiceStatus,
  StoredReport,
} from '../shared/contracts';

const bridge: DiagnosticBridge = {
  async startScan(request: ScanRequest, onEvent: (event: RunEvent) => void): Promise<ScanResult> {
    const listener = (_event: Electron.IpcRendererEvent, payload: RunEvent): void => onEvent(payload);
    ipcRenderer.on('diagnostics:scan-event', listener);
    try {
      return await ipcRenderer.invoke('diagnostics:start-scan', request);
    } finally {
      ipcRenderer.removeListener('diagnostics:scan-event', listener);
    }
  },
  async cancelScan(): Promise<void> {
    await ipcRenderer.invoke('diagnostics:cancel-scan');
  },
  async executeRepairs(
    actionIds: string[],
    onEvent: (event: RepairEvent) => void,
    approval: RepairApproval,
  ): Promise<RepairBatch> {
    const listener = (_event: Electron.IpcRendererEvent, payload: RepairEvent): void => onEvent(payload);
    ipcRenderer.on('diagnostics:repair-event', listener);
    try {
      return await ipcRenderer.invoke('diagnostics:execute-repairs', { actionIds, approval });
    } finally {
      ipcRenderer.removeListener('diagnostics:repair-event', listener);
    }
  },
  async listReports(): Promise<StoredReport[]> {
    return ipcRenderer.invoke('reports:list');
  },
  async getSettings(): Promise<AppSettings> {
    return ipcRenderer.invoke('settings:get');
  },
  async saveSettings(settings: AppSettings): Promise<AppSettings> {
    return ipcRenderer.invoke('settings:save', settings);
  },
  async getServiceStatus(): Promise<ServiceStatus> {
    return ipcRenderer.invoke('service:status');
  },
  async installService(): Promise<ServiceStatus> {
    return ipcRenderer.invoke('service:install');
  },
  async uninstallService(): Promise<ServiceStatus> {
    return ipcRenderer.invoke('service:uninstall');
  },
  async exportReport(format: 'html' | 'json'): Promise<ExportResult> {
    return ipcRenderer.invoke('reports:export', format);
  },
};

contextBridge.exposeInMainWorld('winDoctor', bridge);
