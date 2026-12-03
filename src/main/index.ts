import { app, BrowserWindow, session, shell } from 'electron';
import { join } from 'node:path';
import { ElevationBroker } from './elevation';
import { registerIpcHandlers } from './ipc';
import { NativeBridge } from './native-bridge';
import { ReportStore } from './report-store';
import { ServiceManager } from './service-manager';

const isDevelopment = !app.isPackaged;
let mainWindow: BrowserWindow | undefined;

function resolveLocalDevUrl(): { url: string; origin: string; wsOrigin: string } | undefined {
  if (!isDevelopment) return undefined;
  const raw = process.env.VITE_DEV_SERVER_URL;
  if (!raw) return undefined;
  try {
    const parsed = new URL(raw);
    if (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')
    ) {
      const wsProtocol = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
      return {
        url: parsed.toString(),
        origin: parsed.origin,
        wsOrigin: `${wsProtocol}//${parsed.host}`,
      };
    }
  } catch {
    // Ignore malformed dev server URL and fall back to built renderer assets.
  }
  return undefined;
}

function applySecurityPolicy(): void {
  const devTarget = resolveLocalDevUrl();
  const csp = devTarget
    ? `default-src 'self'; script-src 'self' 'unsafe-inline' ${devTarget.origin}; style-src 'self' 'unsafe-inline' ${devTarget.origin}; img-src 'self' data:; font-src 'self'; connect-src 'self' ${devTarget.origin} ${devTarget.wsOrigin}`
    : "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'";

  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({
      responseHeaders: {
        ...details.responseHeaders,
        'Content-Security-Policy': [csp],
      },
    });
  });

  session.defaultSession.setPermissionRequestHandler((_webContents, _permission, callback) => {
    callback(false);
  });
}

async function createWindow(): Promise<void> {
  const reportStore = new ReportStore();
  await reportStore.initialize();

  const nativeBridge = new NativeBridge(reportStore);
  const serviceManager = new ServiceManager(
    nativeBridge.helperPath(),
    new ElevationBroker(nativeBridge.helperPath()),
    reportStore.root,
  );
  registerIpcHandlers(nativeBridge, reportStore, serviceManager);

  mainWindow = new BrowserWindow({
    width: 1440,
    height: 940,
    minWidth: 1080,
    minHeight: 700,
    show: false,
    backgroundColor: '#07111f',
    title: 'Windows System Doctor',
    autoHideMenuBar: true,
    webPreferences: {
      preload: join(__dirname, '../preload/index.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      devTools: isDevelopment,
    },
  });

  mainWindow.once('ready-to-show', () => mainWindow?.show());
  mainWindow.on('closed', () => {
    mainWindow = undefined;
  });
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith('https://')) void shell.openExternal(url);
    return { action: 'deny' };
  });
  mainWindow.webContents.on('will-navigate', (event, url) => {
    const currentUrl = mainWindow?.webContents.getURL();
    if (currentUrl && url !== currentUrl) event.preventDefault();
  });

  const devTarget = resolveLocalDevUrl();
  if (devTarget) {
    await mainWindow.loadURL(devTarget.url);
  } else {
    await mainWindow.loadFile(join(__dirname, '../../renderer/index.html'));
  }
}

const hasSingleInstanceLock = app.requestSingleInstanceLock();
if (!hasSingleInstanceLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (!mainWindow) return;
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  });

  app.whenReady().then(async () => {
    applySecurityPolicy();
    await createWindow();
    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) void createWindow();
    });
  });
}

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
