import type { DiagnosticBridge } from '../shared/contracts';

declare global {
  interface Window {
    winDoctor?: DiagnosticBridge;
  }
}

export {};
