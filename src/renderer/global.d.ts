import type { DiagnosticBridge } from '../shared/contracts';

declare global {
  interface Window {
    readonly winDoctor?: DiagnosticBridge;
  }
}

export {};
