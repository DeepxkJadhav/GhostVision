import type { Confidence, Finding, RiskLevel, Severity } from './contracts';

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  info: 0,
  low: 4,
  medium: 12,
  high: 30,
  critical: 55,
};

export const CONFIDENCE_MULTIPLIER: Record<Confidence, number> = {
  possible: 0.55,
  probable: 0.8,
  confirmed: 1,
};

export const RISK_LABELS: Record<RiskLevel, string> = {
  safe: 'Safe',
  reversible: 'Reversible',
  caution: 'Use caution',
  advanced: 'Advanced',
  manual: 'Manual only',
};

export const SEVERITY_LABELS: Record<Severity, string> = {
  info: 'Informational',
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  critical: 'Critical',
};

export const CONFIDENCE_LABELS: Record<Confidence, string> = {
  possible: 'Possible signal',
  probable: 'Probable',
  confirmed: 'Confirmed',
};

export function calculateHealthScore(findings: readonly Finding[]): number {
  const penalty = findings.reduce((total, finding) => {
    return total + SEVERITY_WEIGHT[finding.severity] * CONFIDENCE_MULTIPLIER[finding.confidence];
  }, 0);

  return Math.max(0, Math.min(100, Math.round(100 - penalty)));
}

export function requiresExplicitConfirmation(risk: RiskLevel): boolean {
  return risk === 'caution' || risk === 'advanced' || risk === 'manual';
}

export function sortFindings(findings: readonly Finding[]): Finding[] {
  const severityOrder: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
  const confidenceOrder: Confidence[] = ['confirmed', 'probable', 'possible'];

  return [...findings].sort((left, right) => {
    const severityDifference = severityOrder.indexOf(left.severity) - severityOrder.indexOf(right.severity);
    if (severityDifference !== 0) return severityDifference;
    return confidenceOrder.indexOf(left.confidence) - confidenceOrder.indexOf(right.confidence);
  });
}
