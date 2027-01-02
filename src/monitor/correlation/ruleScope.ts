import type { MonitorDetection } from '../contracts.js';

const relationships = new Map<string, string[]>([
  ['RT-EXPOSURE-001', ['DYN-DATA-001', 'ORG-A4']],
  ['RT-OWNER-001', ['SBC-001', 'SBC-002', 'AXJ-D1']],
  ['RT-INJ-001', ['AGS-G1', 'AGS-G2']],
  ['RT-RETRY-001', ['AXJ-IDEM-1', 'AXJ-RACE-1']],
  ['RT-ABUSE-001', ['AXJ-VAL-1']],
]);

export function approvedRules(incident: MonitorDetection): string[] {
  return (relationships.get(incident.ruleId) ?? []).filter((rule) => incident.relatedAuditRules.includes(rule));
}
