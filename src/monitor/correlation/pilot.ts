import type { Pseudonymizer } from '../privacy.js';

export const REFUND_ACTION = 'Issue_Refund';
export const REFUND_MAPPING = {
  objectName: 'Refund__c',
  operationRefField: 'Operation_Ref__c',
  statusField: 'Status__c',
  historyObject: 'Refund__History',
  historyParentField: 'ParentId',
} as const;

export function refundReference(action: string, input: unknown, pseudo: Pseudonymizer, org: string, space: string): string | undefined {
  if (action !== REFUND_ACTION || !input || typeof input !== 'object') return;
  const value = (input as Record<string, unknown>)[REFUND_MAPPING.operationRefField];
  if (typeof value === 'string' && value.trim()) return pseudo.pseudonymize(org, space, 'operation', value.trim());
}
