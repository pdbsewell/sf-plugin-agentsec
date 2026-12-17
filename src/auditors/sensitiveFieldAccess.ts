/**
 * ORG-A4: Excessive sensitive-field access on Agentforce principals.
 *
 * Correlates FieldPermissions granted to Einstein Agent Users and Guest Users
 * (verified against requisite ObjectPermissions CRUD) with Salesforce
 * FieldDefinition Data Classification (`SecurityClassification` and `ComplianceGroup`)
 * and optional `.agentsecrc.yaml` policy allowlists.
 */

import {
  AgentSecurityContext,
  buildAgentSecurityContext,
} from '../core/agentSecurityContext.js';
import { OrgClient, SoqlRecord } from '../salesforce/orgClient.js';
import { AuditGap, Finding } from '../types.js';
import { isBusinessSObject, objectLabel } from './orgPosture.js';

const DEFAULT_SENSITIVE_CLASSIFICATIONS = new Set([
  'restricted',
  'confidential',
  'missioncritical',
]);

const DEFAULT_COMPLIANCE_GROUPS = new Set(['pii', 'hipaa', 'pci', 'gdpr', 'ccpa']);

function inList(values: string[]): string {
  return `(${values.filter(Boolean).map((v) => `'${v.replace(/'/g, '')}'`).join(',')})`;
}

export interface SensitiveFieldAccessOptions {
  context?: AgentSecurityContext;
  /** Override sensitive SecurityClassification values (defaults to Restricted, Confidential, MissionCritical). */
  sensitiveClassifications?: string[];
  /** Explicitly allowed `SObject.Field` names (e.g. `['Contact.Email']`). */
  allowedSensitiveFields?: string[];
  /** Optional set of SObject names demonstrably reached by the audited agent's actions. */
  reachableObjects?: string[];
  /** Optional explicit field classification overrides (`{ 'Contact.SSN__c': 'Restricted' }`). */
  policyClassifications?: Record<string, string>;
}

export interface SensitiveFieldAccessResult {
  findings: Finding[];
  gaps: AuditGap[];
}

export async function auditSensitiveFieldAccess(
  client: OrgClient,
  options: SensitiveFieldAccessOptions = {}
): Promise<SensitiveFieldAccessResult> {
  const findings: Finding[] = [];
  const gaps: AuditGap[] = [];
  const unclassifiedEligibleFields = new Set<string>();

  const ctx = options.context ?? (await buildAgentSecurityContext(client));
  gaps.push(...ctx.gaps);

  const principals = [...ctx.agentPrincipals, ...ctx.guestPrincipals];
  if (principals.length === 0) {
    if (unclassifiedEligibleFields.size > 0) {
    const sample = [...unclassifiedEligibleFields].sort().slice(0, 8).join(', ');
    gaps.push({
      layer: 'org',
      reason: `ORG-A4: ${unclassifiedEligibleFields.size} accessible field(s) had no Salesforce Data Classification metadata or policy override`,
      detail: `${sample}${unclassifiedEligibleFields.size > 8 ? ', ...' : ''}`,
    });
  }

  return { findings, gaps };
  }

  const allPsIds = [...new Set(principals.flatMap((p) => p.effectivePermissionSetIds))];
  if (allPsIds.length === 0) {
    if (unclassifiedEligibleFields.size > 0) {
    const sample = [...unclassifiedEligibleFields].sort().slice(0, 8).join(', ');
    gaps.push({
      layer: 'org',
      reason: `ORG-A4: ${unclassifiedEligibleFields.size} accessible field(s) had no Salesforce Data Classification metadata or policy override`,
      detail: `${sample}${unclassifiedEligibleFields.size > 8 ? ', ...' : ''}`,
    });
  }

  return { findings, gaps };
  }

  // 1. Fetch ObjectPermissions so we only flag fields where requisite object Read/Edit exists
  let objPermRows: SoqlRecord[] = [];
  try {
    objPermRows = await client.query(
      `SELECT ParentId, SObjectType, PermissionsRead, PermissionsEdit FROM ObjectPermissions WHERE ParentId IN ${inList(
        allPsIds
      )} AND (PermissionsRead = true OR PermissionsEdit = true)`
    );
  } catch (err) {
    gaps.push({
      layer: 'org',
      reason: 'ORG-A4: could not query ObjectPermissions for sensitive-field prerequisites',
      detail: err instanceof Error ? err.message : String(err),
    });
    if (unclassifiedEligibleFields.size > 0) {
    const sample = [...unclassifiedEligibleFields].sort().slice(0, 8).join(', ');
    gaps.push({
      layer: 'org',
      reason: `ORG-A4: ${unclassifiedEligibleFields.size} accessible field(s) had no Salesforce Data Classification metadata or policy override`,
      detail: `${sample}${unclassifiedEligibleFields.size > 8 ? ', ...' : ''}`,
    });
  }

  return { findings, gaps };
  }

  const psReadableObjects = new Map<string, Set<string>>();
  const psEditableObjects = new Map<string, Set<string>>();
  const allAccessibleObjects = new Set<string>();

  for (const row of objPermRows) {
    const pid = String(row.ParentId ?? '');
    const obj = objectLabel(row);
    if (!pid || !obj || !isBusinessSObject(obj)) continue;
    if (row.PermissionsRead === true) {
      const s = psReadableObjects.get(pid) ?? new Set<string>();
      s.add(obj);
      psReadableObjects.set(pid, s);
      allAccessibleObjects.add(obj);
    }
    if (row.PermissionsEdit === true) {
      const s = psEditableObjects.get(pid) ?? new Set<string>();
      s.add(obj);
      psEditableObjects.set(pid, s);
      allAccessibleObjects.add(obj);
    }
  }

  if (allAccessibleObjects.size === 0) {
    if (unclassifiedEligibleFields.size > 0) {
    const sample = [...unclassifiedEligibleFields].sort().slice(0, 8).join(', ');
    gaps.push({
      layer: 'org',
      reason: `ORG-A4: ${unclassifiedEligibleFields.size} accessible field(s) had no Salesforce Data Classification metadata or policy override`,
      detail: `${sample}${unclassifiedEligibleFields.size > 8 ? ', ...' : ''}`,
    });
  }

  return { findings, gaps };
  }

  // 2. Fetch FieldPermissions granted to those PermissionSets on business objects
  let fieldPermRows: SoqlRecord[] = [];
  try {
    fieldPermRows = await client.query(
      `SELECT ParentId, Parent.Label, SobjectType, Field, PermissionsRead, PermissionsEdit FROM FieldPermissions WHERE ParentId IN ${inList(
        allPsIds
      )} AND SobjectType IN ${inList([...allAccessibleObjects])} AND (PermissionsRead = true OR PermissionsEdit = true)`
    );
  } catch (err) {
    gaps.push({
      layer: 'org',
      reason: 'ORG-A4: could not query FieldPermissions for agent/guest principals',
      detail: err instanceof Error ? err.message : String(err),
    });
    if (unclassifiedEligibleFields.size > 0) {
    const sample = [...unclassifiedEligibleFields].sort().slice(0, 8).join(', ');
    gaps.push({
      layer: 'org',
      reason: `ORG-A4: ${unclassifiedEligibleFields.size} accessible field(s) had no Salesforce Data Classification metadata or policy override`,
      detail: `${sample}${unclassifiedEligibleFields.size > 8 ? ', ...' : ''}`,
    });
  }

  return { findings, gaps };
  }

  if (fieldPermRows.length === 0) {
    if (unclassifiedEligibleFields.size > 0) {
    const sample = [...unclassifiedEligibleFields].sort().slice(0, 8).join(', ');
    gaps.push({
      layer: 'org',
      reason: `ORG-A4: ${unclassifiedEligibleFields.size} accessible field(s) had no Salesforce Data Classification metadata or policy override`,
      detail: `${sample}${unclassifiedEligibleFields.size > 8 ? ', ...' : ''}`,
    });
  }

  return { findings, gaps };
  }

  // 3. Fetch Salesforce FieldDefinition Data Classification metadata for referenced objects
  const referencedObjects = [
    ...new Set(fieldPermRows.map((r) => objectLabel(r)).filter(Boolean)),
  ];
  const classificationByField = new Map<string, { label: string; authority: string }>();
  const assessedFields = new Set<string>();

  // Seed with explicit policy classifications if provided
  for (const [fieldKey, label] of Object.entries(options.policyClassifications ?? {})) {
    const low = fieldKey.toLowerCase();
    assessedFields.add(low);
    classificationByField.set(low, { label, authority: 'policy' });
  }

  const sensitiveSet = new Set(
    (options.sensitiveClassifications ?? [...DEFAULT_SENSITIVE_CLASSIFICATIONS]).map((s) =>
      s.toLowerCase()
    )
  );

  for (const sobject of referencedObjects) {
    try {
      const defs = await client.query(
        `SELECT QualifiedApiName, SecurityClassification, ComplianceGroup FROM FieldDefinition WHERE EntityDefinition.QualifiedApiName = '${sobject.replace(/'/g, '')}'`
      );
      for (const d of defs) {
        const qname = String(d.QualifiedApiName ?? '').trim();
        if (!qname) continue;
        const fullKey = `${sobject}.${qname}`.toLowerCase();
        const secClass = String(d.SecurityClassification ?? '').trim();
        const compGroup = String(d.ComplianceGroup ?? '').trim();
        if (secClass || compGroup) {
          // T08/ORG-2: Any non-empty classification (including Public/Internal) counts as assessed
          assessedFields.add(fullKey);
        }
        const isSensitiveClass = secClass && sensitiveSet.has(secClass.toLowerCase());
        const compTokens = compGroup
          .split(/[;,]+/)
          .map((t) => t.trim())
          .filter(Boolean);
        const isSensitiveComp = compTokens.some((t) =>
          DEFAULT_COMPLIANCE_GROUPS.has(t.toLowerCase())
        );

        if (isSensitiveClass || isSensitiveComp) {
          const combined = [secClass, compGroup].filter(Boolean).join(' / ');
          classificationByField.set(fullKey, {
            label: combined,
            authority: 'FieldDefinition',
          });
        }
      }
    } catch (err) {
      gaps.push({
        layer: 'org',
        reason: `ORG-A4: could not read FieldDefinition data classification for ${sobject}`,
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const allowedFields = new Set(
    (options.allowedSensitiveFields ?? []).map((f) => f.toLowerCase())
  );
  const reachableObjs = new Set(
    (options.reachableObjects ?? []).map((o) => o.toLowerCase())
  );

  // 4. Evaluate each principal and coalesce duplicate grants per (principal, field)
  for (const principal of principals) {
    const principalPsSet = new Set(principal.effectivePermissionSetIds);
    const principalReadObjs = new Set<string>();
    const principalEditObjs = new Set<string>();
    for (const pid of principalPsSet) {
      for (const o of psReadableObjects.get(pid) ?? []) principalReadObjs.add(o);
      for (const o of psEditableObjects.get(pid) ?? []) principalEditObjs.add(o);
    }

    const hitByField = new Map<
      string,
      {
        fieldApiName: string;
        sobject: string;
        classification: string;
        authority: string;
        canRead: boolean;
        canEdit: boolean;
        sources: Set<string>;
      }
    >();

    for (const row of fieldPermRows) {
      const pid = String(row.ParentId ?? '');
      if (!principalPsSet.has(pid)) continue;

      const sobject = objectLabel(row);
      const rawField = String(row.Field ?? '').trim();
      if (!sobject || !rawField) continue;
      const fieldApiName = rawField.includes('.') ? rawField : `${sobject}.${rawField}`;
      const fieldKey = fieldApiName.toLowerCase();

      // Verify requisite object-level Read/Edit prerequisite
      const effectiveRead = Boolean(row.PermissionsRead) && principalReadObjs.has(sobject);
      const effectiveEdit = Boolean(row.PermissionsEdit) && principalEditObjs.has(sobject);
      if (!effectiveRead && !effectiveEdit) continue;

      if (allowedFields.has(fieldKey)) continue;
      if (!assessedFields.has(fieldKey)) {
        unclassifiedEligibleFields.add(fieldApiName);
        continue;
      }
      const clsInfo = classificationByField.get(fieldKey);
      if (!clsInfo) continue;

      const parent = (row.Parent as Record<string, unknown> | undefined) ?? {};
      const psLabel = String(parent.Label ?? principal.permissionSetLabels[pid] ?? pid);
      const existing = hitByField.get(fieldKey) ?? {
        fieldApiName,
        sobject,
        classification: clsInfo.label,
        authority: clsInfo.authority,
        canRead: false,
        canEdit: false,
        sources: new Set<string>(),
      };
      existing.canRead = existing.canRead || effectiveRead;
      existing.canEdit = existing.canEdit || effectiveEdit;
      existing.sources.add(psLabel);
      hitByField.set(fieldKey, existing);
    }

    for (const hit of hitByField.values()) {
      const ops = [hit.canRead ? 'Read' : '', hit.canEdit ? 'Edit' : ''].filter(Boolean).join('/');
      const isReachable = reachableObjs.size > 0 && reachableObjs.has(hit.sobject.toLowerCase());
      const highRisk = hit.canEdit || principal.kind === 'guest' || isReachable;
      const sources = [...hit.sources].sort();

      findings.push({
        ruleId: 'ORG-A4',
        layer: 'org',
        severity: highRisk ? 'high' : 'medium',
        title: `${principal.kind === 'guest' ? 'Guest' : 'Agent'} principal '${principal.username}' has ${ops} access to classified sensitive field ${hit.fieldApiName} (${hit.classification})`,
        location: `org:${client.username}/FieldPermissions/${hit.fieldApiName}`,
        evidence: `Principal '${principal.username}' (${principal.kind}) holds ${ops} on ${hit.fieldApiName} [classification: ${hit.classification} via ${hit.authority}] granted by: ${sources.join(', ')}${isReachable ? ' (object reachable by agent actions)' : ''}`,
        remediation:
          'Remove unnecessary FieldPermissions on classified PII/Confidential/Restricted fields from the Agent/Guest Permission Set, or explicitly document business need in `.agentsecrc.yaml` under `agentSecurity.allowedSensitiveFields`.',
        metadata: {
          username: principal.username,
          principalKind: principal.kind,
          field: hit.fieldApiName,
          classification: hit.classification,
          authority: hit.authority,
          ops,
          sources,
          reachable: isReachable,
        },
      });
    }
  }

  if (unclassifiedEligibleFields.size > 0) {
    const sample = [...unclassifiedEligibleFields].sort().slice(0, 8).join(', ');
    gaps.push({
      layer: 'org',
      reason: `ORG-A4: ${unclassifiedEligibleFields.size} accessible field(s) had no Salesforce Data Classification metadata or policy override`,
      detail: `${sample}${unclassifiedEligibleFields.size > 8 ? ', ...' : ''}`,
    });
  }

  return { findings, gaps };
}
