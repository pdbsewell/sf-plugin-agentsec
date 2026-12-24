/**
 * Data Cloud Agentforce Access Auditor:
 *  - DC-001: Einstein Agent User holds Data Cloud administrative capabilities
 *            (data stream management, identity resolution rulesets, Data Space
 *            administration, or activation destination management).
 *  - DC-002: Static Data Space boundary violations (added in Tier 2).
 */

import {
  AgentSecurityContext,
  buildAgentSecurityContext,
} from '../core/agentSecurityContext.js';
import { OrgClient, SoqlRecord } from '../salesforce/orgClient.js';
import { AuditGap, Finding } from '../types.js';
import { objectLabel } from './orgPosture.js';

export type DataCloudAdminCapability =
  | 'manage_data_streams'
  | 'manage_identity_resolution'
  | 'manage_data_spaces'
  | 'manage_activations';

/**
 * T13: Exact API identity mapping for verified Data Cloud administrative SObjects
 * (never prefix-matches ordinary custom objects like `DataStreamNotes__c`).
 */
const DC_ADMIN_EXACT_OBJECT_CAPABILITIES: Record<
  string,
  { capability: DataCloudAdminCapability; description: string }
> = {
  datastream: {
    capability: 'manage_data_streams',
    description: 'create, modify, or delete Data Cloud Data Streams',
  },
  datastreamdefinition: {
    capability: 'manage_data_streams',
    description: 'create, modify, or delete Data Cloud Data Streams',
  },
  identityresolution: {
    capability: 'manage_identity_resolution',
    description: 'modify Data Cloud Identity Resolution rulesets',
  },
  idrsolruleset: {
    capability: 'manage_identity_resolution',
    description: 'modify Data Cloud Identity Resolution rulesets',
  },
  dataspace: {
    capability: 'manage_data_spaces',
    description: 'administer Data Cloud Data Spaces and partition boundaries',
  },
  activationtarget: {
    capability: 'manage_activations',
    description: 'manage Data Cloud activation destinations and exports',
  },
  marketsegmentactivation: {
    capability: 'manage_activations',
    description: 'manage Data Cloud segment activations',
  },
};

const DC_ADMIN_LABEL_RE = /\b(?:data\s*cloud|cdp)\b.*\badmin\b/i;

function inList(ids: string[]): string {
  return `(${ids.filter(Boolean).map((id) => `'${id.replace(/'/g, '')}'`).join(',')})`;
}

export interface DataCloudAuditOptions {
  context?: AgentSecurityContext;
  /** Explicitly allowed Data Cloud admin capabilities (defaults to empty). */
  allowedAdminCapabilities?: DataCloudAdminCapability[];
}

export interface DataCloudAuditResult {
  findings: Finding[];
  gaps: AuditGap[];
}

/**
 * DC-001: Checks whether any effective Einstein Agent User principal holds
 * Data Cloud administrative capabilities outside explicit policy exceptions.
 *
 * - Coalesces multiple grants for the same capability per principal while retaining
 *   all supporting permission-set sources.
 * - Emits high severity when verified write/admin object grants exist, and medium
 *   review severity when only an admin-like permission set label is observed.
 * - Produces zero findings for CRM-only agents with no Data Cloud grants.
 */
export async function auditDataCloudAdminPermissions(
  client: OrgClient,
  options: DataCloudAuditOptions = {}
): Promise<DataCloudAuditResult> {
  const findings: Finding[] = [];
  const gaps: AuditGap[] = [];
  const allowed = new Set<string>(options.allowedAdminCapabilities ?? []);

  const ctx = options.context ?? (await buildAgentSecurityContext(client));
  gaps.push(...ctx.gaps);

  if (ctx.agentPrincipals.length === 0) {
    return { findings, gaps };
  }

  const allAgentPsIds = [
    ...new Set(ctx.agentPrincipals.flatMap((p) => p.effectivePermissionSetIds)),
  ];

  let objPerms: SoqlRecord[] = [];
  if (allAgentPsIds.length > 0) {
    try {
      objPerms = await client.query(
        `SELECT ParentId, Parent.Label, SObjectType, PermissionsCreate, PermissionsEdit, PermissionsDelete, PermissionsModifyAllRecords FROM ObjectPermissions WHERE ParentId IN ${inList(
          allAgentPsIds
        )} AND (PermissionsCreate = true OR PermissionsEdit = true OR PermissionsDelete = true OR PermissionsModifyAllRecords = true)`
      );
    } catch (err) {
      gaps.push({
        layer: 'org',
        reason: 'DC-001: could not query ObjectPermissions for Data Cloud admin capabilities',
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // Index ObjectPermissions by ParentId
  const permsByPsId = new Map<string, SoqlRecord[]>();
  for (const row of objPerms) {
    const pid = String(row.ParentId ?? '');
    if (!pid) continue;
    const list = permsByPsId.get(pid) ?? [];
    list.push(row);
    permsByPsId.set(pid, list);
  }

  for (const principal of ctx.agentPrincipals) {
    // Coalesce verified admin capabilities across all effective PS IDs for this principal
    const capSources = new Map<
      DataCloudAdminCapability,
      { description: string; sources: Set<string>; objects: Set<string> }
    >();
    let observedAnyAdminCapability = false;

    for (const psId of principal.effectivePermissionSetIds) {
      const rows = permsByPsId.get(psId) ?? [];
      for (const r of rows) {
        const sobject = objectLabel(r);
        if (!sobject || sobject.endsWith('__c')) continue;
        const match = DC_ADMIN_EXACT_OBJECT_CAPABILITIES[sobject.toLowerCase()];
        if (!match) continue;
        observedAnyAdminCapability = true;
        if (allowed.has(match.capability)) continue;

        const parent = (r.Parent as Record<string, unknown> | undefined) ?? {};
        const psLabel = String(parent.Label ?? principal.permissionSetLabels[psId] ?? psId);
        const entry = capSources.get(match.capability) ?? {
          description: match.description,
          sources: new Set<string>(),
          objects: new Set<string>(),
        };
        entry.sources.add(psLabel);
        entry.objects.add(sobject);
        capSources.set(match.capability, entry);
      }
    }

    for (const [capability, info] of capSources.entries()) {
      const sourceList = [...info.sources].sort();
      const objList = [...info.objects].sort();
      findings.push({
        ruleId: 'DC-001',
        layer: 'org',
        severity: 'high',
        title: `Agent user '${principal.username}' holds Data Cloud admin capability (${capability})`,
        location: `org:${client.username}/DataCloudAdmin/${principal.username}/${capability}`,
        evidence: `Principal '${principal.username}' can ${info.description} via write/admin permissions on ${objList.join(', ')} granted by: ${sourceList.join(', ')}`,
        remediation:
          'Replace Data Cloud Admin assignments on the Einstein Agent User with a read-only Data Cloud User / retriever-scoped permission set limited to the required Data Space.',
        metadata: {
          username: principal.username,
          capability,
          objects: objList,
          sources: sourceList,
        },
      });
    }

    // If no verified object capabilities were observed at all, check if an admin-named PS label is assigned
    if (!observedAnyAdminCapability && capSources.size === 0) {
      const adminLabeledSets = principal.effectivePermissionSetIds
        .map((id) => principal.permissionSetLabels[id] ?? '')
        .filter((label) => DC_ADMIN_LABEL_RE.test(label));
      if (adminLabeledSets.length > 0) {
        const uniqueLabels = [...new Set(adminLabeledSets)].sort();
        findings.push({
          ruleId: 'DC-001',
          layer: 'org',
          severity: 'medium',
          title: `Agent user '${principal.username}' is assigned Data Cloud Admin permission set (${uniqueLabels.join(', ')})`,
          location: `org:${client.username}/DataCloudAdmin/${principal.username}`,
          evidence: `Principal '${principal.username}' holds admin-labeled Data Cloud permission set(s) [${uniqueLabels.join(', ')}]; verify underlying administrative capabilities are not granted`,
          remediation:
            'Review the assigned Data Cloud permission set and replace administrative roles with a narrow Data Cloud User / retrieval-only grant.',
          metadata: {
            username: principal.username,
            sources: uniqueLabels,
            labelOnly: true,
          },
        });
      }
    }
  }

  return { findings, gaps };
}

export interface DataSpaceAuditOptions {
  context?: AgentSecurityContext;
  /** Explicitly allowed Data Space names/developer names from policy. Empty array = deny all. */
  allowedDataSpaces?: string[];
  /** Optional list of Data Space names referenced by agent retrievers/grounding sources. */
  retrieverDataSpaces?: string[];
}

/**
 * DC-002 (static): Audits Data Cloud Data Space boundaries for Einstein Agent Users.
 *
 * - Queries `DataSpace` (and any Data Space permission-set assignments if exposed).
 * - If `allowedDataSpaces` policy is supplied, flags any accessible Data Space outside
 *   the allowlist (`high` if bound to a reachable retriever, `medium` for excess grant).
 * - With zero policy config, flags when an org has multiple Data Spaces and an agent user
 *   appears to have broad/unpartitioned Data Cloud access (`medium` review finding).
 * - Produces zero findings for CRM-only orgs where `DataSpace` is absent.
 */
export async function auditDataSpaceBoundaries(
  client: OrgClient,
  options: DataSpaceAuditOptions = {}
): Promise<DataCloudAuditResult> {
  const findings: Finding[] = [];
  const gaps: AuditGap[] = [];

  const ctx = options.context ?? (await buildAgentSecurityContext(client));
  gaps.push(...ctx.gaps);

  if (ctx.agentPrincipals.length === 0) {
    return { findings, gaps };
  }

  let dataSpaces: SoqlRecord[] = [];
  try {
    dataSpaces = await client.query('SELECT Id, Name, DataSpaceApiName, Status FROM DataSpace');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const isUnsupportedObject = /sObject type 'DataSpace' is not supported|INVALID_TYPE/i.test(msg);
    // DC-1: Report gap on explicit request OR access-denied/transient error (skip only when DataSpace is positively unsupported and unrequested)
    if (
      !isUnsupportedObject ||
      options.allowedDataSpaces !== undefined ||
      (options.retrieverDataSpaces?.length ?? 0) > 0
    ) {
      gaps.push({
        layer: 'org',
        reason: isUnsupportedObject
          ? 'DC-002: DataSpace metadata is not supported in target org'
          : 'DC-002: could not query DataSpace metadata (access denied or transient error)',
        detail: msg,
      });
    }
    return { findings, gaps };
  }

  if (dataSpaces.length === 0) {
    return { findings, gaps };
  }

  const allSpaceNames = dataSpaces
    .map((ds) => String(ds.DataSpaceApiName ?? ds.Name ?? ds.Id ?? '').trim())
    .filter(Boolean);

  const allowedSet =
    options.allowedDataSpaces !== undefined
      ? new Set(options.allowedDataSpaces.map((s) => s.toLowerCase()))
      : undefined;

  // Attempt to resolve PermissionSet -> DataSpace grants if DataSpacePermissionSet exists
  let grantedSpacesByPs = new Map<string, Set<string>>();
  let resolvedPerPsSpaces = false;
  let psSpacesErr: string | undefined;
  try {
    const psSpaces = await client.query(
      'SELECT DataSpace.DataSpaceApiName, DataSpace.Name, PermissionSetId FROM DataSpacePermissionSet'
    );
    resolvedPerPsSpaces = true;
    for (const r of psSpaces) {
      const pid = String(r.PermissionSetId ?? '');
      const ds = (r.DataSpace as Record<string, unknown> | undefined) ?? {};
      const dsName = String(ds.DataSpaceApiName ?? ds.Name ?? '').trim();
      if (!pid || !dsName) continue;
      const set = grantedSpacesByPs.get(pid) ?? new Set<string>();
      set.add(dsName);
      grantedSpacesByPs.set(pid, set);
    }
  } catch (err) {
    resolvedPerPsSpaces = false;
    const rawErr = err instanceof Error ? err.message : String(err);
    psSpacesErr = /sObject type 'DataSpacePermissionSet' is not supported|INVALID_TYPE/i.test(rawErr)
      ? 'Salesforce does not expose these assignments to queries in this org. Check them in Setup, under Data Space Management on each agent permission set'
      : rawErr.replace(/\s+/g, ' ').trim();
  }

  // Assignments only matter when some Data Space could be off limits: one outside the policy,
  // or, with no policy, a second Data Space.
  const assignmentsMatter =
    allowedSet !== undefined
      ? allSpaceNames.some((name) => !allowedSet.has(name.toLowerCase()))
      : dataSpaces.length > 1;

  // DC-1: When those assignments cannot be read, emit ONE scoped gap
  if (!resolvedPerPsSpaces && assignmentsMatter) {
    gaps.push({
      layer: 'org',
      reason: `DC-002: org has ${allSpaceNames.length} Data Space(s) (${allSpaceNames.join(', ')}), but per-PermissionSet Data Space assignments could not be queried`,
      ...(psSpacesErr ? { detail: psSpacesErr } : {}),
    });
  }

  const retrieverSpaces = new Set(
    (options.retrieverDataSpaces ?? []).map((s) => s.toLowerCase())
  );

  for (const principal of ctx.agentPrincipals) {
    const principalSpaces = new Set<string>();
    if (resolvedPerPsSpaces) {
      for (const psId of principal.effectivePermissionSetIds) {
        for (const sp of grantedSpacesByPs.get(psId) ?? []) {
          principalSpaces.add(sp);
        }
      }
    }

    if (allowedSet !== undefined) {
      // Check reachable retriever bindings against policy
      for (const rSpace of options.retrieverDataSpaces ?? []) {
        if (!allowedSet.has(rSpace.toLowerCase())) {
          findings.push({
            ruleId: 'DC-002',
            layer: 'org',
            severity: 'high',
            title: `Agent retriever references prohibited Data Space '${rSpace}' for '${principal.username}'`,
            location: `org:${client.username}/DataSpace/${rSpace}`,
            evidence: `Reachable retriever/grounding source binds Data Space '${rSpace}', which is outside allowedDataSpaces [${(options.allowedDataSpaces ?? []).join(', ') || 'none'}]`,
            remediation:
              'Rebind the agent’s Data Library / retriever to an authorized Data Space and revoke excess Data Space permissions from the Einstein Agent User.',
            metadata: { username: principal.username, dataSpace: rSpace, reachable: true },
          });
        }
      }

      // Check granted Data Spaces against policy
      for (const sp of principalSpaces) {
        if (!allowedSet.has(sp.toLowerCase())) {
          const isReachable = retrieverSpaces.has(sp.toLowerCase());
          findings.push({
            ruleId: 'DC-002',
            layer: 'org',
            severity: isReachable ? 'high' : 'medium',
            title: `Agent user '${principal.username}' has access to Data Space '${sp}' outside policy`,
            location: `org:${client.username}/DataSpace/${sp}`,
            evidence: `Principal '${principal.username}' is granted Data Space '${sp}', which is not in allowedDataSpaces [${(options.allowedDataSpaces ?? []).join(', ') || 'none'}]`,
            remediation:
              'Restrict the Einstein Agent User’s Data Space assignments to only the Data Spaces required by its domain/region.',
            metadata: { username: principal.username, dataSpace: sp, reachable: isReachable },
          });
        }
      }
    } else if (principalSpaces.size > 1) {
      // Zero-config review finding when an agent user spans multiple Data Spaces
      const sortedSpaces = [...principalSpaces].sort();
      findings.push({
        ruleId: 'DC-002',
        layer: 'org',
        severity: 'medium',
        title: `Agent user '${principal.username}' is assigned to multiple Data Spaces (${sortedSpaces.join(', ')})`,
        location: `org:${client.username}/DataSpace/${principal.username}`,
        evidence: `Principal '${principal.username}' has access to ${sortedSpaces.length} Data Spaces [${sortedSpaces.join(', ')}]; multi-space access weakens tenant/region RAG isolation`,
        remediation:
          'Limit the Einstein Agent User to the minimum required Data Space(s) and declare `agentSecurity.allowedDataSpaces` in `.agentsecrc.yaml`.',
        metadata: { username: principal.username, dataSpaces: sortedSpaces },
      });
    }
  }

  return { findings, gaps };
}
