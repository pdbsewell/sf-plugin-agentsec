/**
 * Effective Agent Security Context:
 * Models per-agent, per-deployment execution paths and resolves effective
 * Salesforce principal permissions accurately across:
 *   - Profile-owned PermissionSets
 *   - Direct PermissionSetAssignments (active & non-expired)
 *   - PermissionSetGroup memberships + Muting PermissionSets
 *     (a muted grant inside a group suppresses only that group's grant,
 *      never an independent direct assignment)
 */

import { OrgClient, SoqlRecord } from '../salesforce/orgClient.js';
import { AuditGap } from '../types.js';

export type EvidenceState = 'observed' | 'declared' | 'inferred' | 'unknown';

export interface Fact<T> {
  value?: T;
  state: EvidenceState;
  source: string;
  observedAt?: string;
  complete: boolean;
  gap?: string;
}

export type PrincipalKind = 'agent' | 'guest' | 'endUser' | 'integration';

export interface EffectiveGrant {
  permission: string;
  granted: boolean;
  sources: string[];
  mutedInGroups?: string[];
}

export interface EffectivePrincipal {
  userId?: string;
  username: string;
  name?: string;
  kind: PrincipalKind;
  profileId?: string;
  profileName?: string;
  /** Active, non-expired direct PermissionSet IDs (including profile-owned PS). */
  directPermissionSetIds: string[];
  /** Active, non-expired PermissionSetGroup IDs. */
  groupIds: string[];
  /** All confirmed effective PermissionSet IDs (direct + profile + confirmed Updated group aggregates). */
  effectivePermissionSetIds: string[];
  /** Group aggregate PermissionSet IDs whose PermissionSetGroup status was not confirmed Updated. */
  uncertainPermissionSetIds?: string[];
  /** Reasons why specific assigned PermissionSetGroups could not be confirmed current. */
  uncertainGroupReasons?: Record<string, string>;
  /** Map of permissionSetId -> human-readable Label/Name. */
  permissionSetLabels: Record<string, string>;
  /** Effective system permissions after applying PSG muting semantics. */
  systemPermissions: Record<string, EffectiveGrant>;
  /** Effective object CRUD after applying PSG muting semantics. */
  objectPermissions: Record<
    string,
    {
      read: EffectiveGrant;
      create: EffectiveGrant;
      edit: EffectiveGrant;
      delete: EffectiveGrant;
      viewAll: EffectiveGrant;
      modifyAll: EffectiveGrant;
    }
  >;
  complete: boolean;
  gaps: AuditGap[];
}

export interface ExecutionPath {
  agentKey: string;
  versionKey: string;
  deploymentKey: string;
  channel: string;
  authentication: Fact<'anonymous' | 'authenticated' | 'mixed'>;
  principal: Fact<{ kind: PrincipalKind; key: string }>;
  actionKeys: string[];
  retrieverKeys: string[];
}

export interface AgentSecurityContext {
  orgUsername: string;
  observedAt: string;
  principals: Record<string, EffectivePrincipal>;
  agentPrincipals: EffectivePrincipal[];
  guestPrincipals: EffectivePrincipal[];
  executionPaths: ExecutionPath[];
  gaps: AuditGap[];
}

export interface RawPermissionSetGrant {
  id: string;
  label: string;
  isMuting?: boolean;
  groupId?: string;
  systemPerms: Record<string, boolean>;
  objectPerms?: Record<
    string,
    {
      read?: boolean;
      create?: boolean;
      edit?: boolean;
      delete?: boolean;
      viewAll?: boolean;
      modifyAll?: boolean;
    }
  >;
}

/**
 * Pure resolver for Salesforce PermissionSet + PermissionSetGroup + Muting semantics.
 *
 * Rule:
 * - A direct grant (or profile-owned grant) is NEVER cancelled by a Muting PermissionSet
 *   inside a PermissionSetGroup.
 * - Within a PermissionSetGroup, a Muting PermissionSet cancels grants coming from
 *   member PermissionSets of THAT SAME group.
 */
export function resolveEffectiveSystemPermissions(
  directGrants: RawPermissionSetGrant[],
  groupMembersByGroupId: Record<string, RawPermissionSetGrant[]>,
  mutingByGroupId: Record<string, RawPermissionSetGrant[]>
): Record<string, EffectiveGrant> {
  const result: Record<string, EffectiveGrant> = {};

  const ensure = (perm: string): EffectiveGrant => {
    if (!result[perm]) {
      result[perm] = { permission: perm, granted: false, sources: [] };
    }
    return result[perm];
  };

  // 1. Direct & profile-owned grants (immune to group muting)
  for (const ps of directGrants) {
    for (const [perm, val] of Object.entries(ps.systemPerms)) {
      if (!val) continue;
      const entry = ensure(perm);
      entry.granted = true;
      if (!entry.sources.includes(ps.label)) entry.sources.push(ps.label);
    }
  }

  // 2. Group-derived grants (subject to that group's Muting PermissionSets)
  for (const [groupId, members] of Object.entries(groupMembersByGroupId)) {
    const muters = mutingByGroupId[groupId] ?? [];
    const mutedPerms = new Set<string>();
    for (const m of muters) {
      for (const [perm, val] of Object.entries(m.systemPerms)) {
        if (val) mutedPerms.add(perm);
      }
    }

    for (const ps of members) {
      for (const [perm, val] of Object.entries(ps.systemPerms)) {
        if (!val) continue;
        const entry = ensure(perm);
        if (mutedPerms.has(perm)) {
          entry.mutedInGroups = entry.mutedInGroups ?? [];
          if (!entry.mutedInGroups.includes(groupId)) entry.mutedInGroups.push(groupId);
          continue;
        }
        entry.granted = true;
        const src = `${ps.label} (via PSG:${groupId})`;
        if (!entry.sources.includes(src)) entry.sources.push(src);
      }
    }
  }

  return result;
}

/**
 * Pure helper to determine whether a PermissionSetAssignment record is active and non-expired.
 */
export function isAssignmentActive(row: SoqlRecord, nowMs = Date.now()): boolean {
  if (row.IsActive === false) return false;
  if (row.ExpirationDate) {
    const exp = Date.parse(String(row.ExpirationDate));
    if (!Number.isNaN(exp) && exp <= nowMs) return false;
  }
  return true;
}

const CONTEXT_SYSTEM_PERM_FIELDS = [
  'PermissionsModifyAllData',
  'PermissionsViewAllData',
  'PermissionsAuthorApex',
  'PermissionsApiEnabled',
  'PermissionsManageUsers',
  'PermissionsBulkApiHardDelete',
  'PermissionsExportReport',
  'PermissionsViewSetup',
  'PermissionsUseAnyApiClient',
] as const;

function inList(ids: string[]): string {
  return `(${ids.filter(Boolean).map((id) => `'${id.replace(/'/g, '')}'`).join(',')})`;
}

/**
 * Resolves the effective AgentSecurityContext for an org via read-only OrgClient queries.
 * Uses describe-aware field selection so org editions lacking optional PermissionSet
 * columns (e.g., PermissionsUseAnyApiClient) degrade cleanly without breaking the query.
 */
export async function buildAgentSecurityContext(
  client: OrgClient,
  options: { nowMs?: number } = {}
): Promise<AgentSecurityContext> {
  const nowMs = options.nowMs ?? Date.now();
  const observedAt = new Date(nowMs).toISOString();
  const gaps: AuditGap[] = [];
  const principals: Record<string, EffectivePrincipal> = {};

  const safeSoql = async (label: string, soql: string): Promise<SoqlRecord[] | null> => {
    try {
      return await client.query(soql);
    } catch (err) {
      gaps.push({
        layer: 'org',
        reason: `SOQL failed (${label})`,
        detail: err instanceof Error ? err.message : String(err),
      });
      return null;
    }
  };

  // Discover available PermissionSet system-permission columns safely
  let availablePsFields: Set<string>;
  try {
    availablePsFields = await client.describeFields('PermissionSet', false);
  } catch {
    availablePsFields = new Set<string>(CONTEXT_SYSTEM_PERM_FIELDS);
  }
  const queryablePermFields = CONTEXT_SYSTEM_PERM_FIELDS.filter(
    (f) => availablePsFields.size === 0 || availablePsFields.has(f)
  );

  // Discover active Einstein Agent Users and Guest Users
  const agentUserRows =
    (await safeSoql(
      'context_agent_users',
      "SELECT Id, Username, Name, ProfileId, Profile.Name FROM User WHERE Profile.Name = 'Einstein Agent User' AND IsActive = true"
    )) ?? [];
  const guestUserRows =
    (await safeSoql(
      'context_guest_users',
      "SELECT Id, Username, Name, ProfileId, Profile.Name FROM User WHERE UserType = 'Guest' AND IsActive = true"
    )) ?? [];

  const registerPrincipal = (row: SoqlRecord, kind: PrincipalKind): EffectivePrincipal => {
    const id = String(row.Id ?? '');
    const username = String(row.Username ?? row.Name ?? id);
    const key = id || username;
    if (!principals[key]) {
      const profile = (row.Profile as Record<string, unknown> | undefined) ?? {};
      principals[key] = {
        userId: id || undefined,
        username,
        name: row.Name ? String(row.Name) : undefined,
        kind,
        profileId: row.ProfileId ? String(row.ProfileId) : undefined,
        profileName: profile.Name ? String(profile.Name) : undefined,
        directPermissionSetIds: [],
        groupIds: [],
        effectivePermissionSetIds: [],
        uncertainPermissionSetIds: [],
        uncertainGroupReasons: {},
        permissionSetLabels: {},
        systemPermissions: {},
        objectPermissions: {},
        complete: true,
        gaps: [],
      };
    }
    return principals[key];
  };

  const agentPrincipals = agentUserRows.map((r) => registerPrincipal(r, 'agent'));
  const guestPrincipals = guestUserRows.map((r) => registerPrincipal(r, 'guest'));
  const allPrincipals = [...agentPrincipals, ...guestPrincipals];

  if (allPrincipals.length === 0) {
    return {
      orgUsername: client.username,
      observedAt,
      principals,
      agentPrincipals,
      guestPrincipals,
      executionPaths: [],
      gaps,
    };
  }

  const userIds = allPrincipals.map((p) => p.userId).filter((id): id is string => Boolean(id));
  const profileIds = [
    ...new Set(allPrincipals.map((p) => p.profileId).filter((id): id is string => Boolean(id))),
  ];

  // Fetch PermissionSetAssignments (including IsActive, ExpirationDate, PermissionSetGroupId when available)
  let psaFieldsAvailable: Set<string>;
  try {
    psaFieldsAvailable = await client.describeFields('PermissionSetAssignment', false);
  } catch {
    psaFieldsAvailable = new Set<string>(['AssigneeId', 'PermissionSetId', 'PermissionSetGroupId', 'IsActive', 'ExpirationDate']);
  }
  const psaCols = ['AssigneeId', 'PermissionSetId'];
  if (psaFieldsAvailable.size === 0 || psaFieldsAvailable.has('PermissionSetGroupId')) {
    psaCols.push('PermissionSetGroupId');
  }
  if (psaFieldsAvailable.size === 0 || psaFieldsAvailable.has('IsActive')) {
    psaCols.push('IsActive');
  }
  if (psaFieldsAvailable.size === 0 || psaFieldsAvailable.has('ExpirationDate')) {
    psaCols.push('ExpirationDate');
  }

  const psaRows =
    userIds.length > 0
      ? await safeSoql(
          'context_psa',
          `SELECT ${psaCols.join(', ')} FROM PermissionSetAssignment WHERE AssigneeId IN ${inList(userIds)}`
        )
      : [];

  if (psaRows === null) {
    for (const p of allPrincipals) p.complete = false;
  }

  // Track direct PS IDs and PSG assignments (preserving candidate aggregate PermissionSetId!)
  const allPsIds = new Set<string>();
  const allGroupIds = new Set<string>();
  const directByUser = new Map<string, Set<string>>();
  const groupsByUser = new Map<string, Map<string, string | undefined>>();

  for (const row of psaRows ?? []) {
    if (!isAssignmentActive(row, nowMs)) continue;
    const uid = String(row.AssigneeId ?? '');
    const psId = String(row.PermissionSetId ?? '');
    const grpId = row.PermissionSetGroupId ? String(row.PermissionSetGroupId) : '';
    if (!uid) continue;

    if (grpId) {
      allGroupIds.add(grpId);
      const gm = groupsByUser.get(uid) ?? new Map<string, string | undefined>();
      gm.set(grpId, psId || undefined);
      groupsByUser.set(uid, gm);
      if (psId) allPsIds.add(psId);
    } else if (psId) {
      allPsIds.add(psId);
      const ds = directByUser.get(uid) ?? new Set<string>();
      ds.add(psId);
      directByUser.set(uid, ds);
    }
  }

  // Profile-owned PermissionSets
  const profilePsByProfileId = new Map<string, string>();
  if (profileIds.length > 0) {
    const profPsRows = await safeSoql(
      'context_profile_ps',
      `SELECT Id, ProfileId FROM PermissionSet WHERE IsOwnedByProfile = true AND ProfileId IN ${inList(profileIds)}`
    );
    for (const r of profPsRows ?? []) {
      const pid = String(r.ProfileId ?? '');
      const psId = String(r.Id ?? '');
      if (pid && psId) {
        profilePsByProfileId.set(pid, psId);
        allPsIds.add(psId);
      }
    }
    if (profPsRows !== null) {
      for (const pid of profileIds) {
        if (!profilePsByProfileId.has(pid)) {
          gaps.push({
            layer: 'org',
            reason: `Missing profile-owned PermissionSet for ProfileId '${pid}'`,
          });
          for (const p of allPrincipals) {
            if (p.profileId === pid) p.complete = false;
          }
        }
      }
    }
  }

  // T08 / Fix 09: Resolve authoritative Type='Group' aggregate PermissionSets and reconcile ALL assigned group statuses
  const aggregatePsByGroupId = new Map<string, string>();
  const confirmedUpdatedGroupIds = new Set<string>();
  const uncertainGroupReasonById = new Map<string, string>();
  if (allGroupIds.size > 0) {
    const psgStatusRows = await safeSoql(
      'context_psg_status',
      `SELECT Id, Status FROM PermissionSetGroup WHERE Id IN ${inList([...allGroupIds])}`
    );
    const statusByGroupId = new Map<string, string>();
    for (const r of psgStatusRows ?? []) {
      const gid = String(r.Id ?? '').trim();
      if (gid) statusByGroupId.set(gid, r.Status === undefined || r.Status === null ? '' : String(r.Status));
    }

    for (const gid of allGroupIds) {
      if (psgStatusRows === null) {
        // Query failure diagnostic already recorded by safeSoql; record per-group uncertainty without duplicating ctx.gaps
        uncertainGroupReasonById.set(
          gid,
          `PermissionSetGroup '${gid}' status could not be verified because the status query failed; aggregate permissions cannot be confirmed current`
        );
        continue;
      }
      if (!statusByGroupId.has(gid)) {
        const reason = `PermissionSetGroup '${gid}' was missing from status query response; aggregate permissions cannot be confirmed current`;
        uncertainGroupReasonById.set(gid, reason);
        gaps.push({ layer: 'org', reason });
        continue;
      }
      const rawStatus = statusByGroupId.get(gid) ?? '';
      const normStatus = rawStatus.trim().toLowerCase();
      if (normStatus === '') {
        const reason = `PermissionSetGroup '${gid}' returned blank Status; aggregate permissions cannot be confirmed current`;
        uncertainGroupReasonById.set(gid, reason);
        gaps.push({ layer: 'org', reason });
      } else if (normStatus !== 'updated') {
        const reason = `PermissionSetGroup '${gid}' has non-Updated Status='${rawStatus.trim()}'; aggregate permissions may be stale`;
        uncertainGroupReasonById.set(gid, reason);
        gaps.push({ layer: 'org', reason });
      } else {
        confirmedUpdatedGroupIds.add(gid);
      }
    }

    const aggRows = await safeSoql(
      'context_psg_aggregates',
      `SELECT Id, PermissionSetGroupId, Type FROM PermissionSet WHERE PermissionSetGroupId IN ${inList([...allGroupIds])} AND Type = 'Group'`
    );
    for (const r of aggRows ?? []) {
      const gid = String(r.PermissionSetGroupId ?? '');
      const psId = String(r.Id ?? '');
      if (gid && psId) {
        aggregatePsByGroupId.set(gid, psId);
        allPsIds.add(psId);
      }
    }
  }

  // Fetch PermissionSet metadata + system permission flags in one batched query
  const psGrantById = new Map<string, RawPermissionSetGrant & { type?: string; groupId?: string }>();
  if (allPsIds.size > 0) {
    const typeCol =
      availablePsFields.size === 0 || availablePsFields.has('Type') ? ', Type' : '';
    const psgCol =
      availablePsFields.size === 0 || availablePsFields.has('PermissionSetGroupId')
        ? ', PermissionSetGroupId'
        : '';
    const psRows = await safeSoql(
      'context_ps_details',
      `SELECT Id, Name, Label${typeCol}${psgCol}${queryablePermFields.length > 0 ? `, ${queryablePermFields.join(', ')}` : ''} FROM PermissionSet WHERE Id IN ${inList([...allPsIds])}`
    );
    for (const r of psRows ?? []) {
      const id = String(r.Id ?? '');
      if (!id) continue;
      const label = String(r.Label ?? r.Name ?? id);
      const rawType = String(r.Type ?? '');
      const isMuting = rawType.toLowerCase().includes('muting');
      const systemPerms: Record<string, boolean> = {};
      for (const f of queryablePermFields) {
        if (r[f] === true) systemPerms[f] = true;
      }
      psGrantById.set(id, {
        id,
        label,
        isMuting,
        type: rawType || undefined,
        groupId: r.PermissionSetGroupId ? String(r.PermissionSetGroupId) : undefined,
        systemPerms,
      });
    }
  }

  // Assemble effective permissions for each principal using authoritative aggregates + completeness reconciliation
  for (const p of allPrincipals) {
    const directIds = new Set<string>(p.userId ? (directByUser.get(p.userId) ?? []) : []);
    if (p.profileId) {
      const profPs = profilePsByProfileId.get(p.profileId);
      if (profPs) directIds.add(profPs);
    }
    const groupMap = p.userId ? (groupsByUser.get(p.userId) ?? new Map<string, string | undefined>()) : new Map<string, string | undefined>();
    const groupIds = new Set<string>(groupMap.keys());

    p.directPermissionSetIds = [...directIds];
    p.groupIds = [...groupIds];

    const directGrants: RawPermissionSetGrant[] = [];
    const effectivePsIds = new Set<string>();

    for (const id of directIds) {
      const g = psGrantById.get(id);
      if (!g) {
        p.complete = false;
        const gap: AuditGap = {
          layer: 'org',
          reason: `Missing PermissionSet details for direct/profile grant '${id}' on '${p.username}'`,
        };
        p.gaps.push(gap);
        gaps.push(gap);
        continue;
      }
      directGrants.push(g);
      p.permissionSetLabels[id] = g.label;
      effectivePsIds.add(id);
    }

    // Resolve each PermissionSetGroup via its authoritative Type='Group' aggregate (never silently union raw members).
    // Fix 09: Only groups with positive Status='Updated' + resolved aggregate + details contribute to confirmed effective grants;
    // uncertain group aggregates are preserved separately in uncertainPermissionSetIds for review.
    const uncertainPsIds = new Set<string>();
    const uncertainGroupReasons: Record<string, string> = {};
    for (const [gid, candidatePsId] of groupMap.entries()) {
      let verifiedAggId = aggregatePsByGroupId.get(gid);
      if (!verifiedAggId && candidatePsId) {
        const cand = psGrantById.get(candidatePsId);
        if (cand && cand.type === 'Group' && (!cand.groupId || cand.groupId === gid)) {
          verifiedAggId = candidatePsId;
        }
      }
      if (!verifiedAggId) {
        p.complete = false;
        const reason = `Could not resolve authoritative Type='Group' aggregate PermissionSet for group '${gid}' on '${p.username}'`;
        uncertainGroupReasons[gid] = reason;
        const gap: AuditGap = { layer: 'org', reason };
        p.gaps.push(gap);
        gaps.push(gap);
        continue;
      }
      const aggGrant = psGrantById.get(verifiedAggId);
      if (!aggGrant) {
        p.complete = false;
        const reason = `Missing PermissionSet details for group aggregate '${verifiedAggId}' (group '${gid}') on '${p.username}'`;
        uncertainGroupReasons[gid] = reason;
        const gap: AuditGap = { layer: 'org', reason };
        p.gaps.push(gap);
        gaps.push(gap);
        continue;
      }
      p.permissionSetLabels[verifiedAggId] = aggGrant.label;
      if (!confirmedUpdatedGroupIds.has(gid)) {
        p.complete = false;
        const reason =
          uncertainGroupReasonById.get(gid) ??
          `PermissionSetGroup '${gid}' status was not confirmed Updated; aggregate permissions cannot be treated as confirmed`;
        uncertainPsIds.add(verifiedAggId);
        uncertainGroupReasons[gid] = reason;
        p.gaps.push({ layer: 'org', reason });
        continue;
      }
      directGrants.push(aggGrant);
      effectivePsIds.add(verifiedAggId);
    }

    p.effectivePermissionSetIds = [...effectivePsIds];
    p.uncertainPermissionSetIds = [...uncertainPsIds];
    p.uncertainGroupReasons = uncertainGroupReasons;
    p.systemPermissions = resolveEffectiveSystemPermissions(directGrants, {}, {});
  }

  return {
    orgUsername: client.username,
    observedAt,
    principals,
    agentPrincipals,
    guestPrincipals,
    executionPaths: [],
    gaps,
  };
}
