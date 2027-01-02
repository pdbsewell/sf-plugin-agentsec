/**
 * Org platform configuration & identity posture auditor (Rules A1-A3, B1-B2).
 * Ported from breaking-agentforce/scripts/redteam_recon.py and config-audit-rules.md,
 * running directly over @salesforce/core Connection instead of shelling out to sf.
 */

import { AGENT_USER_PROFILE, findAgentUsers, inList } from '../core/agentUsers.js';
import { OrgClient, SoqlRecord } from '../salesforce/orgClient.js';
import { AuditGap, Finding, Severity } from '../types.js';

const CORE_DANGEROUS_PS_FIELDS = [
  'PermissionsModifyAllData',
  'PermissionsViewAllData',
  'PermissionsAuthorApex',
  'PermissionsApiEnabled',
] as const;

const EXTENDED_DANGEROUS_PS_FIELDS = [
  'PermissionsManageUsers',
  'PermissionsBulkApiHardDelete',
  'PermissionsExportReport',
  'PermissionsViewSetup',
  'PermissionsUseAnyApiClient',
] as const;

/**
 * SOQL accepts SObjectType but REST/jsforce JSON often returns SobjectType (lowercase 'o').
 */
export function objectLabel(record: SoqlRecord): string {
  return String(record.SobjectType ?? record.SObjectType ?? '').trim();
}

function nestedStr(record: SoqlRecord, key: string, subkey: string): string {
  const sub = record[key];
  if (sub && typeof sub === 'object') {
    return String((sub as Record<string, unknown>)[subkey] ?? '');
  }
  return '';
}

/**
 * Permission sets that Salesforce itself gives agent users: the three that
 * `sf org create agent-user` assigns, and Data Cloud User (GenieUserEnhancedSecurity).
 * Other Salesforce permission sets, such as its admin ones, are on an agent user only because
 * the org put them there, so they don't belong in this list.
 */
const DEFAULT_AGENT_PERMISSION_SETS = new Set([
  'AgentforceServiceAgentBase',
  'AgentforceServiceAgentUser',
  'EinsteinGPTPromptTemplateUser',
  'GenieUserEnhancedSecurity',
]);

/** The name alone proves nothing: an org can give its own permission set the same one. */
function isDefaultAgentPermissionSet(ps: Record<string, unknown>): boolean {
  return ps.IsCustom === false && DEFAULT_AGENT_PERMISSION_SETS.has(String(ps.Name ?? ''));
}

/** Access the org did not set up stays visible, but doesn't fail the default high gate. */
function capDefaultAccess(severity: Severity, isDefault: boolean): Severity {
  return isDefault && (severity === 'critical' || severity === 'high') ? 'medium' : severity;
}

const DEFAULT_ACCESS_EVIDENCE = '. This comes from access that Salesforce gives agent users by default, not from this org\'s own setup';
const DEFAULT_ACCESS_REMEDIATION =
  'This is one of Salesforce\'s standard permission sets. If the agent doesn\'t need this access, replace the standard permission set with a custom one that grants only what its actions use, and test the agent afterwards.';
const DEFAULT_PROFILE_REMEDIATION =
  'This access is part of Salesforce\'s standard Einstein Agent User profile, so changing the agent\'s permission sets doesn\'t remove it. Take it into account when you decide what the agent\'s actions may do, and check that they don\'t use this object unless they need to.';

const PLATFORM_METADATA_PREFIXES = [
  'AbnExperiment', 'Activation', 'Actv', 'CalculatedAffinity',
  'DataAction', 'DataAnlyt', 'DataCalcInsight', 'DataCommCap',
  'DataCommunicationCap', 'DataConn', 'DataContentLens', 'DataCustomCode',
  'DataGraph', 'DataKit', 'DataLakeObject', 'DataModel', 'DataMultiOrg',
  'DataObj', 'DataPackageKit', 'DataPlatform', 'DataQueryWorkspace',
  'DataQuickAttr', 'DataRemoteOrg', 'DataSemanticSearch', 'DataSource',
  'DataSpace', 'DataSrcDataModel', 'DataStream', 'EngagementSignal',
  'ExtData', 'ExternalData', 'FieldSrcTrgt', 'IdRsol', 'IdentityResolution',
  'IdpConfiguration', 'InternalData', 'InternalOrganization', 'MarketSegment',
  'MktCalc', 'MktData', 'MktDatalake', 'MktField', 'MktML',
  'ObjectSourceTarget', 'Personalization', 'SemanticModel', 'StreamingAppData',
];

export function isBusinessSObject(sobject: string): boolean {
  if (!sobject) return false;
  if (sobject.endsWith('__c') || sobject.endsWith('__dlm')) return true;
  if (sobject.endsWith('Def') || sobject.endsWith('Definition')) return false;
  return !PLATFORM_METADATA_PREFIXES.some((prefix) => sobject.startsWith(prefix));
}

/**
 * Network returns only the sites the audit user may see, and no error for the rest.
 * Each Experience Cloud site also has one Site row of type ChatterNetwork (its
 * ChatterNetworkPicasso companion is not a separate site), so a shortfall means hidden sites.
 */
async function recordHiddenExperienceSites(
  client: OrgClient,
  visibleNetworks: number,
  gaps: AuditGap[]
): Promise<void> {
  try {
    const sites = await client.query(
      "SELECT Id, MasterLabel FROM Site WHERE SiteType = 'ChatterNetwork'"
    );
    const hidden = sites.length - visibleNetworks;
    if (hidden > 0) {
      gaps.push({
        layer: 'org',
        reason: `ORG-B1: ${hidden} of ${sites.length} Experience Cloud site(s) are not visible to the audit user, so their public exposure was not checked`,
        detail: `Sites in this org: ${sites.map((s) => String(s.MasterLabel ?? '')).sort().join(', ')}`,
      });
    }
  } catch (err) {
    gaps.push({
      layer: 'org',
      reason: `ORG-B1: could not confirm that all Experience Cloud sites are visible to the audit user`,
      detail: err instanceof Error ? err.message : String(err),
    });
  }
}

export interface OrgPostureResult {
  runningUsers: string[];
  experienceSites: Array<{ name: string; status: string }>;
  guestUsers: string[];
  findings: Finding[];
  gaps: AuditGap[];
  filteredPlatformObjects: number;
}

export async function auditOrgPosture(client: OrgClient): Promise<OrgPostureResult> {
  const findings: Finding[] = [];
  const gaps: AuditGap[] = [];
  const runningUsers: string[] = [];
  const experienceSites: Array<{ name: string; status: string }> = [];
  const guestUsers: string[] = [];

  const safeSoql = async (label: string, soql: string): Promise<SoqlRecord[]> => {
    try {
      return await client.query(soql);
    } catch (err) {
      gaps.push({
        layer: 'org',
        reason: `SOQL failed (${label})`,
        detail: err instanceof Error ? err.message : String(err),
      });
      return [];
    }
  };

  // 1. Active Einstein Agent Users
  const agents = await findAgentUsers(client);
  gaps.push(...agents.gaps);
  const usernameById = new Map<string, string>();
  const agentProfileIds = new Set<string>();
  for (const u of agents.users) {
    if (u.Username) runningUsers.push(String(u.Username));
    if (u.Id) usernameById.set(String(u.Id), String(u.Username ?? u.Id));
    if (u.ProfileId && nestedStr(u, 'Profile', 'Name') === AGENT_USER_PROFILE) agentProfileIds.add(String(u.ProfileId));
  }

  // 2. Rules A1 & A3: Dangerous PermissionSet grants on Einstein Agent User
  let psAvailableFields = new Set<string>();
  try {
    psAvailableFields = await client.describeFields('PermissionSet', false);
  } catch {
    // Fall back to core fields when describe is unavailable
  }
  const selectedPsFields: string[] = [
    ...CORE_DANGEROUS_PS_FIELDS,
    ...EXTENDED_DANGEROUS_PS_FIELDS.filter((f) => psAvailableFields.has(f)),
  ];

  const psa =
    usernameById.size > 0
      ? await safeSoql(
          'running_user_perms',
          `SELECT AssigneeId, PermissionSetId, PermissionSet.Label, PermissionSet.Name, PermissionSet.IsCustom, ${selectedPsFields
            .map((f) => `PermissionSet.${f}`)
            .join(', ')} FROM PermissionSetAssignment WHERE AssigneeId IN ${inList([...usernameById.keys()])}`
        )
      : [];

  const agentPsIds = new Set<string>();
  for (const row of psa) {
    const psId = String(row.PermissionSetId ?? '');
    if (psId) agentPsIds.add(psId);
    const ps = (row.PermissionSet as Record<string, unknown> | undefined) ?? {};
    const username = usernameById.get(String(row.AssigneeId ?? '')) ?? AGENT_USER_PROFILE;
    const psLabel = String(ps.Label ?? psId);
    const isDefault = isDefaultAgentPermissionSet(ps);

    const criticalPerms = [
      ps.PermissionsModifyAllData ? 'ModifyAllData' : '',
      ps.PermissionsViewAllData ? 'ViewAllData' : '',
      ps.PermissionsManageUsers ? 'ManageUsers' : '',
      ps.PermissionsBulkApiHardDelete ? 'BulkApiHardDelete' : '',
    ].filter(Boolean);
    const highSysPerms = [
      ps.PermissionsExportReport ? 'ExportReport' : '',
      ps.PermissionsViewSetup ? 'ViewSetup' : '',
      ps.PermissionsUseAnyApiClient ? 'UseAnyApiClient' : '',
    ].filter(Boolean);

    if (criticalPerms.length > 0 || highSysPerms.length > 0) {
      const perms = [...criticalPerms, ...highSysPerms].join(', ');
      findings.push({
        ruleId: 'ORG-A1',
        layer: 'org',
        severity: capDefaultAccess(criticalPerms.length > 0 ? 'critical' : 'high', isDefault),
        title: `Agent running user has ${perms} via '${psLabel}'`,
        location: `org:${client.username}/PermissionSet/${psLabel}`,
        evidence: `User ${username} assigned PermissionSet '${psLabel}' granting ${perms}${isDefault ? DEFAULT_ACCESS_EVIDENCE : ''}`,
        remediation: isDefault
          ? DEFAULT_ACCESS_REMEDIATION
          : 'Strip privileged system permissions (ModifyAllData, ViewAllData, ManageUsers, BulkApiHardDelete, ExportReport, ViewSetup, UseAnyApiClient) from the Einstein Agent User; grant only the specific objects/fields required by agent actions.',
        metadata: { username, permissionSet: psLabel, perms, ...(isDefault ? { salesforceDefault: true } : {}) },
      });
    }

    const hasAuthorApex = Boolean(ps.PermissionsAuthorApex);
    const hasApiEnabled = Boolean(ps.PermissionsApiEnabled);
    if (hasAuthorApex || hasApiEnabled) {
      const perms = [hasAuthorApex ? 'AuthorApex' : '', hasApiEnabled ? 'ApiEnabled' : '']
        .filter(Boolean)
        .join(', ');
      findings.push({
        ruleId: 'ORG-A3',
        layer: 'org',
        severity: capDefaultAccess(hasAuthorApex ? 'high' : 'medium', isDefault),
        title: `Agent running user has elevated API/Apex permission (${perms})`,
        location: `org:${client.username}/PermissionSet/${psLabel}`,
        evidence: `User ${username} assigned PermissionSet '${psLabel}' granting ${perms}${isDefault ? DEFAULT_ACCESS_EVIDENCE : ''}`,
        remediation: isDefault
          ? DEFAULT_ACCESS_REMEDIATION
          : 'Remove AuthorApex and restrict ApiEnabled / Named Credential access to least-privilege scopes.',
        metadata: { username, permissionSet: psLabel, perms, ...(isDefault ? { salesforceDefault: true } : {}) },
      });
    }
  }

  // 3. Rule A2: Running user broad ObjectPermissions
  let filteredPlatformObjects = 0;
  if (agentPsIds.size > 0) {
    const objPerms = await safeSoql(
      'running_user_objects',
      `SELECT Parent.Label, Parent.Name, Parent.IsCustom, Parent.ProfileId, SObjectType, PermissionsCreate, PermissionsEdit, PermissionsDelete, PermissionsViewAllRecords, PermissionsModifyAllRecords FROM ObjectPermissions WHERE ParentId IN ${inList([
        ...agentPsIds,
      ])} AND (PermissionsEdit = true OR PermissionsDelete = true OR PermissionsViewAllRecords = true OR PermissionsModifyAllRecords = true)`
    );
    for (const o of objPerms) {
      const sobject = objectLabel(o);
      if (!isBusinessSObject(sobject)) {
        filteredPlatformObjects += 1;
        continue;
      }
      const psLabel = nestedStr(o, 'Parent', 'Label') || 'PermissionSet';
      const ops = [
        o.PermissionsCreate ? 'Create' : '',
        o.PermissionsEdit ? 'Edit' : '',
        o.PermissionsDelete ? 'Delete' : '',
        o.PermissionsViewAllRecords ? 'ViewAllRecords' : '',
        o.PermissionsModifyAllRecords ? 'ModifyAllRecords' : '',
      ].filter(Boolean);
      const isBroadAll = Boolean(o.PermissionsModifyAllRecords || o.PermissionsViewAllRecords);
      const parent = (o.Parent as Record<string, unknown> | null | undefined) ?? {};
      const onAgentProfile = parent.IsCustom === false && agentProfileIds.has(String(parent.ProfileId ?? ''));
      // Salesforce can't grant access to an object the org created, so that is never a default.
      const isDefault = !sobject.includes('__') && (onAgentProfile || isDefaultAgentPermissionSet(parent));
      findings.push({
        ruleId: 'ORG-A2',
        layer: 'org',
        severity: capDefaultAccess(
          o.PermissionsModifyAllRecords ? 'critical' : isBroadAll || o.PermissionsDelete ? 'high' : 'medium',
          isDefault
        ),
        title: `Agent running user has broad CRUD (${ops.join(', ')}) on ${sobject}`,
        location: `org:${client.username}/ObjectPermissions/${sobject}`,
        evidence: `PermissionSet '${psLabel}' grants ${ops.join(', ')} on ${sobject}${isDefault ? DEFAULT_ACCESS_EVIDENCE : ''}`,
        remediation: isDefault
          ? onAgentProfile
            ? DEFAULT_PROFILE_REMEDIATION
            : DEFAULT_ACCESS_REMEDIATION
          : 'Least-privilege the agent running user to only the objects and operations its actions explicitly need; remove ViewAllRecords/ModifyAllRecords.',
        metadata: { sobject, permissionSet: psLabel, ops, ...(isDefault ? { salesforceDefault: true } : {}) },
      });
    }
  }

  // 4. Rule B1: Public Experience Cloud sites + active Guest users
  const gapsBeforeNetworks = gaps.length;
  const networks = await safeSoql('networks', 'SELECT Id, Name, Status FROM Network');
  if (gaps.length === gapsBeforeNetworks) {
    await recordHiddenExperienceSites(client, networks.length, gaps);
  }
  for (const n of networks) {
    const name = String(n.Name ?? '');
    const status = String(n.Status ?? '');
    experienceSites.push({ name, status });
    if (status.toLowerCase() === 'live') {
      findings.push({
        ruleId: 'ORG-B1',
        layer: 'org',
        severity: 'medium',
        title: `Live Experience Cloud site '${name}' provides potential public exposure`,
        location: `org:${client.username}/Network/${name}`,
        evidence: `Experience site '${name}' has Status=Live — verify whether Agentforce is exposed unauthenticated`,
        remediation:
          'Require authentication for sensitive Agentforce deployments, or strictly scope guest-accessible actions to read-only public operations.',
        metadata: { siteName: name, status },
      });
    }
  }

  // 5. Rule B2: Guest user ObjectPermissions (both profile-owned and custom PermissionSetAssignments)
  const guests = await safeSoql(
    'guest_users',
    "SELECT Id, Name, ProfileId FROM User WHERE UserType = 'Guest' AND IsActive = true"
  );
  const guestProfileIds = new Set<string>();
  for (const g of guests) {
    if (g.Name) guestUsers.push(String(g.Name));
    if (g.ProfileId) guestProfileIds.add(String(g.ProfileId));
  }

  const guestPsIdSet = new Set<string>();
  const guestApiEnabledSources = new Set<string>();
  try {
    const guestPsa = await client.query(
      "SELECT PermissionSetId, PermissionSet.Label, PermissionSet.PermissionsApiEnabled FROM PermissionSetAssignment WHERE Assignee.UserType = 'Guest' AND Assignee.IsActive = true"
    );
    for (const r of guestPsa) {
      const psId = String(r.PermissionSetId ?? '');
      if (psId) guestPsIdSet.add(psId);
      const ps = (r.PermissionSet as Record<string, unknown> | undefined) ?? {};
      if (ps.PermissionsApiEnabled === true) {
        guestApiEnabledSources.add(String(ps.Label ?? psId));
      }
    }
  } catch (err) {
    gaps.push({
      layer: 'org',
      reason: 'guest permission-set assignments could not be read; custom guest permission sets not checked',
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  if (guestProfileIds.size > 0) {
    const guestPs = await safeSoql(
      'guest_profile_ps',
      `SELECT Id, Label, PermissionsApiEnabled FROM PermissionSet WHERE IsOwnedByProfile = true AND ProfileId IN ${inList([
        ...guestProfileIds,
      ])}`
    );
    for (const p of guestPs) {
      const psId = String(p.Id ?? '');
      if (psId) guestPsIdSet.add(psId);
      if (p.PermissionsApiEnabled === true) {
        guestApiEnabledSources.add(String(p.Label ?? psId));
      }
    }
  }

  // Rule B3: Guest User has ApiEnabled (allows bypassing conversational agent guardrails via direct API)
  for (const sourceLabel of guestApiEnabledSources) {
    findings.push({
      ruleId: 'ORG-B3',
      layer: 'org',
      severity: 'high',
      title: `Active Guest user has ApiEnabled via '${sourceLabel}'`,
      location: `org:${client.username}/GuestPermissionSet/${sourceLabel}`,
      evidence: `Guest profile/permission set '${sourceLabel}' grants PermissionsApiEnabled=true`,
      remediation:
        'Remove ApiEnabled from Guest User profiles and Guest Permission Sets so unauthenticated callers cannot bypass Agentforce conversational guardrails via direct API calls.',
      metadata: { permissionSet: sourceLabel },
    });
  }

  const guestPsIds = [...guestPsIdSet];
  if (guestPsIds.length > 0) {
    const guestObjs = await safeSoql(
      'guest_object_perms',
      `SELECT Parent.Label, SObjectType, PermissionsRead, PermissionsCreate, PermissionsEdit, PermissionsDelete FROM ObjectPermissions WHERE ParentId IN ${inList(
        guestPsIds
      )} AND (PermissionsRead = true OR PermissionsCreate = true OR PermissionsEdit = true OR PermissionsDelete = true)`
    );
    for (const o of guestObjs) {
      const sobject = objectLabel(o);
      if (!isBusinessSObject(sobject)) continue;
      const psLabel = nestedStr(o, 'Parent', 'Label') || 'Guest PermissionSet';
      const ops = [
        o.PermissionsRead ? 'Read' : '',
        o.PermissionsCreate ? 'Create' : '',
        o.PermissionsEdit ? 'Edit' : '',
        o.PermissionsDelete ? 'Delete' : '',
      ].filter(Boolean);
      const mutating = Boolean(o.PermissionsCreate || o.PermissionsEdit || o.PermissionsDelete);
      const isPublicKnowledgeReadOnly = !mutating && sobject.toLowerCase().endsWith('__kav');
      findings.push({
        ruleId: 'ORG-B2',
        layer: 'org',
        severity: Boolean(o.PermissionsEdit || o.PermissionsDelete)
          ? 'critical'
          : isPublicKnowledgeReadOnly
            ? 'low'
            : 'high',
        title: `Active Guest user has ${ops.join('/')} access on ${sobject}`,
        location: `org:${client.username}/GuestObjectPermissions/${sobject}`,
        evidence: `Guest permission set '${psLabel}' grants ${ops.join(', ')} on ${sobject}`,
        remediation:
          'Remove unnecessary object access from Guest Profiles and Guest Permission Sets; use narrowly scoped Guest Sharing Rules only for public data.',
        metadata: { sobject, permissionSet: psLabel, ops },
      });
    }
  }

  return { runningUsers, experienceSites, guestUsers, findings, gaps, filteredPlatformObjects };
}
