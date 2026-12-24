/**
 * Cross-Agent & Guest permission-overlap auditor over live Salesforce ObjectPermissions.
 * Identifies SObjects where Principal A (another Einstein Agent User or an unauthenticated
 * Guest User) has Create/Edit access and Principal B (an Einstein Agent User) has Read access.
 *
 * Purely defensive, read-only SOQL posture audit:
 *   - ORG-XA1 (CRITICAL): Guest user Create/Edit -> Agent user Read overlap
 *   - ORG-XA2 (HIGH):     Agent A Create/Edit -> Agent B Read overlap
 *                         (LOW when only Salesforce's own default grants create it)
 *
 * `overlaps` lists every writer -> reader pair; `findings` has one entry per rule and object.
 */

import { isBusinessSObject, objectLabel } from './orgPosture.js';
import { OrgClient } from '../salesforce/orgClient.js';
import { AuditGap, Finding, Severity } from '../types.js';

export interface PrincipalPermSummary {
  principal: string;
  kind: 'agent_user' | 'guest_user';
  writableObjects: string[];
  readableObjects: string[];
}

export interface PermissionOverlap {
  sobject: string;
  writer: string;
  writerKind: 'agent_user' | 'guest_user';
  reader: string;
  severity: Severity;
  rationale: string;
}

export interface CrossAgentPermissionReport {
  principals: PrincipalPermSummary[];
  overlaps: PermissionOverlap[];
  findings: Finding[];
  gaps: AuditGap[];
  inspectedAnything: boolean;
}

/**
 * Platform objects that every Einstein Agent User can write and read through the standard
 * agent profile or the standard Data Cloud User permission set. An overlap that comes only
 * from those grants says nothing about how the customer set up its agents.
 */
const DEFAULT_GRANT_OBJECTS = new Set(['SurveyResponse', 'UserExternalCredential']);

interface PrincipalPerms {
  writable: Set<string>;
  readable: Set<string>;
  /** Objects granted by at least one permission set or profile not shipped by Salesforce. */
  customerGranted: Set<string>;
}

function inList(ids: string[]): string {
  return `(${ids.filter(Boolean).map((id) => `'${id.replace(/'/g, '')}'`).join(',')})`;
}

export async function auditCrossAgentPermissions(
  client: OrgClient
): Promise<CrossAgentPermissionReport> {
  const gaps: AuditGap[] = [];
  const principals: PrincipalPermSummary[] = [];
  const customerGrantedByPrincipal = new Map<PrincipalPermSummary, Set<string>>();

  const loadPermsForPsIds = async (
    psIds: string[]
  ): Promise<PrincipalPerms> => {
    const writable = new Set<string>();
    const readable = new Set<string>();
    const customerGranted = new Set<string>();
    if (psIds.length === 0) return { writable, readable, customerGranted };
    const rows = await client.query(
      `SELECT SObjectType, Parent.IsCustom, PermissionsRead, PermissionsCreate, PermissionsEdit FROM ObjectPermissions WHERE ParentId IN ${inList(
        psIds
      )} AND (PermissionsRead = true OR PermissionsCreate = true OR PermissionsEdit = true)`
    );
    for (const r of rows) {
      const obj = objectLabel(r);
      if (!isBusinessSObject(obj)) continue;
      if (r.PermissionsCreate || r.PermissionsEdit) writable.add(obj);
      if (r.PermissionsRead) readable.add(obj);
      // Anything not positively marked as Salesforce's own counts as a customer grant.
      const parent = (r.Parent as Record<string, unknown> | undefined) ?? {};
      if (parent.IsCustom !== false) customerGranted.add(obj);
    }
    return { writable, readable, customerGranted };
  };

  const addPrincipal = (
    principal: string,
    kind: PrincipalPermSummary['kind'],
    perms: PrincipalPerms
  ): void => {
    const summary: PrincipalPermSummary = {
      principal,
      kind,
      writableObjects: [...perms.writable].sort(),
      readableObjects: [...perms.readable].sort(),
    };
    principals.push(summary);
    customerGrantedByPrincipal.set(summary, perms.customerGranted);
  };

  let inspectedAnything = false;

  // 1. Agent running users
  try {
    const psa = await client.query(
      "SELECT Assignee.Username, PermissionSetId FROM PermissionSetAssignment WHERE Assignee.Profile.Name = 'Einstein Agent User'"
    );
    inspectedAnything = true;
    const byUser = new Map<string, Set<string>>();
    for (const r of psa) {
      const assignee = (r.Assignee as Record<string, unknown> | undefined) ?? {};
      const user = String(assignee.Username ?? 'Einstein Agent User');
      const psId = String(r.PermissionSetId ?? '');
      if (psId) {
        const set = byUser.get(user) ?? new Set<string>();
        set.add(psId);
        byUser.set(user, set);
      }
    }
    for (const [user, psSet] of byUser.entries()) {
      const perms = await loadPermsForPsIds([...psSet]);
      addPrincipal(user, 'agent_user', perms);
    }
    if (byUser.size === 0) {
      try {
        const upa = await client.query(
          'SELECT PermissionsViewSetup, PermissionsViewAllUsers FROM UserPermissionAccess LIMIT 1'
        );
        const perms = upa[0] as Record<string, unknown> | undefined;
        if (perms && (perms.PermissionsViewSetup === false || perms.PermissionsViewAllUsers === false)) {
          const missing: string[] = [];
          if (perms.PermissionsViewSetup === false) missing.push('View Setup and Configuration');
          if (perms.PermissionsViewAllUsers === false) missing.push('View All Users');
          gaps.push({
            layer: 'org',
            reason: `Running user lacks ${missing.join(' and ')} — 0 Einstein Agent Users observed may reflect restricted visibility rather than zero agents`,
            detail:
              'Grant read-only View Setup and Configuration and View All Users permissions to audit Einstein Agent User assignments completely.',
          });
        }
      } catch {
        // UserPermissionAccess unavailable in mock/older API — leave unchanged.
      }
    }
  } catch (err) {
    gaps.push({
      layer: 'org',
      reason: 'cross-agent permissions query failed',
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  // 2. Active Guest users (collect BOTH profile-owned PermissionSets and custom PermissionSetAssignments)
  try {
    const guestPsByName = new Map<string, Set<string>>();

    // Primary: PermissionSetAssignment captures both profile-owned and custom Permission Sets assigned to Guest users
    try {
      const guestPsa = await client.query(
        "SELECT Assignee.Name, PermissionSetId FROM PermissionSetAssignment WHERE Assignee.UserType = 'Guest' AND Assignee.IsActive = true"
      );
      for (const r of guestPsa) {
        const assignee = (r.Assignee as Record<string, unknown> | undefined) ?? {};
        const name = String(assignee.Name ?? 'Guest User');
        const psId = String(r.PermissionSetId ?? '');
        const set = guestPsByName.get(name) ?? new Set<string>();
        if (psId) set.add(psId);
        guestPsByName.set(name, set);
      }
    } catch (err) {
      gaps.push({
        layer: 'org',
        reason: 'guest permission-set assignments could not be read; custom guest permission sets not checked',
        detail: err instanceof Error ? err.message : String(err),
      });
    }

    // Supplement with User + IsOwnedByProfile lookup so every active Guest user is accounted for
    const guests = await client.query(
      "SELECT Id, Name, ProfileId FROM User WHERE UserType = 'Guest' AND IsActive = true"
    );
    inspectedAnything = true;
    for (const g of guests) {
      const profileId = String(g.ProfileId ?? '');
      const name = String(g.Name ?? 'Guest User');
      const set = guestPsByName.get(name) ?? new Set<string>();
      guestPsByName.set(name, set);
      if (profileId && set.size === 0) {
        const psRows = await client.query(
          `SELECT Id FROM PermissionSet WHERE IsOwnedByProfile = true AND ProfileId = '${profileId.replace(
            /'/g,
            ''
          )}'`
        );
        for (const p of psRows) {
          const psId = String(p.Id ?? '');
          if (psId) set.add(psId);
        }
      }
    }

    for (const [name, psSet] of guestPsByName.entries()) {
      const perms = await loadPermsForPsIds([...psSet]);
      addPrincipal(name, 'guest_user', perms);
    }
  } catch (err) {
    gaps.push({
      layer: 'org',
      reason: 'guest permissions query failed',
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  // 3. Compute writer -> reader permission overlaps across distinct principals
  const overlaps: PermissionOverlap[] = [];
  const isDefaultGrant = (principal: PrincipalPermSummary, obj: string): boolean =>
    DEFAULT_GRANT_OBJECTS.has(obj) && !customerGrantedByPrincipal.get(principal)?.has(obj);

  for (const writer of principals) {
    for (const reader of principals) {
      if (reader.kind !== 'agent_user') continue;
      if (writer.principal === reader.principal) continue;
      const readSet = new Set(reader.readableObjects);
      for (const obj of writer.writableObjects) {
        if (!readSet.has(obj)) continue;
        const isGuest = writer.kind === 'guest_user';
        const defaultOnly = isDefaultGrant(writer, obj) && isDefaultGrant(reader, obj);
        overlaps.push({
          sobject: obj,
          writer: writer.principal,
          writerKind: writer.kind,
          reader: reader.principal,
          severity: isGuest ? 'critical' : defaultOnly ? 'low' : 'high',
          rationale: isGuest
            ? `Unauthenticated Guest '${writer.principal}' can Create/Edit ${obj}, which agent '${reader.principal}' can Read — untrusted external data flows into agent context.`
            : `Agent '${writer.principal}' can Create/Edit ${obj}, which agent '${reader.principal}' can Read — ${defaultOnly ? "both through Salesforce's default grants" : 'cross-agent data boundary overlap'}.`,
        });
      }
    }
  }

  const rank = (severity: Severity): number => ['critical', 'high', 'medium', 'low'].indexOf(severity);
  overlaps.sort(
    (a, b) => rank(a.severity) - rank(b.severity) || a.sobject.localeCompare(b.sobject)
  );
  return {
    principals,
    overlaps,
    findings: overlapFindings(overlaps, client.username),
    gaps,
    inspectedAnything,
  };
}

/** One finding per rule and object, at the highest severity among its pairs (`overlaps` is sorted). */
function overlapFindings(overlaps: PermissionOverlap[], orgUsername: string | undefined): Finding[] {
  const groups = new Map<string, PermissionOverlap[]>();
  for (const o of overlaps) {
    const key = `${o.writerKind}:${o.sobject}`;
    groups.set(key, [...(groups.get(key) ?? []), o]);
  }

  return [...groups.values()].map((pairs) => {
    const { sobject: obj, severity, writerKind } = pairs[0];
    const isGuest = writerKind === 'guest_user';
    const writers = [...new Set(pairs.map((p) => p.writer))].sort();
    const readers = [...new Set(pairs.map((p) => p.reader))].sort();
    const quoted = (names: string[]): string => names.map((n) => `'${n}'`).join(', ');
    return {
      ruleId: isGuest ? 'ORG-XA1' : 'ORG-XA2',
      layer: 'org',
      severity,
      title: isGuest
        ? `Guest-writable ${obj} is readable by ${readers.length} agent user(s)`
        : `Cross-agent write->read overlap on ${obj} (${writers.length} writer(s), ${readers.length} reader(s))`,
      location: `org:${orgUsername}:ObjectPermissions/${obj}`,
      evidence:
        (isGuest
          ? `Unauthenticated Guest user(s) ${quoted(writers)} can Create/Edit ${obj}, which agent user(s) ${quoted(readers)} can Read — untrusted external data flows into agent context.`
          : `Agent user(s) ${quoted(writers)} can Create/Edit ${obj}, which other agent user(s) among ${quoted(readers)} can Read — cross-agent data boundary overlap.`) +
        (severity === 'low'
          ? " Rated low because the access comes only from Salesforce's standard agent profile and permission sets."
          : ''),
      remediation: isGuest
        ? `Revoke Guest Create/Edit on ${obj} if unnecessary, or isolate guest-created records via sharing rules / record types and sanitize/strip untrusted free-text fields before agent actions read them.`
        : `Scope ${obj} access per agent using dedicated Permission Sets, Field-Level Security, and record ownership sharing rules so one agent cannot modify records another agent trusts.`,
      metadata: { sobject: obj, writers, writerKind, readers, pairs: pairs.length },
    };
  });
}
