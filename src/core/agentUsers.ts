/**
 * Finds the users that Agentforce agents run as, and reports when some could not be found.
 *
 * Salesforce can hide other users' profile names from the audit user (Profile Filtering). A
 * lookup by profile name then returns no rows and no error, so agent users are also found
 * through the agents themselves, and any shortfall becomes a coverage gap.
 */

import type { OrgClient, SoqlRecord } from '../salesforce/orgClient.js';
import { type AuditGap, NO_AGENT_USER_CHECKED_MESSAGE } from '../types.js';

export const AGENT_USER_PROFILE = 'Einstein Agent User';

const USER_FIELDS = 'Id, Username, Name, ProfileId, Profile.Name';

/** Every internal user has a profile, so a blank name here means the audit user can't see it. */
export const PROFILE_NAME_SAMPLE_SOQL =
  "SELECT Id, Profile.Name FROM User WHERE IsActive = true AND UserType = 'Standard' ORDER BY CreatedDate LIMIT 50";

export function hasHiddenProfileNames(users: SoqlRecord[]): boolean {
  return users.some((u) => 'Profile' in u && !(u.Profile as SoqlRecord | null)?.Name);
}

/**
 * Says on stderr why the gate can't pass, for output formats that leave the reason out.
 * Fixed text only: gaps can hold usernames, record IDs and raw Salesforce errors, and stderr
 * usually ends up in CI logs.
 */
export function warnNoAgentUserChecked(gaps: AuditGap[]): void {
  const count = gaps.filter((g) => g.layer === 'org').length;
  process.stderr.write(
    `[agentsec] ${NO_AGENT_USER_CHECKED_MESSAGE} ` +
      'It usually needs View Setup and Configuration, View All Users and View All Profiles. ' +
      `Org gaps: ${count}, listed in the JSON output and in the results JSON that --output-dir writes, but not in SARIF.\n`
  );
}

export interface AgentUserDiscovery {
  /** Active agent users, with Id, Username, Name, ProfileId and Profile.Name. */
  users: SoqlRecord[];
  gaps: AuditGap[];
  /** False when agent users may exist but none could be examined. */
  examined: boolean;
}

export function inList(values: string[]): string {
  return `(${values.filter(Boolean).map((v) => `'${v.replace(/'/g, '')}'`).join(',')})`;
}

const discoveries = new WeakMap<OrgClient, Promise<AgentUserDiscovery>>();

/** Runs once per client: the org checks of one command share the result. */
export function findAgentUsers(client: OrgClient): Promise<AgentUserDiscovery> {
  let discovery = discoveries.get(client);
  if (!discovery) {
    discovery = discover(client);
    discoveries.set(client, discovery);
  }
  return discovery;
}

async function discover(client: OrgClient): Promise<AgentUserDiscovery> {
  const gaps: AuditGap[] = [];
  const addGap = (reason: string, detail?: string): void => {
    gaps.push({ layer: 'org', reason, ...(detail ? { detail } : {}) });
  };
  const tryQuery = async (soql: string): Promise<{ rows: SoqlRecord[]; error?: string }> => {
    try {
      return { rows: await client.query(soql) };
    } catch (err) {
      return { rows: [], error: err instanceof Error ? err.message : String(err) };
    }
  };

  const [byProfile, bots, sample, access] = await Promise.all([
    tryQuery(
      `SELECT ${USER_FIELDS} FROM User WHERE Profile.Name = '${AGENT_USER_PROFILE}' AND IsActive = true`
    ),
    // Type 'Bot' is a legacy Einstein Bot, not an Agentforce agent.
    tryQuery("SELECT Id, DeveloperName, AgentType, BotUserId FROM BotDefinition WHERE Type != 'Bot'"),
    tryQuery(PROFILE_NAME_SAMPLE_SOQL),
    tryQuery('SELECT PermissionsViewSetup, PermissionsViewAllUsers FROM UserPermissionAccess LIMIT 1'),
  ]);

  const users = new Map<string, SoqlRecord>();
  for (const u of byProfile.rows) users.set(String(u.Id ?? u.Username ?? ''), u);

  // Agent users the profile lookup missed.
  const agentNamesByUser = new Map<string, string[]>();
  const withoutUser: SoqlRecord[] = [];
  for (const b of bots.rows) {
    const userId = b.BotUserId ? String(b.BotUserId) : '';
    const name = String(b.DeveloperName ?? 'unknown agent');
    if (userId) {
      agentNamesByUser.set(userId, [...(agentNamesByUser.get(userId) ?? []), name]);
    } else if (!/EmployeeAgent/i.test(String(b.AgentType ?? ''))) {
      // An employee agent runs as the employee who is using it, so it has no user of its own.
      withoutUser.push(b);
    }
  }
  if (withoutUser.length > 0) {
    // A draft may have no user yet. An agent whose versions can't be seen could be live.
    const versions = await tryQuery('SELECT BotDefinitionId, Status FROM BotVersion');
    for (const b of withoutUser) {
      const own = versions.rows.filter((v) => v.BotDefinitionId === b.Id);
      if (own.length > 0 && own.every((v) => v.Status === 'Inactive')) continue;
      addGap(
        `Agent '${String(b.DeveloperName ?? 'unknown agent')}' has no agent user that the audit user can see, so its access was not checked`,
        versions.error
      );
    }
  }
  const missing = [...agentNamesByUser.keys()].filter((id) => !users.has(id));
  if (missing.length > 0) {
    const found = await tryQuery(`SELECT ${USER_FIELDS}, IsActive FROM User WHERE Id IN ${inList(missing)}`);
    const seen = new Set<string>();
    for (const u of found.rows) {
      const id = String(u.Id ?? '');
      seen.add(id);
      if (u.IsActive !== false) users.set(id, u);
    }
    for (const id of missing.filter((m) => !seen.has(m))) {
      addGap(
        `The user that agent(s) ${agentNamesByUser.get(id)!.map((n) => `'${n}'`).join(', ')} run as could not be read, so its access was not checked`,
        found.error
      );
    }
  }

  if (byProfile.error) addGap('SOQL failed (running_users)', byProfile.error);
  if (bots.error) addGap('Agents could not be read, so an agent user with another profile could be missed', bots.error);
  // Both lookups always have rows to return, so an empty answer is a failed check too.
  if (sample.rows.length === 0) {
    addGap("Could not check whether other users' profile names are hidden from the audit user", sample.error);
  }
  if (access.rows.length === 0) {
    addGap("Could not check the audit user's own permissions, so some agent users may be hidden", access.error);
  }

  if (hasHiddenProfileNames(sample.rows)) {
    addGap(
      users.size > 0
        ? "Other users' profile names are hidden from the audit user, so only agent users assigned to an agent were checked"
        : "Other users' profile names are hidden from the audit user, so agent users could not be identified",
      `Grant the read-only View All Profiles permission to find every user with the ${AGENT_USER_PROFILE} profile.`
    );
  }

  const perms = access.rows[0];
  const lacking = [
    perms?.PermissionsViewSetup === false ? 'View Setup and Configuration' : '',
    perms?.PermissionsViewAllUsers === false ? 'View All Users' : '',
  ].filter(Boolean);
  if (lacking.length > 0) {
    addGap(
      `Running user lacks ${lacking.join(' and ')} — ${users.size} agent user(s) observed may reflect restricted visibility`,
      'Grant the read-only View Setup and Configuration and View All Users permissions to audit agent users completely.'
    );
  }

  return { users: [...users.values()], gaps, examined: users.size > 0 || gaps.length === 0 };
}
