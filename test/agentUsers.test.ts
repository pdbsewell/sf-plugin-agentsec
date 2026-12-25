import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { auditCrossAgentPermissions } from '../lib/auditors/crossAgentPermissions.js';
import { auditOrgPosture } from '../lib/auditors/orgPosture.js';
import { findAgentUsers } from '../lib/core/agentUsers.js';
import { buildAgentSecurityContext } from '../lib/core/agentSecurityContext.js';
import type { OrgClient, SoqlRecord } from '../lib/salesforce/orgClient.js';

interface FakeOrg {
  byProfile?: SoqlRecord[];
  bots?: SoqlRecord[] | Error;
  byId?: SoqlRecord[];
  hideProfileNames?: boolean;
  access?: SoqlRecord;
  assignments?: SoqlRecord[] | Error;
}

function orgWith(org: FakeOrg): OrgClient & { queries: string[] } {
  const queries: string[] = [];
  const rows = (value: SoqlRecord[] | Error | undefined): SoqlRecord[] => {
    if (value instanceof Error) throw value;
    return value ?? [];
  };
  return {
    queries,
    username: 'readonly@sandbox.example.com',
    async query(soql: string) {
      queries.push(soql);
      if (soql.includes("Profile.Name = 'Einstein Agent User'")) return org.hideProfileNames ? [] : rows(org.byProfile);
      if (soql.includes('FROM BotDefinition')) return rows(org.bots);
      if (soql.includes("UserType = 'Standard'")) {
        return [{ Id: '005ADMIN', Profile: org.hideProfileNames ? null : { Name: 'System Administrator' } }];
      }
      if (soql.includes('FROM UserPermissionAccess')) return [org.access ?? { PermissionsViewSetup: true, PermissionsViewAllUsers: true }];
      if (soql.includes('FROM User WHERE Id IN')) return rows(org.byId).filter((u) => soql.includes(String(u.Id)));
      if (soql.includes('FROM PermissionSetAssignment') && soql.includes('AssigneeId IN')) return rows(org.assignments);
      return [];
    },
    async toolingQuery() { return []; },
    async describeFields() { return new Set(['AssigneeId', 'PermissionSetId', 'PermissionsModifyAllData']); },
    async safeQuery() { return { records: [] }; },
  };
}

const AGENT = { Id: '005A1', Username: 'agent1@sandbox.example.com', Name: 'Agent 1', IsActive: true };
const BOT = { DeveloperName: 'Order_Helper', AgentType: 'EinsteinServiceAgent', BotUserId: '005A1' };

describe('finding agent users', () => {
  it('finds them through their agents when profile names are hidden, and says what was not checked', async () => {
    const org = orgWith({ hideProfileNames: true, bots: [BOT], byId: [AGENT] });
    const res = await findAgentUsers(org);
    assert.deepEqual(res.users.map((u) => u.Username), ['agent1@sandbox.example.com']);
    assert.equal(res.examined, true);
    assert.equal(res.gaps.length, 1);
    assert.match(res.gaps[0].reason, /only agent users assigned to an agent were checked/);
    assert.match(res.gaps[0].detail ?? '', /View All Profiles/);
  });

  it('checks the permissions of agent users found only through their agents', async () => {
    const org = orgWith({
      hideProfileNames: true,
      bots: [BOT],
      byId: [AGENT],
      assignments: [
        { AssigneeId: '005A1', PermissionSetId: '0PS1', PermissionSet: { Label: 'Too much', PermissionsModifyAllData: true } },
      ],
    });
    const posture = await auditOrgPosture(org);
    assert.ok(posture.findings.some((f) => f.ruleId === 'ORG-A1' && JSON.stringify(f).includes('agent1@sandbox.example.com')));
    const context = await buildAgentSecurityContext(org);
    assert.deepEqual(context.agentPrincipals.map((u) => u.username), ['agent1@sandbox.example.com']);
    assert.equal((await auditCrossAgentPermissions(org)).inspectedAnything, true);
    assert.equal(org.queries.filter((q) => q.includes('FROM BotDefinition')).length, 1, 'org checks share one lookup');
  });

  for (const [name, org, reason] of [
    ['profile names are hidden and agents are unreadable', { hideProfileNames: true, bots: new Error('INVALID_TYPE') }, /could not be identified/],
    ['profile names are hidden and no agent has a user', { hideProfileNames: true }, /could not be identified/],
    ["an agent's user can't be read", { bots: [BOT] }, /'Order_Helper' run as could not be read/],
    ["a service agent shows no user", { bots: [{ ...BOT, BotUserId: null }] }, /'Order_Helper' has no agent user/],
    ['the audit user lacks View All Users', { access: { PermissionsViewSetup: true, PermissionsViewAllUsers: false } }, /lacks View All Users/],
  ] as Array<[string, FakeOrg, RegExp]>) {
    it(`leaves the permissions audit incomplete when ${name}`, async () => {
      const report = await auditCrossAgentPermissions(orgWith(org));
      assert.equal(report.inspectedAnything, false);
      assert.ok(report.gaps.some((g) => reason.test(g.reason)), JSON.stringify(report.gaps));
    });
  }

  it("leaves the permissions audit incomplete when agent users' permission sets can't be read", async () => {
    const report = await auditCrossAgentPermissions(orgWith({ byProfile: [AGENT], assignments: new Error('no access') }));
    assert.equal(report.inspectedAnything, false);
  });

  it('is complete for an org that really has no agent users', async () => {
    const org = orgWith({ bots: [{ DeveloperName: 'Staff_Helper', AgentType: 'AgentforceEmployeeAgent', BotUserId: null }] });
    const report = await auditCrossAgentPermissions(org);
    assert.equal(report.inspectedAnything, true);
    assert.deepEqual(report.gaps, []);
  });

  it('does not need agent definitions when profile names are visible', async () => {
    const res = await findAgentUsers(orgWith({ byProfile: [AGENT], bots: new Error('INVALID_TYPE') }));
    assert.equal(res.users.length, 1);
    assert.deepEqual(res.gaps, []);
  });

  it('skips deactivated agent users', async () => {
    const res = await findAgentUsers(orgWith({ bots: [BOT], byId: [{ ...AGENT, IsActive: false }] }));
    assert.deepEqual(res, { users: [], gaps: [], examined: true });
  });
});
