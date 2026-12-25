import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { auditCrossAgentPermissions } from '../lib/auditors/crossAgentPermissions.js';
import { auditDataSpaceBoundaries } from '../lib/auditors/dataCloudAccess.js';
import { buildAgentSecurityContext } from '../lib/core/agentSecurityContext.js';
import type { OrgClient, SoqlRecord } from '../lib/salesforce/orgClient.js';

function clientFor(query: (soql: string) => SoqlRecord[]): OrgClient {
  return {
    username: 'readonly@sandbox.example.com',
    async query(soql: string) { return query(soql); },
    async toolingQuery() { return []; },
    async describeFields() { return new Set(['AssigneeId', 'PermissionSetId', 'IsActive', 'Type']); },
    async safeQuery() { return { records: [] }; },
  };
}

type Grant = { object: string; isCustom?: boolean };

/** Every agent and guest can create and read each granted object. */
function overlapsFor(agents: Record<string, Grant[]>, guests: Record<string, Grant[]> = {}) {
  const all = { ...agents, ...guests };
  return auditCrossAgentPermissions(
    clientFor((soql) => {
      if (soql.includes("Profile.Name = 'Einstein Agent User'")) {
        return Object.keys(agents).map((a) => ({ Id: a, Username: a }));
      }
      if (soql.includes('FROM PermissionSetAssignment WHERE AssigneeId IN')) {
        return Object.keys(agents).map((a) => ({ AssigneeId: a, PermissionSetId: `PS_${a}` }));
      }
      if (soql.includes("Assignee.UserType = 'Guest'")) {
        return Object.keys(guests).map((g) => ({ Assignee: { Name: g }, PermissionSetId: `PS_${g}` }));
      }
      if (soql.includes('FROM ObjectPermissions')) {
        const [name] = Object.keys(all).filter((n) => soql.includes(`'PS_${n}'`));
        return all[name].map((g) => ({
          SobjectType: g.object,
          PermissionsRead: true,
          PermissionsCreate: true,
          ...(g.isCustom === undefined ? {} : { Parent: { IsCustom: g.isCustom } }),
        }));
      }
      return [];
    })
  );
}

describe('ORG-XA1/XA2 report one finding per object', () => {
  it('groups agent pairs but keeps every pair in overlaps', async () => {
    const grant = [{ object: 'Case', isCustom: true }];
    const res = await overlapsFor({ a: grant, b: grant, c: grant });
    assert.equal(res.overlaps.length, 6);
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].severity, 'high');
    assert.deepEqual(res.findings[0].metadata?.writers, ['a', 'b', 'c']);
    assert.deepEqual(res.findings[0].metadata?.readers, ['a', 'b', 'c']);
  });

  it('keeps guest and agent writers of the same object apart', async () => {
    const grant = [{ object: 'Case', isCustom: true }];
    const res = await overlapsFor({ a: grant, b: grant }, { guest: grant });
    assert.deepEqual(
      res.findings.map((f) => `${f.ruleId}:${f.severity}`),
      ['ORG-XA1:critical', 'ORG-XA2:high']
    );
  });

  it('rates default platform grants low without hiding them', async () => {
    const grant = [{ object: 'SurveyResponse', isCustom: false }];
    const res = await overlapsFor({ a: grant, b: grant });
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].severity, 'low');
    assert.match(res.findings[0].evidence, /standard agent profile/);
  });

  it('stays high if either side is a customer grant or its origin is unknown', async () => {
    for (const isCustom of [true, undefined]) {
      const res = await overlapsFor({
        a: [{ object: 'SurveyResponse', isCustom: false }],
        b: [{ object: 'SurveyResponse', isCustom }],
      });
      assert.equal(res.findings[0].severity, 'high');
    }
  });

  it('stays high for business objects in standard permission sets, and critical for guests', async () => {
    const standard = (object: string): Grant[] => [{ object, isCustom: false }];
    const agents = await overlapsFor({ a: standard('Case'), b: standard('Case') });
    assert.equal(agents.findings[0].severity, 'high');
    const guest = await overlapsFor({ a: standard('SurveyResponse') }, { guest: standard('SurveyResponse') });
    assert.equal(guest.findings[0].severity, 'critical');
  });
});

describe('DC-002 when Salesforce does not expose Data Space assignments', () => {
  const dataSpaceGaps = async (spaces: string[], allowedDataSpaces?: string[]) => {
    const client = clientFor((soql) => {
      if (soql.includes("Profile.Name = 'Einstein Agent User'") && soql.includes('FROM User')) {
        return ['1', '2'].map((n) => ({ Id: `005A${n}`, Username: `agent${n}@sandbox.example.com`, Name: 'Agent' }));
      }
      if (soql.includes('FROM PermissionSetAssignment')) {
        return ['1', '2'].map((n) => ({ AssigneeId: `005A${n}`, PermissionSetId: '0PS1', IsActive: true }));
      }
      if (soql.includes('FROM PermissionSet WHERE Id IN')) {
        return [{ Id: '0PS1', Name: 'PS1', Label: 'Agent PS', Type: 'Regular' }];
      }
      if (soql.includes('FROM DataSpacePermissionSet')) throw new Error('INVALID_TYPE');
      if (soql.includes('FROM DataSpace')) return spaces.map((s) => ({ Id: s, Name: s, DataSpaceApiName: s }));
      return [];
    });
    const context = await buildAgentSecurityContext(client);
    const res = await auditDataSpaceBoundaries(client, { context, allowedDataSpaces });
    return res.gaps.filter((g) => g.reason.startsWith('DC-002')).length;
  };

  it('has no gap when no Data Space could be off limits', async () => {
    assert.equal(await dataSpaceGaps(['default']), 0);
    assert.equal(await dataSpaceGaps(['default'], ['Default']), 0);
    assert.equal(await dataSpaceGaps(['AU', 'EU'], ['AU', 'EU']), 0);
  });

  it('records one gap when a Data Space could be off limits', async () => {
    assert.equal(await dataSpaceGaps(['AU', 'EU']), 1);
    assert.equal(await dataSpaceGaps(['AU', 'EU'], ['AU']), 1);
    assert.equal(await dataSpaceGaps(['default'], []), 1);
  });
});
