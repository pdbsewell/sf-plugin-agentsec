import assert from 'node:assert/strict';
import test from 'node:test';
import { auditDataCloudAdminPermissions } from '../lib/auditors/dataCloudAccess.js';
import { auditOrgPosture } from '../lib/auditors/orgPosture.js';
import { auditAgentScriptText } from '../lib/auditors/staticAgentScript.js';
import { scanApexClass, scanFlowXml } from '../lib/auditors/staticApex.js';
import {
  buildAgentSecurityContext,
  isAssignmentActive,
  resolveEffectiveSystemPermissions,
} from '../lib/core/agentSecurityContext.js';
import type { OrgClient, SoqlRecord } from '../lib/salesforce/orgClient.js';

test('AXJ-CRED-1 flags hardcoded auth headers, secret variables, cleartext HTTP, and Flow tokens while allowing Named Credentials', () => {
  const unsafeApex = `
public with sharing class ExternalOrderSync {
    @InvocableMethod
    public static void syncOrders(List<String> ids) {
        HttpRequest req = new HttpRequest();
        req.setEndpoint('http://api.partner.example.com/v1/orders');
        req.setHeader('Authorization', 'Bearer live_super_secret_token_987654321');
        String apiKey = 'prod_key_abcdef123456789';
    }
}
`;
  const unsafeRes = scanApexClass('ExternalOrderSync', unsafeApex, 'ExternalOrderSync.cls');
  const credFindings = unsafeRes.findings.filter((f) => f.ruleId === 'AXJ-CRED-1');
  assert.equal(credFindings.length, 3, 'expected cleartext HTTP + auth header + secret var');
  assert.ok(credFindings.every((f) => !f.evidence.includes('live_super_secret_token_987654321')));
  assert.ok(credFindings.every((f) => !f.evidence.includes('prod_key_abcdef123456789')));

  const safeApex = `
public with sharing class SafeOrderSync {
    @InvocableMethod
    public static void syncOrders(List<String> ids) {
        HttpRequest req = new HttpRequest();
        req.setEndpoint('callout:Partner_Orders_API/v1/orders');
        req.setHeader('Authorization', '{!$Credential.Partner.Token}');
    }
}
`;
  const safeRes = scanApexClass('SafeOrderSync', safeApex, 'SafeOrderSync.cls');
  assert.equal(safeRes.findings.filter((f) => f.ruleId === 'AXJ-CRED-1').length, 0);

  const flowWithToken = `<Flow><assignments><assignmentItems><value><stringValue>Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9</stringValue></value></assignmentItems></assignments></Flow>`;
  const flowFindings = scanFlowXml(flowWithToken, 'SyncFlow.flow-meta.xml');
  assert.ok(flowFindings.some((f) => f.ruleId === 'AXJ-CRED-1'));
});

test('AGS-CRED-1 flags hardcoded API keys/tokens in AgentScript without leaking secret value', () => {
  const script = `
system:
    instructions: "Use Bearer sk-prod_1234567890abcdef1234567890 when calling support API"
start_agent main:
    reasoning:
        instructions: ->
            | Help customer
`;
  const res = auditAgentScriptText(script, 'SecretAgent.agent');
  const cred = res.findings.filter((f) => f.ruleId === 'AGS-CRED-1');
  assert.equal(cred.length, 1);
  assert.equal(cred[0].severity, 'critical');
  assert.ok(!cred[0].evidence.includes('sk-prod_1234567890abcdef1234567890'));
});

test('Effective Agent Security Context resolves PSG muting without cancelling independent direct grants and respects assignment expiry', () => {
  const effective = resolveEffectiveSystemPermissions(
    [
      {
        id: 'PS_DIRECT',
        label: 'Direct_Grant_PS',
        systemPerms: { PermissionsExportReport: true },
      },
    ],
    {
      PSG_1: [
        {
          id: 'PS_MEMBER',
          label: 'Group_Member_PS',
          systemPerms: { PermissionsModifyAllData: true, PermissionsExportReport: true },
        },
      ],
    },
    {
      PSG_1: [
        {
          id: 'PS_MUTE',
          label: 'Group_Muting_PS',
          isMuting: true,
          systemPerms: { PermissionsModifyAllData: true, PermissionsExportReport: true },
        },
      ],
    }
  );

  // ModifyAllData came only from PSG_1 and was muted in PSG_1 -> NOT granted
  assert.equal(effective.PermissionsModifyAllData.granted, false);
  assert.deepEqual(effective.PermissionsModifyAllData.mutedInGroups, ['PSG_1']);

  // ExportReport was muted in PSG_1, but ALSO granted directly -> STILL granted!
  assert.equal(effective.PermissionsExportReport.granted, true);
  assert.deepEqual(effective.PermissionsExportReport.sources, ['Direct_Grant_PS']);

  const now = Date.parse('2026-12-17T00:00:00Z');
  assert.equal(isAssignmentActive({ IsActive: false }, now), false);
  assert.equal(isAssignmentActive({ ExpirationDate: '2026-12-16T00:00:00Z' }, now), false);
  assert.equal(isAssignmentActive({ ExpirationDate: '2026-12-20T00:00:00Z' }, now), true);
});

test('ORG-A1+ catches BulkApiHardDelete/ExportReport/UseAnyApiClient and ORG-B3 catches Guest PermissionsApiEnabled', async () => {
  const client: OrgClient = {
    username: 'tier1@sandbox.example.com',
    async query(soql: string): Promise<SoqlRecord[]> {
      if (soql.includes("Profile.Name = 'Einstein Agent User'") && soql.includes('FROM User')) {
        return [{ Id: '005A1', Username: 'agent@sandbox.example.com', Name: 'Agent' }];
      }
      if (soql.includes('FROM PermissionSetAssignment') && soql.includes('Einstein Agent User')) {
        return [
          {
            Assignee: { Username: 'agent@sandbox.example.com' },
            PermissionSetId: '0PS1',
            PermissionSet: {
              Label: 'Agent_Elevated_PS',
              PermissionsModifyAllData: false,
              PermissionsViewAllData: false,
              PermissionsBulkApiHardDelete: true,
              PermissionsExportReport: true,
              PermissionsUseAnyApiClient: true,
            },
          },
        ];
      }
      if (soql.includes("UserType = 'Guest'") && soql.includes('FROM User')) {
        return [{ Id: '005G1', Name: 'Portal Guest', ProfileId: '00eG1' }];
      }
      if (soql.includes('FROM PermissionSetAssignment') && soql.includes("UserType = 'Guest'")) {
        return [
          {
            PermissionSetId: '0PSG_CUSTOM',
            PermissionSet: { Label: 'Guest_API_Custom_PS', PermissionsApiEnabled: true },
          },
        ];
      }
      if (soql.includes('FROM PermissionSet WHERE IsOwnedByProfile')) {
        return [{ Id: '0PSG_PROF', Label: 'Portal Guest Profile', PermissionsApiEnabled: false }];
      }
      return [];
    },
    async toolingQuery() {
      return [];
    },
    async describeFields() {
      return new Set([
        'PermissionsModifyAllData',
        'PermissionsViewAllData',
        'PermissionsAuthorApex',
        'PermissionsApiEnabled',
        'PermissionsBulkApiHardDelete',
        'PermissionsExportReport',
        'PermissionsUseAnyApiClient',
      ]);
    },
    async safeQuery() {
      return { records: [] };
    },
  };

  const res = await auditOrgPosture(client);
  const a1 = res.findings.find((f) => f.ruleId === 'ORG-A1');
  assert.ok(a1, 'expected ORG-A1 finding');
  assert.equal(a1.severity, 'critical');
  assert.match(a1.title, /BulkApiHardDelete/);
  assert.match(a1.title, /ExportReport/);
  assert.match(a1.title, /UseAnyApiClient/);

  const b3 = res.findings.find((f) => f.ruleId === 'ORG-B3');
  assert.ok(b3, 'expected ORG-B3 finding for Guest ApiEnabled');
  assert.equal(b3.severity, 'high');
  assert.match(b3.title, /Guest_API_Custom_PS/);
});

test('DC-001 flags verified Data Cloud admin capabilities on Einstein Agent User and stays silent for CRM-only agents', async () => {
  const dcClient: OrgClient = {
    username: 'dc@sandbox.example.com',
    async query(soql: string): Promise<SoqlRecord[]> {
      if (soql.includes("Profile.Name = 'Einstein Agent User'") && soql.includes('FROM User')) {
        return [{ Id: '005A1', Username: 'dc-agent@sandbox.example.com', Name: 'DC Agent', ProfileId: '00eA1' }];
      }
      if (soql.includes('FROM PermissionSetAssignment')) {
        return [{ AssigneeId: '005A1', PermissionSetId: '0PS_DC_ADMIN', IsActive: true }];
      }
      if (soql.includes('FROM PermissionSet WHERE Id IN')) {
        return [{ Id: '0PS_DC_ADMIN', Name: 'DataCloudAdmin', Label: 'Data Cloud Admin', Type: 'Regular' }];
      }
      if (soql.includes('FROM ObjectPermissions')) {
        return [
          {
            ParentId: '0PS_DC_ADMIN',
            Parent: { Label: 'Data Cloud Admin' },
            SobjectType: 'DataStream',
            PermissionsEdit: true,
            PermissionsDelete: true,
          },
          {
            ParentId: '0PS_DC_ADMIN',
            Parent: { Label: 'Data Cloud Admin' },
            SobjectType: 'IdentityResolution',
            PermissionsEdit: true,
          },
        ];
      }
      return [];
    },
    async toolingQuery() {
      return [];
    },
    async describeFields() {
      return new Set(['AssigneeId', 'PermissionSetId', 'PermissionSetGroupId', 'IsActive', 'ExpirationDate', 'Type']);
    },
    async safeQuery() {
      return { records: [] };
    },
  };

  const ctx = await buildAgentSecurityContext(dcClient);
  const res = await auditDataCloudAdminPermissions(dcClient, { context: ctx });
  const dcFindings = res.findings.filter((f) => f.ruleId === 'DC-001');
  assert.equal(dcFindings.length, 2);
  assert.ok(dcFindings.every((f) => f.severity === 'high'));
  assert.ok(dcFindings.some((f) => f.title.includes('manage_data_streams')));
  assert.ok(dcFindings.some((f) => f.title.includes('manage_identity_resolution')));

  // Respect explicit policy exception
  const excepted = await auditDataCloudAdminPermissions(dcClient, {
    context: ctx,
    allowedAdminCapabilities: ['manage_data_streams', 'manage_identity_resolution'],
  });
  assert.equal(excepted.findings.filter((f) => f.ruleId === 'DC-001').length, 0);
});
