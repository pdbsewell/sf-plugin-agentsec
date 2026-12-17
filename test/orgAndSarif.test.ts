import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { auditChannelInventory } from '../lib/auditors/channelInventory.js';
import { auditOrgPosture } from '../lib/auditors/orgPosture.js';
import { toSarif } from '../lib/formatters/sarif.js';
import type { OrgClient, SoqlRecord } from '../lib/salesforce/orgClient.js';
import { summarizeFindings, type AuditResult } from '../lib/types.js';

function makeMockOrgClient(): OrgClient {
  return {
    username: 'admin@sandbox.example.com',
    async query(soql: string): Promise<SoqlRecord[]> {
      if (soql.includes("Profile.Name = 'Einstein Agent User'") && soql.includes('FROM User')) {
        return [{ Id: '0050001', Username: 'agent@sandbox.example.com', Name: 'Agent User' }];
      }
      if (soql.includes('FROM PermissionSetAssignment')) {
        return [
          {
            Assignee: { Username: 'agent@sandbox.example.com' },
            PermissionSetId: '0PS0001',
            PermissionSet: {
              Label: 'Overbroad_Agent_PS',
              PermissionsModifyAllData: true,
              PermissionsViewAllData: false,
              PermissionsAuthorApex: true,
              PermissionsApiEnabled: true,
            },
          },
        ];
      }
      if (soql.includes('FROM ObjectPermissions') && soql.includes("'0PS0001'")) {
        return [
          {
            Parent: { Label: 'Overbroad_Agent_PS' },
            SobjectType: 'Case',
            PermissionsEdit: true,
            PermissionsDelete: true,
            PermissionsModifyAllRecords: true,
          },
          {
            Parent: { Label: 'Data Cloud User' },
            SobjectType: 'DataConnectorS3',
            PermissionsViewAllRecords: true,
          },
        ];
      }
      if (soql.includes('FROM Network')) {
        return [{ Id: '0DB0001', Name: 'Public Support Portal', Status: 'Live' }];
      }
      if (soql.includes("UserType = 'Guest'")) {
        return [{ Id: '005G001', Name: 'Site Guest User', ProfileId: '00eG001' }];
      }
      if (soql.includes('FROM PermissionSet WHERE IsOwnedByProfile')) {
        return [{ Id: '0PSG001' }];
      }
      if (soql.includes('FROM ObjectPermissions') && soql.includes("'0PSG001'")) {
        return [
          {
            Parent: { Label: 'Guest Profile' },
            SobjectType: 'Lead',
            PermissionsRead: true,
            PermissionsEdit: true,
          },
        ];
      }
      return [];
    },
    async toolingQuery(): Promise<SoqlRecord[]> {
      return [];
    },
    async describeFields(): Promise<Set<string>> {
      return new Set(['Id', 'DeveloperName', 'MessageType', 'IsActive']);
    },
    async safeQuery(sobject: string) {
      if (sobject === 'MessagingChannel') {
        return {
          records: [
            {
              Id: '0Mj0001',
              DeveloperName: 'Web_Support',
              MessageType: 'EmbeddedMessaging',
              IsActive: true,
            },
          ],
        };
      }
      return { records: [] };
    },
  };
}

describe('orgPosture, channelInventory & SARIF', () => {
  it('detects ORG-A1, ORG-A2, ORG-A3, ORG-B1, and ORG-B2 via OrgClient', async () => {
    const res = await auditOrgPosture(makeMockOrgClient());
    const ids = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(ids.has('ORG-A1'));
    assert.ok(ids.has('ORG-A2'));
    assert.ok(ids.has('ORG-A3'));
    assert.ok(ids.has('ORG-B1'));
    assert.ok(ids.has('ORG-B2'));
    const a2 = res.findings.find((f) => f.ruleId === 'ORG-A2');
    assert.ok(a2?.title.includes('Case'));
    assert.equal(res.filteredPlatformObjects, 1);
    assert.ok(!res.findings.some((f) => f.title.includes('DataConnectorS3')));
  });

  it('detects guest-enabled EmbeddedServiceConfig and custom generateAiAgentResponse wrappers', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-ch-'));
    const escDir = path.join(tmpDir, 'force-app', 'main', 'default', 'embeddedServiceConfigs');
    const clsDir = path.join(tmpDir, 'force-app', 'main', 'default', 'classes');
    fs.mkdirSync(escDir, { recursive: true });
    fs.mkdirSync(clsDir, { recursive: true });

    fs.writeFileSync(
      path.join(escDir, 'Public_Chat.EmbeddedServiceConfig-meta.xml'),
      `<EmbeddedServiceConfig>
        <isEnabled>true</isEnabled>
        <areGuestUsersAllowed>true</areGuestUsersAllowed>
        <messagingChannel>Web_Support</messagingChannel>
      </EmbeddedServiceConfig>`
    );
    fs.writeFileSync(
      path.join(clsDir, 'AgentProxy.cls'),
      `public with sharing class AgentProxy {
        public static void callAgent() { Invocable.Action.createCustomAction('generateAiAgentResponse', 'Order_Helper'); }
      }`
    );

    const res = await auditChannelInventory(tmpDir, 'Order_Helper', makeMockOrgClient());
    const ids = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(ids.has('CH-B1'));
    assert.ok(ids.has('CH-API1'));
    assert.ok(res.channels.some((c) => c.surface === 'enhanced_chat'));
  });

  it('produces valid SARIF 2.1.0 output', async () => {
    const orgRes = await auditOrgPosture(makeMockOrgClient());
    const result: AuditResult = {
      target: 'Order_Helper',
      targets: ['Order_Helper'],
      org: 'admin@sandbox.example.com',
      timestamp: new Date().toISOString(),
      checksRun: ['org'],
      findings: orgRes.findings,
      gaps: orgRes.gaps,
      dynPayloads: [],
      summary: summarizeFindings(orgRes.findings, orgRes.gaps, 'high'),
    };
    const sarif = toSarif(result);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.name, 'sf-plugin-agentsec');
    assert.equal(sarif.runs[0].results.length, orgRes.findings.length);
    assert.equal(result.summary.passedGate, false);
  });
});
