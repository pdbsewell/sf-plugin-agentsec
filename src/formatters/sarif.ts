/**
 * SARIF 2.1.0 formatter for CI/CD code scanning (GitHub, GitLab, Azure DevOps).
 */

import path from 'node:path';
import { AuditResult, Finding, Severity } from '../types.js';

function sarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function securitySeverityScore(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '7.8';
    case 'medium':
      return '5.3';
    case 'low':
      return '3.1';
    default:
      return '1.0';
  }
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          shortDescription: { text: string };
          help: { text: string };
          properties: { 'security-severity': string; tags: string[] };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: 'error' | 'warning' | 'note';
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region?: { startLine: number };
        };
      }>;
      properties: Record<string, unknown>;
    }>;
  }>;
}

export function toSarif(result: AuditResult, projectDir = process.cwd(), version = '0.1.0'): SarifLog {
  const rulesMap = new Map<string, Finding>();
  for (const f of result.findings) {
    if (!rulesMap.has(f.ruleId)) rulesMap.set(f.ruleId, f);
  }

  const rules = [...rulesMap.values()].map((f) => ({
    id: f.ruleId,
    shortDescription: { text: f.title },
    help: { text: f.remediation },
    properties: {
      'security-severity': securitySeverityScore(f.severity),
      tags: ['security', 'salesforce', 'agentforce', f.layer],
    },
  }));

  const results = result.findings.map((f) => {
    const rawUri = f.file ?? f.location;
    let uri = rawUri;
    if (f.file && path.isAbsolute(f.file)) {
      uri = path.relative(projectDir, f.file).split(path.sep).join('/');
    }
    return {
      ruleId: f.ruleId,
      level: sarifLevel(f.severity),
      message: { text: `${f.title}. ${f.evidence} Remediation: ${f.remediation}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            ...(f.line && f.line > 0 ? { region: { startLine: f.line } } : {}),
          },
        },
      ],
      properties: {
        layer: f.layer,
        severity: f.severity,
        remediation: f.remediation,
        ...(f.agent ? { agent: f.agent } : {}),
      },
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'sf-plugin-agentsec',
            version,
            informationUri: 'https://github.com/salesforcecli/sf',
            rules,
          },
        },
        results,
      },
    ],
  };
}
