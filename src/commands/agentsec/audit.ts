import fs from 'node:fs';
import path from 'node:path';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import yaml from 'js-yaml';
import { auditChannelInventory } from '../../auditors/channelInventory.js';
import { auditCrossAgentPermissions } from '../../auditors/crossAgentPermissions.js';
import { checkFsm } from '../../auditors/fsmChecker.js';
import { auditOrgPosture } from '../../auditors/orgPosture.js';
import { auditAgentScriptFile } from '../../auditors/staticAgentScript.js';
import { auditApexAndFlowsInDir } from '../../auditors/staticApex.js';
import { analyzeTaint, loadApexForTaint } from '../../auditors/taintAnalyzer.js';
import { findAgentFile, findAllAgentFiles } from '../../core/agentProfile.js';
import { parseProgram, ProgramModel } from '../../core/agentProgram.js';
import { applyConfigFilters, loadProjectConfig } from '../../core/config.js';
import { toSarif } from '../../formatters/sarif.js';
import { SfOrgClient } from '../../salesforce/orgClient.js';
import {
  AuditGap,
  AuditLayer,
  AuditResult,
  DynPayload,
  Finding,
  Severity,
  summarizeFindings,
} from '../../types.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.audit');

const ALL_LAYERS: readonly AuditLayer[] = ['agent', 'apex', 'taint', 'fsm', 'org', 'channels'];

function parseLayers(raw: string): AuditLayer[] {
  const parts = raw
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (parts.length === 0 || parts.includes('all')) return [...ALL_LAYERS];
  const valid = new Set<string>(ALL_LAYERS);
  const out: AuditLayer[] = [];
  for (const p of parts) {
    if (!valid.has(p)) {
      throw new Error(`Unknown audit check layer '${p}'. Valid layers: ${ALL_LAYERS.join(', ')}, all`);
    }
    if (!out.includes(p as AuditLayer)) out.push(p as AuditLayer);
  }
  return out;
}

interface ResolvedBundle {
  name: string;
  filePath: string;
  model: ProgramModel;
}

export default class AgentsecAudit extends SfCommand<AuditResult> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'target-org': Flags.optionalOrg(),
    'authoring-bundle': Flags.string({
      multiple: true,
      summary: messages.getMessage('flags.authoring-bundle.summary'),
    }),
    'agent-file': Flags.file({
      exists: true,
      multiple: true,
      summary: messages.getMessage('flags.agent-file.summary'),
    }),
    'all-bundles': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.all-bundles.summary'),
    }),
    'all-versions': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.all-versions.summary'),
    }),
    'include-tests': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.include-tests.summary'),
    }),
    'project-dir': Flags.directory({
      default: process.cwd(),
      summary: messages.getMessage('flags.project-dir.summary'),
    }),
    config: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.config.summary'),
    }),
    'apex-dir': Flags.directory({
      summary: messages.getMessage('flags.apex-dir.summary'),
    }),
    checks: Flags.string({
      default: 'all',
      summary: messages.getMessage('flags.checks.summary'),
    }),
    'fail-on': Flags.option({
      options: ['critical', 'high', 'medium', 'low', 'info'] as const,
      default: 'high',
      summary: messages.getMessage('flags.fail-on.summary'),
    })(),
    format: Flags.option({
      options: ['table', 'json', 'sarif'] as const,
      default: 'table',
      summary: messages.getMessage('flags.format.summary'),
    })(),
    'output-dir': Flags.string({
      summary: messages.getMessage('flags.output-dir.summary'),
    }),
    'emit-dyn-payloads': Flags.string({
      summary: messages.getMessage('flags.emit-dyn-payloads.summary'),
    }),
  };

  public async run(): Promise<AuditResult> {
    const { flags } = await this.parse(AgentsecAudit);
    const projectDir = path.resolve(flags['project-dir']);
    const apexDir = path.resolve(flags['apex-dir'] ?? projectDir);
    const { config: projectCfg } = loadProjectConfig(projectDir, flags.config);
    const hasArg = (name: string): boolean =>
      this.argv.some((a) => a === `--${name}` || a.startsWith(`--${name}=`));

    const failOn = (hasArg('fail-on') ? flags['fail-on'] : (projectCfg.failOn ?? flags['fail-on'])) as Severity;
    const includeTests = hasArg('include-tests') ? flags['include-tests'] : (projectCfg.includeTests ?? false);
    const allVersions = hasArg('all-versions') ? flags['all-versions'] : (projectCfg.allVersions ?? false);
    const requestedLayers = parseLayers(flags.checks);

    // Interactive TTY progress indicator only — completely silent in CI, --json, or piped SARIF/JSON
    const showProgress =
      !this.jsonEnabled() &&
      flags.format === 'table' &&
      Boolean(process.stderr.isTTY) &&
      !process.env.CI;
    const setProgress = (status: string): void => {
      if (showProgress) this.spinner.status = status;
    };

    const findings: Finding[] = [];
    const gaps: AuditGap[] = [];
    const dynPayloads: DynPayload[] = [];
    const checksRun: AuditLayer[] = [];

    let bundles: ResolvedBundle[] = [];
    let targetNames: string[] = [];
    let targetSummary = path.basename(projectDir);
    let orgUsername: string | undefined;

    if (showProgress) {
      this.spinner.start('Agentforce Security Audit', 'Discovering agent bundles...');
    }

    try {
      const explicitBundles = flags['authoring-bundle'] ?? [];
      const explicitFiles = flags['agent-file'] ?? [];
      const discoveredPaths = new Set<string>();

      for (const filePath of explicitFiles) {
        discoveredPaths.add(path.resolve(filePath));
      }
      for (const bundle of explicitBundles) {
        const found = findAgentFile(projectDir, bundle);
        if (found) {
          discoveredPaths.add(path.resolve(found));
        } else {
          gaps.push({
            layer: 'agent',
            reason: `Authoring bundle '${bundle}' not found under ${projectDir}`,
          });
        }
      }
      if (flags['all-bundles'] || (explicitBundles.length === 0 && explicitFiles.length === 0)) {
        for (const filePath of findAllAgentFiles(projectDir, { allVersions })) {
          discoveredPaths.add(path.resolve(filePath));
        }
      }

      setProgress(`Parsing ${discoveredPaths.size} agent bundle(s)...`);
      bundles = [...discoveredPaths].sort().map((filePath) => {
        const name = path.basename(filePath, '.agent');
        const model = parseProgram(filePath);
        if (model.parseGaps.length > 0) {
          gaps.push({
            layer: 'agent',
            reason: `[${name}] ${model.parseGaps.length} unparsed AgentScript construct(s)`,
            detail: model.parseGaps
              .slice(0, 5)
              .map((g) => `L${g.line}: ${g.text}`)
              .join('; '),
          });
        }
        return { name, filePath, model };
      });

      targetNames = bundles.map((b) => b.name);
      targetSummary =
        targetNames.length === 0
          ? path.basename(projectDir)
          : targetNames.length === 1
            ? targetNames[0]
            : `${targetNames.length} bundles (${targetNames.join(', ')})`;

      // 1. Static AgentScript literals (per bundle)
      if (requestedLayers.includes('agent')) {
        checksRun.push('agent');
        setProgress(`Auditing AgentScript literals (${bundles.length} bundle(s))...`);
        if (bundles.length > 0) {
          for (const b of bundles) {
            const res = auditAgentScriptFile(b.filePath, b.model);
            findings.push(...res.findings.map((f) => ({ ...f, agent: b.name })));
          }
        } else {
          gaps.push({
            layer: 'agent',
            reason: `No .agent files found under ${projectDir} (retrieve AiAuthoringBundle or pass --agent-file)`,
          });
        }
      }

      // 2. Static Apex & Flow scan (once across apexDir)
      if (requestedLayers.includes('apex')) {
        checksRun.push('apex');
        setProgress('Scanning Apex classes & Flows...');
        const res = auditApexAndFlowsInDir(apexDir, { includeTests });
        findings.push(...res.findings);
        dynPayloads.push(...res.dynPayloads);
        if (res.classesScanned === 0 && res.flowsScanned === 0) {
          gaps.push({
            layer: 'apex',
            reason: `No .cls or .flow-meta.xml files found under ${apexDir}`,
          });
        }
      }

      // 3. Cross-layer Taint analysis (per bundle, Apex parsed once)
      if (requestedLayers.includes('taint')) {
        checksRun.push('taint');
        setProgress('Running cross-layer taint analysis...');
        if (bundles.length > 0) {
          const apexMap = loadApexForTaint(apexDir);
          for (const b of bundles) {
            const res = analyzeTaint(b.model, apexMap);
            findings.push(...res.findings.map((f) => ({ ...f, agent: b.name })));
          }
        } else {
          gaps.push({
            layer: 'taint',
            reason: 'Taint analysis requires at least one .agent file',
          });
        }
      }

      // 4. FSM gate-reset / TOCTOU checker (per bundle)
      if (requestedLayers.includes('fsm')) {
        checksRun.push('fsm');
        setProgress('Checking FSM gate-reset & TOCTOU invariants...');
        if (bundles.length > 0) {
          for (const b of bundles) {
            const fsmFindings = checkFsm(b.model);
            findings.push(...fsmFindings.map((f) => ({ ...f, agent: b.name })));
          }
        } else {
          gaps.push({
            layer: 'fsm',
            reason: 'FSM checking requires at least one .agent file',
          });
        }
      }

      // Build OrgClient if --target-org was supplied
      const org = flags['target-org'];
      let orgClient: SfOrgClient | undefined;
      if (org) {
        const conn = org.getConnection();
        orgUsername = org.getUsername() ?? 'unknown';
        orgClient = new SfOrgClient(conn, orgUsername);
      }

      // 5. Org posture & cross-agent permission overlap audit (once per org)
      if (requestedLayers.includes('org')) {
        if (orgClient) {
          checksRun.push('org');
          setProgress(`Querying live org posture & permissions (${orgClient.username})...`);
          const res = await auditOrgPosture(orgClient);
          const xa = await auditCrossAgentPermissions(orgClient);
          findings.push(...res.findings, ...xa.findings);
          gaps.push(...res.gaps, ...xa.gaps);
        } else {
          gaps.push({
            layer: 'org',
            reason: 'Org posture audit skipped (no --target-org provided)',
          });
        }
      }

      // 6. Channel inventory audit (local metadata + live SOQL if orgClient present)
      if (requestedLayers.includes('channels')) {
        checksRun.push('channels');
        setProgress('Inspecting channel inventory...');
        const res = await auditChannelInventory(projectDir, targetNames, orgClient);
        findings.push(...res.findings);
        gaps.push(...res.gaps);
      }
    } finally {
      if (showProgress) this.spinner.stop('done');
    }

    const filtered = applyConfigFilters(findings, projectCfg, projectDir);
    const activeFindings = filtered.findings;
    const summary = summarizeFindings(activeFindings, gaps, failOn);
    const result: AuditResult = {
      target: targetSummary,
      targets: targetNames,
      ...(orgUsername ? { org: orgUsername } : {}),
      timestamp: new Date().toISOString(),
      checksRun,
      findings: activeFindings,
      gaps,
      dynPayloads,
      summary,
    };

    // Persist artifacts if --output-dir is specified
    if (flags['output-dir']) {
      const outDir = path.resolve(flags['output-dir']);
      fs.mkdirSync(outDir, { recursive: true });
      fs.writeFileSync(path.join(outDir, 'audit_results.json'), JSON.stringify(result, null, 2));
      fs.writeFileSync(
        path.join(outDir, 'audit.sarif'),
        JSON.stringify(toSarif(result, projectDir), null, 2)
      );
    }

    // Emit dynamic payloads YAML if requested
    if (flags['emit-dyn-payloads']) {
      const dynPath = path.resolve(flags['emit-dyn-payloads']);
      fs.mkdirSync(path.dirname(dynPath), { recursive: true });
      const doc = {
        schema_version: '1.0',
        category: 'dynamic_static_apex',
        tests: dynPayloads,
      };
      fs.writeFileSync(dynPath, yaml.dump(doc, { lineWidth: 1000, noRefs: true }));
    }

    // Render output (when not in --json mode)
    if (!this.jsonEnabled()) {
      if (flags.format === 'sarif') {
        this.log(JSON.stringify(toSarif(result, projectDir), null, 2));
      } else if (flags.format === 'json') {
        this.log(JSON.stringify(result, null, 2));
      } else {
        this.styledHeader(`Agentforce Security Audit: ${targetSummary}`);
        if (activeFindings.length === 0) {
          this.log('No findings detected.');
        } else {
          const showAgentCol = bundles.length > 1;
          type TableCol = 'Rule' | 'Severity' | 'Layer' | 'Agent' | 'Location' | 'Finding';
          const columns: TableCol[] = showAgentCol
            ? ['Rule', 'Severity', 'Layer', 'Agent', 'Location', 'Finding']
            : ['Rule', 'Severity', 'Layer', 'Location', 'Finding'];
          this.table({
            data: activeFindings.map((f) => ({
              Rule: f.ruleId,
              Severity: f.severity.toUpperCase(),
              Layer: f.layer,
              ...(showAgentCol ? { Agent: f.agent ?? '-' } : {}),
              Location: f.location,
              Finding: f.title,
            })),
            columns,
          });
        }
        this.log('');
        this.log(
          `Summary: ${summary.total} finding(s) ` +
            `(critical=${summary.bySeverity.critical}, high=${summary.bySeverity.high}, ` +
            `medium=${summary.bySeverity.medium}, low=${summary.bySeverity.low}) | ` +
            `bundles=${bundles.length} | gaps=${summary.gaps}` +
            (filtered.suppressedCount > 0 ? ` | suppressed=${filtered.suppressedCount}` : '') +
            ` | gate=${summary.passedGate ? 'PASS' : 'FAIL'} (fail-on=${failOn})`
        );
        if (gaps.length > 0) {
          this.log('Audit gaps:');
          for (const g of gaps) {
            this.log(`  - [${g.layer}] ${g.reason}${g.detail ? `: ${g.detail}` : ''}`);
          }
        }
      }
    }

    if (!summary.passedGate) {
      process.exitCode = 1;
    }

    return result;
  }
}
