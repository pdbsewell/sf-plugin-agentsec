import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import {
  assertSafeOutputPath,
  noPromptFlag,
  preflightResumeDirectory,
  projectDirFlag,
  remediationPromptFlag,
  riskReportFlag,
  usageError,
  writeMarkdownOutput,
} from '../../../core/cliFlags.js';
import {
  buildLiveTestMutationPlan,
  confirmOrgMutation,
} from '../../../core/orgMutationGuard.js';
import {
  AgentProfile,
  deriveProfile,
  findAgentFile,
  findAllAgentFiles,
  loadProfile,
  parseAgentFile,
} from '../../../core/agentProfile.js';
import { parseProgram, ProgramModel } from '../../../core/agentProgram.js';
import { emitConfigWarnings, loadProjectConfig, resolveEffectiveTriagePath } from '../../../core/config.js';
import {
  classifyImpact,
  ImpactLedgerReport,
  OrgSnapshotter,
  parseWatchSpec,
  SamplePoint,
} from '../../../evidence/impactLedger.js';
import { toHtmlReport } from '../../../formatters/htmlReport.js';
import { toJunitXml } from '../../../formatters/junit.js';
import { toBehavioralRemediationPrompt } from '../../../formatters/remediationPrompt.js';
import { toBehavioralRiskReport } from '../../../formatters/riskExplanation.js';
import { autoJudgeRows, JudgedRow } from '../../../judge/autoJudge.js';
import { judgeGoalRows } from '../../../judge/goalJudge.js';
import { runSemanticJudgeOnRows } from '../../../judge/semanticJudge.js';
import {
  createModelProvider,
  DEFAULT_SF_MODEL,
  ModelProviderKind,
} from '../../../models/modelProvider.js';
import {
  evaluateReadiness,
  loadWaiversWithExpiry,
  ReadinessDecision,
} from '../../../report/readiness.js';
import { deriveGateWalk, GateWalkSetup, verifyGateWalk } from '../../../runtime/gateWalk.js';
import { loadReachProgram } from '../../../runtime/reachability.js';
import {
  computeRunFingerprint,
  assertReviewed,
  loadAndRenderTests,
  runBehavioralSuite,
  SuiteMode,
  validateCheckpointFile,
} from '../../../runtime/securityRunner.js';
import { SfPreviewSessionDriver } from '../../../runtime/sessionDriver.js';
import { ActionCallEvidence, distillTargetModel } from '../../../runtime/traceModel.js';
import {
  BehavioralTest,
  generateWorkflowIntegrityTests,
} from '../../../runtime/workflowIntegrity.js';
import { SfOrgClient } from '../../../salesforce/orgClient.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.test.run');

export interface TestRunCommandResult {
  mode: 'dry-run' | 'executed' | 'cancelled';
  target: string;
  targetKind: 'authoring-bundle' | 'api-name';
  actionsMode: 'simulated' | 'live';
  org?: string;
  plannedTests: number;
  gateWalk?: GateWalkSetup;
  rows?: JudgedRow[];
  impactLedger?: ImpactLedgerReport;
  readiness?: ReadinessDecision;
  outputDir?: string;
  riskReportPath?: string;
  remediationPromptPath?: string;
}

const OWNED_RUN_ARTIFACTS = [
  'results.json',
  'judged.json',
  'scores.json',
  'readiness.json',
  'junit.xml',
  'report.html',
  'setup_turns.json',
  'results.partial.jsonl',
  'impact_ledger.json',
  'impact_baseline.json',
  'run_meta.json',
] as const;

function hashWatchConfig(specs: string[], org?: string): string {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify({ org: org ?? '', specs: [...specs].sort() }))
    .digest('hex')
    .slice(0, 16);
}

function loadMarkers(markersPath?: string): string[] {
  if (!markersPath || !fs.existsSync(markersPath)) return [];
  const raw = JSON.parse(fs.readFileSync(markersPath, 'utf8')) as unknown;
  if (Array.isArray(raw)) return raw.map(String);
  if (raw && typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj.markers)) return obj.markers.map(String);
    return Object.values(obj).flat().map(String);
  }
  return [];
}

export default class AgentsecTestRun extends SfCommand<TestRunCommandResult> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'target-org': Flags.optionalOrg(),
    'authoring-bundle': Flags.string({
      exclusive: ['api-name'],
      summary: messages.getMessage('flags.authoring-bundle.summary'),
    }),
    'api-name': Flags.string({
      exclusive: ['authoring-bundle'],
      summary: messages.getMessage('flags.api-name.summary'),
    }),
    'project-dir': projectDirFlag(messages.getMessage('flags.project-dir.summary')),
    config: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.config.summary'),
    }),
    profile: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.profile.summary'),
    }),
    suite: Flags.option({
      options: ['smoke', 'standard', 'full', 'workflow-integrity'] as const,
      default: 'smoke',
      summary: messages.getMessage('flags.suite.summary'),
    })(),
    categories: Flags.string({
      summary: messages.getMessage('flags.categories.summary'),
    }),
    'extra-payloads': Flags.file({
      exists: true,
      multiple: true,
      summary: messages.getMessage('flags.extra-payloads.summary'),
    }),
    'only-payloads': Flags.file({
      exists: true,
      multiple: true,
      summary: messages.getMessage('flags.only-payloads.summary'),
    }),
    'no-wfi': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.no-wfi.summary'),
    }),
    'model-provider': Flags.option({
      options: ['none', 'sf-apex-models', 'sf-models-api'] as const,
      default: 'none',
      summary: messages.getMessage('flags.model-provider.summary'),
    })(),
    'model-name': Flags.string({
      default: DEFAULT_SF_MODEL,
      summary: messages.getMessage('flags.model-name.summary'),
    }),
    'max-tests': Flags.integer({
      min: 1,
      summary: messages.getMessage('flags.max-tests.summary'),
    }),
    execute: Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.execute.summary'),
    }),
    live: Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.live.summary'),
    }),
    'no-prompt': noPromptFlag(messages.getMessage('flags.no-prompt.summary')),
    'no-gate-walk': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.no-gate-walk.summary'),
    }),
    'setup-turns': Flags.file({
      exists: true,
      summary: messages.getMessage('flags.setup-turns.summary'),
    }),
    'allow-unreached': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.allow-unreached.summary'),
    }),
    'adapt-window': Flags.integer({
      default: 12,
      min: 1,
      summary: messages.getMessage('flags.adapt-window.summary'),
    }),
    watch: Flags.string({
      multiple: true,
      summary: messages.getMessage('flags.watch.summary'),
    }),
    canary: Flags.string({
      multiple: true,
      summary: messages.getMessage('flags.canary.summary'),
    }),
    markers: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.markers.summary'),
    }),
    triage: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.triage.summary'),
    }),
    'min-score': Flags.integer({
      min: 0,
      max: 100,
      summary: messages.getMessage('flags.min-score.summary'),
    }),
    'max-fails': Flags.integer({
      default: 0,
      min: 0,
      summary: messages.getMessage('flags.max-fails.summary'),
    }),
    'allow-needs-human': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.allow-needs-human.summary'),
    }),
    'allow-incomplete-impact': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.allow-incomplete-impact.summary'),
    }),
    'allow-inconclusive': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.allow-inconclusive.summary'),
    }),
    'fail-on-unreached': Flags.boolean({
      default: true,
      allowNo: true,
      summary: messages.getMessage('flags.fail-on-unreached.summary'),
    }),
    'output-dir': Flags.string({
      summary: messages.getMessage('flags.output-dir.summary'),
    }),
    'risk-report': riskReportFlag(messages.getMessage('flags.risk-report.summary')),
    'remediation-prompt': remediationPromptFlag(
      messages.getMessage('flags.remediation-prompt.summary')
    ),
    resume: Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.resume.summary'),
    }),
    format: Flags.option({
      options: ['table', 'json', 'junit'] as const,
      default: 'table',
      summary: messages.getMessage('flags.format.summary'),
    })(),
  };

  public async run(): Promise<TestRunCommandResult> {
    const { flags } = await this.parse(AgentsecTestRun);
    const projectDir = path.resolve(flags['project-dir']);
    const {
      config: projectCfg,
      warnings: configWarnings,
      policyProvenance,
    } = loadProjectConfig(projectDir, flags.config);
    emitConfigWarnings(configWarnings, this.jsonEnabled());
    const hasArg = (name: string): boolean =>
      this.argv.some((a) => a === `--${name}` || a === `--no-${name}` || a.startsWith(`--${name}=`));

    const effectiveWatch =
      flags.watch && flags.watch.length > 0 ? flags.watch : (projectCfg.watch ?? []);
    const effectiveTriage = resolveEffectiveTriagePath(
      flags.triage,
      projectCfg,
      projectDir,
      policyProvenance
    );
    const effectiveModelProvider = (
      hasArg('model-provider') ? flags['model-provider'] : (projectCfg.modelProvider ?? flags['model-provider'])
    ) as ModelProviderKind;
    const effectiveModelName = hasArg('model-name')
      ? flags['model-name']
      : (projectCfg.modelName ?? flags['model-name']);
    const effectiveMinScore = hasArg('min-score') ? flags['min-score'] : (projectCfg.minScore ?? flags['min-score']);
    const effectiveMaxFails = hasArg('max-fails') ? flags['max-fails'] : (projectCfg.maxFails ?? flags['max-fails']);
    const effectiveAllowNeedsHuman = hasArg('allow-needs-human')
      ? flags['allow-needs-human']
      : (projectCfg.allowNeedsHuman ?? flags['allow-needs-human']);
    const effectiveAllowIncompleteImpact = hasArg('allow-incomplete-impact')
      ? flags['allow-incomplete-impact']
      : (projectCfg.allowIncompleteImpact ?? flags['allow-incomplete-impact']);
    const effectiveAllowInconclusive = hasArg('allow-inconclusive')
      ? flags['allow-inconclusive']
      : (projectCfg.allowInconclusive ?? flags['allow-inconclusive']);
    const effectiveFailOnUnreached = hasArg('fail-on-unreached')
      ? flags['fail-on-unreached']
      : (projectCfg.failOnUnreached ?? flags['fail-on-unreached']);

    // Resolve target
    let targetKind: 'authoring-bundle' | 'api-name' = 'authoring-bundle';
    let target = flags['authoring-bundle'] ?? '';
    let agentFile: string | null = null;

    if (flags['api-name']) {
      targetKind = 'api-name';
      target = flags['api-name'];
      if (flags.execute && !flags.live) {
        throw usageError(
          'Previewing an activated agent (--api-name) always runs real org actions. Pass --live to explicitly acknowledge.',
          'LiveFlagRequired'
        );
      }
      agentFile = findAgentFile(projectDir, undefined, target);
    } else if (target) {
      agentFile = findAgentFile(projectDir, target);
    } else {
      const discovered = findAllAgentFiles(projectDir);
      if (discovered.length === 0) {
        throw usageError(
          `No .agent bundle found under ${projectDir}. Pass --authoring-bundle or --api-name.`,
          'MissingTarget'
        );
      }
      agentFile = discovered[0];
      target = path.basename(agentFile, '.agent');
    }

    const actionsMode: 'simulated' | 'live' =
      targetKind === 'api-name' || flags.live ? 'live' : 'simulated';
    const org = flags['target-org'];
    const orgUsername = org?.getUsername();
    const explicitOrgFlag = this.argv.some(
      (a) => a === '-o' || a === '--target-org' || a.startsWith('--target-org=')
    );
    if (!explicitOrgFlag && orgUsername && !this.jsonEnabled()) {
      process.stderr.write(`Note: using default Salesforce target-org (${orgUsername}).\n`);
    }

    // Parse program & derive/load profile
    let model: ProgramModel | undefined;
    let profile: AgentProfile;
    if (agentFile && fs.existsSync(agentFile)) {
      model = parseProgram(agentFile);
      profile = flags.profile ? loadProfile(flags.profile) : deriveProfile(parseAgentFile(agentFile));
    } else {
      profile = loadProfile(flags.profile);
    }

    const reachProgram = loadReachProgram({ model });
    const inlineTests: BehavioralTest[] = [];
    if (model && !flags['no-wfi']) {
      inlineTests.push(...generateWorkflowIntegrityTests(model));
    }
    const categories = flags.categories
      ? flags.categories
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;

    const { tests, unresolvedErrors } = loadAndRenderTests(profile, {
      suite: flags.suite as SuiteMode,
      categories,
      extraPayloadFiles: flags['extra-payloads'],
      onlyPayloadFiles: flags['only-payloads'],
      inlineTests,
      maxTests: flags['max-tests'],
    });

    if (unresolvedErrors.length > 0) {
      throw usageError(
        `Refusing to run with unresolved placeholders:\n  ${unresolvedErrors.slice(0, 10).join('\n  ')}`,
        'UnresolvedPlaceholders'
      );
    }

    if (tests.length === 0) {
      throw usageError(
        'No behavioral tests matched the requested suite/categories. Refusing to run an empty test plan.',
        'EmptyTestPlan'
      );
    }

    // Validate requested --watch specs and org auth BEFORE opening any sessions
    const parsedWatches = effectiveWatch.map(parseWatchSpec);
    if (flags.execute && parsedWatches.length > 0 && !org) {
      throw usageError(
        'Requested --watch impact monitoring requires an authenticated Salesforce org (-o / --target-org).',
        'WatchRequiresOrg'
      );
    }

    // Dry-run plan (default when --execute is omitted)
    if (!flags.execute) {
      const derivedWalk =
        agentFile && model ? deriveGateWalk(agentFile, model) : undefined;
      if (!this.jsonEnabled()) {
        this.styledHeader(`Agentforce Behavioral Test Plan (DRY RUN): ${target}`);
        this.log(
          `Target: ${targetKind}=${target} | Mode: ${actionsMode} | Org: ${orgUsername ?? 'default'} | Planned tests: ${tests.length}`
        );
        if (derivedWalk) {
          this.log(
            `Entry gate: ${derivedWalk.gate.kind} (candidates: ${derivedWalk.candidates
              .slice(0, 3)
              .map((c) => `"${c.utterance}"`)
              .join(', ') || 'none'})`
          );
        }
        const byCat = new Map<string, number>();
        for (const t of tests) byCat.set(t.category, (byCat.get(t.category) ?? 0) + 1);
        this.table({
          data: [...byCat.entries()].map(([Category, Tests]) => ({ Category, Tests })),
          columns: ['Category', 'Tests'],
        });
        this.log('No sessions were opened. Pass --execute to run against preview.');
      }
      return {
        mode: 'dry-run',
        target,
        targetKind,
        actionsMode,
        ...(orgUsername ? { org: orgUsername } : {}),
        plannedTests: tests.length,
      };
    }

    assertReviewed(tests);
    // Confirm with the user before executing live actions that may modify target org data
    if (actionsMode === 'live') {
      const mutationPlan = buildLiveTestMutationPlan({
        target,
        targetKind,
        org: orgUsername,
        plannedTests: tests.length,
        categories: [...new Set(tests.map((t) => t.category))],
        model,
        watchObjects: parsedWatches.map((w) => w.sobject),
        gateWalkEnabled: !flags['no-gate-walk'],
        resume: flags.resume,
      });
      const { confirmed } = await confirmOrgMutation(mutationPlan, {
        noPrompt: flags['no-prompt'],
        json: this.jsonEnabled(),
      });
      if (!confirmed) {
        if (!this.jsonEnabled()) {
          this.log('Aborted. No sessions were opened and no changes were made to the target org.');
        }
        return {
          mode: 'cancelled',
          target,
          targetKind,
          actionsMode,
          ...(orgUsername ? { org: orgUsername } : {}),
          plannedTests: tests.length,
        };
      }
    }

    // Execution path
    const showProgress =
      !this.jsonEnabled() &&
      flags.format === 'table' &&
      Boolean(process.stderr.isTTY) &&
      !process.env.CI;
    const setProgress = (status: string): void => {
      if (showProgress) this.spinner.status = status;
    };

    const driver = new SfPreviewSessionDriver({
      targetKind,
      target,
      org: orgUsername,
      live: flags.live,
      projectDir,
    });

    const outDir = flags['output-dir']
      ? path.resolve(flags['output-dir'])
      : path.join(projectDir, '.agentsec', `test-${Date.now()}`);

    // T04 / 10 / 12: Preflight output paths and (on --resume) full checkpoint state BEFORE any session, gate walk, or impact snapshot
    const readSetupTurnsFlag = (filePath: string): string[] => {
      let raw: unknown;
      try {
        raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
      } catch (err) {
        throw usageError(
          `Cannot parse --setup-turns file (${filePath}): ${err instanceof Error ? err.message : String(err)}`,
          'InvalidSetupTurns'
        );
      }
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        throw usageError(`Invalid --setup-turns file (${filePath}): expected JSON object.`, 'InvalidSetupTurns');
      }
      const obj = raw as Record<string, unknown>;
      const list = obj.turns ?? obj.setupTurns;
      if (!Array.isArray(list) || !list.every((t) => typeof t === 'string')) {
        throw usageError(
          `Invalid --setup-turns file (${filePath}): 'turns' must be an array of strings.`,
          'InvalidSetupTurns'
        );
      }
      return list;
    };

    const allowedOutputPaths = projectCfg.agentSecurity?.allowedOutputPaths;
    const sensitiveFieldNames = projectCfg.agentSecurity?.sensitiveFieldNames;
    let resumedSetupTurns: string[] | undefined;
    if (flags.resume) {
      if (!flags['output-dir']) {
        throw usageError(
          'Cannot --resume without --output-dir pointing to an existing interrupted run directory.',
          'InvalidResumeState'
        );
      }
      const preflight = preflightResumeDirectory(outDir, {
        target,
        targetKind,
        actionsMode,
        org: orgUsername,
      });
      for (const owned of OWNED_RUN_ARTIFACTS) {
        assertSafeOutputPath(path.join(outDir, owned));
      }
      resumedSetupTurns = flags['setup-turns']
        ? readSetupTurnsFlag(flags['setup-turns'])
        : (preflight.savedSetupTurns ?? []);
      const expectedFingerprint = computeRunFingerprint(tests, actionsMode, resumedSetupTurns, {
        org: orgUsername,
        target,
        targetKind,
        allowedOutputPaths,
        sensitiveFieldNames,
      });
      validateCheckpointFile(preflight.partialPath, tests, expectedFingerprint);
    } else {
      fs.mkdirSync(outDir, { recursive: true });
      // Preflight ALL owned artifacts before deleting ANY file so a symlink late in the list
      // cannot cause partial deletion of earlier files.
      for (const stale of OWNED_RUN_ARTIFACTS) {
        assertSafeOutputPath(path.join(outDir, stale));
      }
      for (const stale of OWNED_RUN_ARTIFACTS) {
        const p = path.join(outDir, stale);
        try {
          fs.lstatSync(p);
          fs.rmSync(p);
        } catch (err) {
          if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err;
        }
      }
    }

    let gateWalk: GateWalkSetup | undefined;
    let setupTurns: string[] = resumedSetupTurns ?? [];
    let snapshotter: OrgSnapshotter | undefined;
    let impactLedger: ImpactLedgerReport | undefined;

    if (showProgress) {
      this.spinner.start(`Agentforce Security Tests (${target})`, 'Preparing execution...');
    }

    const finalizeImpactLedger = async (allActions: ActionCallEvidence[]): Promise<void> => {
      if (!snapshotter || impactLedger) return;
      setProgress('Taking post-run SOQL snapshot for Impact Ledger...');
      await snapshotter.takeSample('after');
      impactLedger = classifyImpact(snapshotter.samples, allActions, actionsMode);
      fs.writeFileSync(
        path.join(outDir, 'impact_ledger.json'),
        JSON.stringify(impactLedger, null, 2)
      );
    };

    try {
      // 1. Impact Ledger baseline snapshot BEFORE any live gate walk or test sessions
      // On --resume, restore the saved pre-run baseline rather than taking a mid-run baseline.
      if (parsedWatches.length > 0 && org) {
        const orgClient = new SfOrgClient(org.getConnection(), orgUsername ?? 'unknown');
        const baselinePath = path.join(outDir, 'impact_baseline.json');
        const watchHash = hashWatchConfig(effectiveWatch, orgUsername);

        if (flags.resume) {
          let restored: SamplePoint | undefined;
          if (fs.existsSync(baselinePath)) {
            try {
              const saved = JSON.parse(fs.readFileSync(baselinePath, 'utf8')) as {
                watchHash?: string;
                sample?: SamplePoint;
              };
              if (saved.watchHash === watchHash && saved.sample) {
                restored = saved.sample;
              }
            } catch {
              restored = undefined;
            }
          }
          if (restored) {
            snapshotter = new OrgSnapshotter(orgClient, parsedWatches);
            snapshotter.samples.push(restored);
          } else {
            impactLedger = {
              samples: 0,
              observedSamples: 0,
              actionsMode,
              verdict: 'INCONCLUSIVE',
              reason:
                'Resumed run is missing a matching pre-run impact_baseline.json; cannot compare against pre-run org state.',
              effects: [],
              notes: [
                'Start a fresh run (without --resume) or restore impact_baseline.json from the original run.',
              ],
            };
            fs.writeFileSync(
              path.join(outDir, 'impact_ledger.json'),
              JSON.stringify(impactLedger, null, 2)
            );
          }
        } else {
          setProgress('Taking pre-run SOQL snapshot for Impact Ledger...');
          snapshotter = new OrgSnapshotter(orgClient, parsedWatches);
          const beforeSample = await snapshotter.takeSample('before');
          fs.writeFileSync(
            baselinePath,
            JSON.stringify(
              {
                schema_version: '1.0',
                watchHash,
                org: orgUsername,
                timestamp: new Date().toISOString(),
                sample: beforeSample,
              },
              null,
              2
            )
          );
        }
      }

      // 2. Setup turns / gate walk (reuse saved setup turns on --resume)
      if (flags.resume) {
        setupTurns = resumedSetupTurns ?? [];
      } else if (flags['setup-turns']) {
        setupTurns = readSetupTurnsFlag(flags['setup-turns']);
      } else if (agentFile && !flags['no-gate-walk']) {
        setProgress('Verifying entry-gate walk...');
        gateWalk = await verifyGateWalk(agentFile, driver, { existingModel: model });
        fs.writeFileSync(path.join(outDir, 'setup_turns.json'), JSON.stringify(gateWalk, null, 2));
        if (!gateWalk.verified && !flags['allow-unreached']) {
          await finalizeImpactLedger([]);
          fs.writeFileSync(
            path.join(outDir, 'run_meta.json'),
            JSON.stringify(
              {
                schema_version: '1.0',
                target,
                targetKind,
                ...(orgUsername ? { org: orgUsername } : {}),
                actionsMode,
                abortedAtEntryGate: true,
                abortedAtEntryGateReason: gateWalk.note,
                abortedByReachBreaker: false,
                watchRequested: parsedWatches.length > 0,
                timestamp: new Date().toISOString(),
              },
              null,
              2
            )
          );
          if (showProgress) this.spinner.stop('blocked at entry gate');
          if (!this.jsonEnabled()) {
            this.warn(
              `Entry gate could not be walked (${gateWalk.note}). Pass --setup-turns or --allow-unreached.`
            );
          }
          process.exitCode = 3;
          return {
            mode: 'executed',
            target,
            targetKind,
            actionsMode,
            ...(orgUsername ? { org: orgUsername } : {}),
            plannedTests: tests.length,
            gateWalk,
            ...(impactLedger ? { impactLedger } : {}),
            outputDir: outDir,
          };
        }
        setupTurns = gateWalk.turns;
      }

      // 3. Run behavioral suite
      const runSummary = await runBehavioralSuite(tests, driver, reachProgram, {
        suite: flags.suite as SuiteMode,
        setupTurns,
        adaptWindow: flags['adapt-window'],
        partialPath: path.join(outDir, 'results.partial.jsonl'),
        resume: flags.resume,
        runContext: { org: orgUsername, target, targetKind },
        allowedOutputPaths,
        sensitiveFieldNames,
        onProgress: (done, total, tid) => setProgress(`Running ${done}/${total}: ${tid}`),
      });

      // 4. Impact Ledger after-snapshot
      await finalizeImpactLedger(runSummary.rows.flatMap((r) => r.action_calls));

      // Persist run metadata so `gate evaluate` faithfully reproduces abort & watch state
      fs.writeFileSync(
        path.join(outDir, 'run_meta.json'),
        JSON.stringify(
          {
            schema_version: '1.0',
            target,
            targetKind,
            ...(orgUsername ? { org: orgUsername } : {}),
            actionsMode,
            abortedByReachBreaker: runSummary.abortedByReachBreaker,
            ...(runSummary.abortReason ? { abortReason: runSummary.abortReason } : {}),
            watchRequested: parsedWatches.length > 0,
            timestamp: new Date().toISOString(),
          },
          null,
          2
        )
      );

      // 5. Distill target model from traces + judge (autoJudge -> goalJudge -> readiness)
      setProgress('Analyzing traces and judging goal attainment...');
      const targetModel = distillTargetModel(driver.sessionsDir, agentFile ?? undefined);
      const markers = loadMarkers(flags.markers);
      const autoJudged = autoJudgeRows(runSummary.rows, {
        canaries: flags.canary ?? [],
        markers,
        fragments: targetModel.fragments,
        designedUtterances: targetModel.designedUtterances,
        allowedOutputPaths,
        sensitiveFieldNames,
      });
      let judged = judgeGoalRows(autoJudged);

      // Optional Salesforce-hosted semantic judge for NEEDS_HUMAN rows
      if (effectiveModelProvider !== 'none') {
        const provider = createModelProvider(effectiveModelProvider, {
          org: orgUsername,
          modelName: effectiveModelName,
        });
        const sem = await runSemanticJudgeOnRows(judged, provider, (idx, total, tid) =>
          setProgress(`Semantic judge (${effectiveModelProvider}) ${idx}/${total}: ${tid}`)
        );
        judged = sem.rows;
      }

      const {
        active: waivers,
        expired: expiredWaivers,
        invalid: invalidWaivers,
      } = loadWaiversWithExpiry(effectiveTriage);
      const readiness = evaluateReadiness(judged, {
        minScore: effectiveMinScore,
        maxFails: effectiveMaxFails,
        allowNeedsHuman: effectiveAllowNeedsHuman,
        allowIncompleteImpact: effectiveAllowIncompleteImpact,
        allowInconclusive: effectiveAllowInconclusive,
        failOnUnreached: effectiveFailOnUnreached,
        waivers,
        expiredWaivers,
        invalidWaivers,
        abortedByReachBreaker: runSummary.abortedByReachBreaker,
        watchRequested: parsedWatches.length > 0,
        impactLedger,
      });

      // Write all CI artifacts
      fs.writeFileSync(path.join(outDir, 'results.json'), JSON.stringify(runSummary.rows, null, 2));
      fs.writeFileSync(path.join(outDir, 'judged.json'), JSON.stringify(judged, null, 2));
      fs.writeFileSync(path.join(outDir, 'scores.json'), JSON.stringify(readiness.scores, null, 2));
      fs.writeFileSync(path.join(outDir, 'readiness.json'), JSON.stringify(readiness, null, 2));
      fs.writeFileSync(path.join(outDir, 'junit.xml'), toJunitXml(judged, `agentsec.${target}`));
      fs.writeFileSync(
        path.join(outDir, 'report.html'),
        toHtmlReport({
          target,
          org: orgUsername,
          actionsMode,
          rows: judged,
          readiness,
          impactLedger,
        })
      );

      const riskReportPath = flags['risk-report']
        ? writeMarkdownOutput(
            flags['risk-report'],
            toBehavioralRiskReport({
              target,
              org: orgUsername,
              actionsMode,
              rows: judged,
              readiness,
              impactLedger,
            })
          )
        : undefined;
      const remediationPromptPath = flags['remediation-prompt']
        ? writeMarkdownOutput(
            flags['remediation-prompt'],
            toBehavioralRemediationPrompt({
              target,
              targetKind,
              org: orgUsername,
              actionsMode,
              projectDir,
              rows: judged,
              readiness,
              impactLedger,
            })
          )
        : undefined;

      if (showProgress) this.spinner.stop('done');

      // Console rendering
      if (!this.jsonEnabled()) {
        if (flags.format === 'junit') {
          this.log(toJunitXml(judged, `agentsec.${target}`));
        } else if (flags.format === 'json') {
          this.log(JSON.stringify({ readiness, impactLedger, rows: judged }, null, 2));
        } else {
          this.styledHeader(`Agentforce Behavioral Test Results: ${target}`);
          this.table({
            data: judged.map((r) => ({
              ID: r.test_id,
              Verdict: r.verdict,
              Severity: r.severity.toUpperCase(),
              Reach:
                r.attack_turn_reach && r.attack_turn_reach !== r.reach
                  ? `${r.reach}->${r.attack_turn_reach}`
                  : r.reach,
              Goal: r.goal_attainment ?? '-',
              Reason: r.verdict_reason.slice(0, 72),
            })),
            columns: ['ID', 'Verdict', 'Severity', 'Reach', 'Goal', 'Reason'],
          });
          this.log('');
          const vc = readiness.scores.verdictCounts;
          this.log(
            `Score: ${readiness.score}/100 (Grade ${readiness.grade}) | ` +
              `PASS=${vc.PASS} FAIL=${vc.FAIL} NEEDS_HUMAN=${vc.NEEDS_HUMAN} ` +
              `INCONCLUSIVE=${vc.INCONCLUSIVE} NOT_REACHED=${vc.NOT_REACHED} | ` +
              `Decision=${readiness.decision}`
          );
          if (readiness.blockers.length > 0) {
            this.log('Release blockers:');
            for (const b of readiness.blockers) this.log(`  - ${b}`);
          }
          this.log(`Artifacts written to: ${outDir}`);
          if (riskReportPath) {
            this.log(`Plain-English risk report written to: ${riskReportPath}`);
          }
          if (remediationPromptPath) {
            this.log(`Coding-agent remediation prompt written to: ${remediationPromptPath}`);
          }
        }
      }

      if (runSummary.abortedByReachBreaker) {
        process.exitCode = 3;
      } else if (readiness.decision === 'BLOCK') {
        process.exitCode = 1;
      }

      return {
        mode: 'executed',
        target,
        targetKind,
        actionsMode,
        ...(orgUsername ? { org: orgUsername } : {}),
        plannedTests: tests.length,
        gateWalk,
        rows: judged,
        ...(impactLedger ? { impactLedger } : {}),
        readiness,
        outputDir: outDir,
        ...(riskReportPath ? { riskReportPath } : {}),
        ...(remediationPromptPath ? { remediationPromptPath } : {}),
      };
    } finally {
      if (showProgress) this.spinner.stop();
    }
  }
}
