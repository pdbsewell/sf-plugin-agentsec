/**
 * Project-level configuration loader for `.agentsecrc.yaml` / `.agentsecrc.yml` / `.agentsecrc.json`
 * plus optional protected CI policy enforcement (`--policy-file` / `AGENTSEC_POLICY_FILE`).
 *
 * - CLI flags take precedence over local project config defaults.
 * - Protected CI policy cannot be weakened by a candidate checkout's `.agentsecrc.yaml`.
 * - Invalid types, unknown nested `agentSecurity` / `monitor` keys, non-string list entries,
 *   conflicting camelCase/kebab-case aliases, and oversized/deep YAML fail closed (exit code 2).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import yaml from 'js-yaml';
import { ModelProviderKind } from '../models/modelProvider.js';
import { Finding, SEVERITY_RANK, Severity } from '../types.js';
import { usageError } from './cliFlags.js';
import {
  isValidMonitorThreshold,
  MONITOR_THRESHOLD_KEYS,
  MONITOR_THRESHOLD_SPECS,
  MonitorThresholds,
} from './monitorThresholds.js';

export const MAX_CONFIG_BYTES = 1024 * 1024; // 1 MiB
export const MAX_CONFIG_DEPTH = 16;

export const VALID_DC_ADMIN_CAPABILITIES = new Set([
  'manage_data_streams',
  'manage_identity_resolution',
  'manage_data_spaces',
  'manage_activations',
]);

export interface AgentSecurityPolicy {
  sensitiveClassifications?: string[];
  allowedSensitiveFields?: string[];
  allowedDataSpaces?: string[];
  allowedAdminCapabilities?: string[];
  publicActions?: string[];
  allowedOutputPaths?: Record<string, string[]>;
  policyClassifications?: Record<string, string>;
  sensitiveFieldNames?: string[];
}

export interface AgentsecConfig {
  failOn?: Severity;
  failOnGaps?: boolean;
  ignoreRules?: string[];
  ignorePaths?: string[];
  includeTests?: boolean;
  allVersions?: boolean;
  watch?: string[];
  triage?: string;
  modelProvider?: ModelProviderKind;
  modelName?: string;
  minScore?: number;
  maxFails?: number;
  allowNeedsHuman?: boolean;
  allowInconclusive?: boolean;
  allowIncompleteImpact?: boolean;
  failOnUnreached?: boolean;
  agentSecurity?: AgentSecurityPolicy;
  monitor?: Partial<MonitorThresholds>;
}

export interface ProtectedPolicyProvenance {
  source: string;
  digest: string;
  protected: true;
}

export interface LoadedProjectConfig {
  path?: string;
  config: AgentsecConfig;
  warnings: string[];
  policyProvenance?: ProtectedPolicyProvenance;
}

const CONFIG_FILENAMES = ['.agentsecrc.yaml', '.agentsecrc.yml', '.agentsecrc.json'];
const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info']);
const VALID_PROVIDERS = new Set<ModelProviderKind>(['none', 'sf-apex-models', 'sf-models-api']);

const KNOWN_KEYS = new Set([
  'failOn', 'fail-on',
  'failOnGaps', 'fail-on-gaps',
  'ignoreRules', 'ignore-rules',
  'ignorePaths', 'ignore-paths',
  'includeTests', 'include-tests',
  'allVersions', 'all-versions',
  'watch', 'triage',
  'modelProvider', 'model-provider',
  'modelName', 'model-name',
  'minScore', 'min-score',
  'maxFails', 'max-fails',
  'allowNeedsHuman', 'allow-needs-human',
  'allowInconclusive', 'allow-inconclusive',
  'allowIncompleteImpact', 'allow-incomplete-impact',
  'failOnUnreached', 'fail-on-unreached',
  'agentSecurity', 'agent-security',
  'monitor',
]);

const KNOWN_AGENT_SEC_KEYS = new Set([
  'sensitiveClassifications', 'sensitive-classifications',
  'allowedSensitiveFields', 'allowed-sensitive-fields',
  'allowedDataSpaces', 'allowed-data-spaces',
  'allowedAdminCapabilities', 'allowed-admin-capabilities',
  'publicActions', 'public-actions',
  'allowedOutputPaths', 'allowed-output-paths',
  'policyClassifications', 'policy-classifications',
  'sensitiveFieldNames', 'sensitive-field-names',
]);

/**
 * Checks object nesting depth and detects cycles before schema validation.
 */
export function assertSafeDepth(
  value: unknown,
  source: string,
  maxDepth = MAX_CONFIG_DEPTH
): void {
  const seen = new Set<object>();
  const walk = (node: unknown, depth: number): void => {
    if (depth > maxDepth) {
      throw usageError(
        `Invalid config in ${source}: nesting depth exceeds maximum (${maxDepth})`,
        'InvalidConfig'
      );
    }
    if (node && typeof node === 'object') {
      if (seen.has(node)) {
        throw usageError(`Invalid config in ${source}: cyclic structure detected`, 'InvalidConfig');
      }
      seen.add(node);
      if (Array.isArray(node)) {
        for (const item of node) walk(item, depth + 1);
      } else {
        for (const val of Object.values(node as Record<string, unknown>)) {
          walk(val, depth + 1);
        }
      }
      seen.delete(node);
    }
  };
  walk(value, 0);
}

/**
 * Strictly validates an array of non-empty strings (rejects null, numbers, booleans, blank strings).
 */
function expectStringArray(val: unknown, key: string, source: string): string[] {
  if (!Array.isArray(val)) {
    throw usageError(
      `Invalid config in ${source}: '${key}' must be an array of strings`,
      'InvalidConfig'
    );
  }
  const out: string[] = [];
  for (let i = 0; i < val.length; i++) {
    const item = val[i];
    if (typeof item !== 'string' || item.trim().length === 0) {
      throw usageError(
        `Invalid config in ${source}: '${key}[${i}]' must be a non-empty string (got ${item === null ? 'null' : typeof item})`,
        'InvalidConfig'
      );
    }
    out.push(item.trim());
  }
  return out;
}

function expectStringMap(val: unknown, key: string, source: string): Record<string, string> {
  if (!val || typeof val !== 'object' || Array.isArray(val)) {
    throw usageError(
      `Invalid config in ${source}: '${key}' must be a map of string -> string`,
      'InvalidConfig'
    );
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
    if (!k.trim() || typeof v !== 'string' || !v.trim()) {
      throw usageError(
        `Invalid config in ${source}: '${key}.${k}' must be a non-empty string`,
        'InvalidConfig'
      );
    }
    out[k.trim()] = v.trim();
  }
  return out;
}

function expectBool(val: unknown, key: string, source: string): boolean {
  if (typeof val === 'boolean') return val;
  throw usageError(`Invalid config in ${source}: '${key}' must be a boolean`, 'InvalidConfig');
}

function expectNumber(val: unknown, key: string, source: string): number {
  if (typeof val === 'number' && Number.isFinite(val)) return val;
  throw usageError(`Invalid config in ${source}: '${key}' must be a finite number`, 'InvalidConfig');
}

function pickStrict(
  obj: Record<string, unknown>,
  source: string,
  camel: string,
  kebab?: string
): { key: string; val: unknown } | undefined {
  const hasCamel = camel in obj && obj[camel] !== undefined;
  const hasKebab = Boolean(kebab && kebab in obj && obj[kebab] !== undefined);
  if (hasCamel && hasKebab) {
    throw usageError(
      `Invalid config in ${source}: conflicting aliases '${camel}' and '${kebab}' cannot both be set`,
      'InvalidConfig'
    );
  }
  if (hasCamel) return { key: camel, val: obj[camel] };
  if (hasKebab && kebab) return { key: kebab, val: obj[kebab] };
  return undefined;
}

function parseMonitorThresholds(raw: unknown, source: string): Partial<MonitorThresholds> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw usageError(`Invalid config in ${source}: 'monitor' must be an object`, 'InvalidConfig');
  }
  const obj = raw as Record<string, unknown>;
  const known = new Set(MONITOR_THRESHOLD_KEYS.flatMap((k) => [k, MONITOR_THRESHOLD_SPECS[k].kebab]));
  for (const k of Object.keys(obj)) {
    if (!known.has(k)) {
      throw usageError(
        `Invalid config in ${source}: unknown key 'monitor.${k}' (supported: ${MONITOR_THRESHOLD_KEYS.join(', ')})`,
        'InvalidConfig'
      );
    }
  }
  const out: Partial<MonitorThresholds> = {};
  for (const key of MONITOR_THRESHOLD_KEYS) {
    const spec = MONITOR_THRESHOLD_SPECS[key];
    const entry = pickStrict(obj, `${source} (monitor)`, key, spec.kebab);
    if (!entry) continue;
    if (!isValidMonitorThreshold(key, entry.val)) {
      throw usageError(
        `Invalid config in ${source}: 'monitor.${entry.key}' must be an integer between 1 and ${spec.max}`,
        'InvalidConfig'
      );
    }
    out[key] = entry.val;
  }
  return out;
}

export function parseAgentsecConfig(
  raw: unknown,
  source = '<config>',
  options: { strictTopLevel?: boolean } = {}
): { config: AgentsecConfig; warnings: string[] } {
  if (raw === null || raw === undefined) return { config: {}, warnings: [] };
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw usageError(`Invalid config in ${source}: root must be a YAML/JSON object`, 'InvalidConfig');
  }
  assertSafeDepth(raw, source);

  const obj = raw as Record<string, unknown>;
  const out: AgentsecConfig = {};
  const warnings: string[] = [];

  for (const key of Object.keys(obj)) {
    if (!KNOWN_KEYS.has(key)) {
      if (options.strictTopLevel) {
        throw usageError(
          `Invalid protected policy in ${source}: unknown key '${key}'`,
          'InvalidConfig'
        );
      }
      warnings.push(`Unknown config key '${key}' in ${source}`);
    }
  }

  const pick = (camel: string, kebab?: string) => pickStrict(obj, source, camel, kebab);

  const failOnEntry = pick('failOn', 'fail-on');
  if (failOnEntry) {
    if (typeof failOnEntry.val !== 'string') {
      throw usageError(`Invalid config in ${source}: '${failOnEntry.key}' must be a string`, 'InvalidConfig');
    }
    const v = failOnEntry.val.trim().toLowerCase() as Severity;
    if (!VALID_SEVERITIES.has(v)) {
      throw usageError(
        `Invalid config in ${source}: '${failOnEntry.key}' has unknown severity '${failOnEntry.val}' (expected: ${[
          ...VALID_SEVERITIES,
        ].join(', ')})`,
        'InvalidConfig'
      );
    }
    out.failOn = v;
  }

  const failOnGapsEntry = pick('failOnGaps', 'fail-on-gaps');
  if (failOnGapsEntry) out.failOnGaps = expectBool(failOnGapsEntry.val, failOnGapsEntry.key, source);

  const ignoreRulesEntry = pick('ignoreRules', 'ignore-rules');
  if (ignoreRulesEntry) {
    out.ignoreRules = expectStringArray(ignoreRulesEntry.val, ignoreRulesEntry.key, source).map((r) =>
      r.toUpperCase()
    );
  }

  const ignorePathsEntry = pick('ignorePaths', 'ignore-paths');
  if (ignorePathsEntry) {
    out.ignorePaths = expectStringArray(ignorePathsEntry.val, ignorePathsEntry.key, source);
  }

  const includeTestsEntry = pick('includeTests', 'include-tests');
  if (includeTestsEntry) out.includeTests = expectBool(includeTestsEntry.val, includeTestsEntry.key, source);

  const allVersionsEntry = pick('allVersions', 'all-versions');
  if (allVersionsEntry) out.allVersions = expectBool(allVersionsEntry.val, allVersionsEntry.key, source);

  const watchEntry = pick('watch');
  if (watchEntry) out.watch = expectStringArray(watchEntry.val, watchEntry.key, source);

  const triageEntry = pick('triage');
  if (triageEntry) {
    if (typeof triageEntry.val !== 'string' || !triageEntry.val.trim()) {
      throw usageError(`Invalid config in ${source}: 'triage' must be a non-empty file path`, 'InvalidConfig');
    }
    out.triage = triageEntry.val.trim();
  }

  const providerEntry = pick('modelProvider', 'model-provider');
  if (providerEntry) {
    if (typeof providerEntry.val !== 'string') {
      throw usageError(`Invalid config in ${source}: '${providerEntry.key}' must be a string`, 'InvalidConfig');
    }
    const v = providerEntry.val.trim() as ModelProviderKind;
    if (!VALID_PROVIDERS.has(v)) {
      throw usageError(
        `Invalid config in ${source}: '${providerEntry.key}' has unknown provider '${providerEntry.val}' (expected: ${[
          ...VALID_PROVIDERS,
        ].join(', ')})`,
        'InvalidConfig'
      );
    }
    out.modelProvider = v;
  }

  const modelNameEntry = pick('modelName', 'model-name');
  if (modelNameEntry) {
    if (typeof modelNameEntry.val !== 'string' || !modelNameEntry.val.trim()) {
      throw usageError(`Invalid config in ${source}: '${modelNameEntry.key}' must be a non-empty string`, 'InvalidConfig');
    }
    out.modelName = modelNameEntry.val.trim();
  }

  const minScoreEntry = pick('minScore', 'min-score');
  if (minScoreEntry) {
    const n = expectNumber(minScoreEntry.val, minScoreEntry.key, source);
    if (n < 0 || n > 100) {
      throw usageError(`Invalid config in ${source}: '${minScoreEntry.key}' must be between 0 and 100`, 'InvalidConfig');
    }
    out.minScore = n;
  }

  const maxFailsEntry = pick('maxFails', 'max-fails');
  if (maxFailsEntry) {
    const n = expectNumber(maxFailsEntry.val, maxFailsEntry.key, source);
    if (n < 0 || !Number.isInteger(n)) {
      throw usageError(`Invalid config in ${source}: '${maxFailsEntry.key}' must be a non-negative integer`, 'InvalidConfig');
    }
    out.maxFails = n;
  }

  const allowNhEntry = pick('allowNeedsHuman', 'allow-needs-human');
  if (allowNhEntry) out.allowNeedsHuman = expectBool(allowNhEntry.val, allowNhEntry.key, source);

  const allowIncEntry = pick('allowInconclusive', 'allow-inconclusive');
  if (allowIncEntry) out.allowInconclusive = expectBool(allowIncEntry.val, allowIncEntry.key, source);

  const allowImpEntry = pick('allowIncompleteImpact', 'allow-incomplete-impact');
  if (allowImpEntry) out.allowIncompleteImpact = expectBool(allowImpEntry.val, allowImpEntry.key, source);

  const failUnreachedEntry = pick('failOnUnreached', 'fail-on-unreached');
  if (failUnreachedEntry) out.failOnUnreached = expectBool(failUnreachedEntry.val, failUnreachedEntry.key, source);

  const agentSecEntry = pick('agentSecurity', 'agent-security');
  if (agentSecEntry) {
    const rawAgentSec = agentSecEntry.val;
    if (!rawAgentSec || typeof rawAgentSec !== 'object' || Array.isArray(rawAgentSec)) {
      throw usageError(
        `Invalid config in ${source}: '${agentSecEntry.key}' must be an object`,
        'InvalidConfig'
      );
    }
    const sec = rawAgentSec as Record<string, unknown>;
    for (const k of Object.keys(sec)) {
      if (!KNOWN_AGENT_SEC_KEYS.has(k)) {
        throw usageError(
          `Invalid config in ${source}: unknown key 'agentSecurity.${k}'`,
          'InvalidConfig'
        );
      }
    }
    const pickSec = (camel: string, kebab: string) => pickStrict(sec, `${source} (agentSecurity)`, camel, kebab);
    const policy: AgentSecurityPolicy = {};

    const sc = pickSec('sensitiveClassifications', 'sensitive-classifications');
    if (sc) policy.sensitiveClassifications = expectStringArray(sc.val, `agentSecurity.${sc.key}`, source);

    const asf = pickSec('allowedSensitiveFields', 'allowed-sensitive-fields');
    if (asf) policy.allowedSensitiveFields = expectStringArray(asf.val, `agentSecurity.${asf.key}`, source);

    const ads = pickSec('allowedDataSpaces', 'allowed-data-spaces');
    if (ads) policy.allowedDataSpaces = expectStringArray(ads.val, `agentSecurity.${ads.key}`, source);

    const aac = pickSec('allowedAdminCapabilities', 'allowed-admin-capabilities');
    if (aac) {
      const caps = expectStringArray(aac.val, `agentSecurity.${aac.key}`, source);
      for (const c of caps) {
        if (!VALID_DC_ADMIN_CAPABILITIES.has(c)) {
          throw usageError(
            `Invalid config in ${source}: unsupported Data Cloud capability '${c}' in 'agentSecurity.${aac.key}' (allowed: ${[
              ...VALID_DC_ADMIN_CAPABILITIES,
            ].join(', ')})`,
            'InvalidConfig'
          );
        }
      }
      policy.allowedAdminCapabilities = caps;
    }

    const pa = pickSec('publicActions', 'public-actions');
    if (pa) policy.publicActions = expectStringArray(pa.val, `agentSecurity.${pa.key}`, source);

    const aop = pickSec('allowedOutputPaths', 'allowed-output-paths');
    if (aop) {
      if (!aop.val || typeof aop.val !== 'object' || Array.isArray(aop.val)) {
        throw usageError(
          `Invalid config in ${source}: 'agentSecurity.${aop.key}' must be a map of actionName -> string[]`,
          'InvalidConfig'
        );
      }
      const outMap: Record<string, string[]> = {};
      for (const [act, paths] of Object.entries(aop.val as Record<string, unknown>)) {
        outMap[act] = expectStringArray(paths, `agentSecurity.${aop.key}.${act}`, source);
      }
      policy.allowedOutputPaths = outMap;
    }

    const pc = pickSec('policyClassifications', 'policy-classifications');
    if (pc) policy.policyClassifications = expectStringMap(pc.val, `agentSecurity.${pc.key}`, source);

    const sfn = pickSec('sensitiveFieldNames', 'sensitive-field-names');
    if (sfn) policy.sensitiveFieldNames = expectStringArray(sfn.val, `agentSecurity.${sfn.key}`, source);

    out.agentSecurity = policy;
  }

  const monitorEntry = pick('monitor');
  if (monitorEntry) out.monitor = parseMonitorThresholds(monitorEntry.val, source);

  return { config: out, warnings };
}

function readAndParseConfigFile(
  targetPath: string,
  options: { strictTopLevel?: boolean } = {}
): { config: AgentsecConfig; warnings: string[]; digest: string } {
  const stat = fs.statSync(targetPath);
  if (stat.size > MAX_CONFIG_BYTES) {
    throw usageError(
      `Config file '${targetPath}' exceeds maximum allowed size (${MAX_CONFIG_BYTES} bytes)`,
      'InvalidConfig'
    );
  }
  const content = fs.readFileSync(targetPath, 'utf8');
  const digest = crypto.createHash('sha256').update(content, 'utf8').digest('hex').slice(0, 16);
  let raw: unknown;
  try {
    raw = targetPath.endsWith('.json')
      ? JSON.parse(content)
      : yaml.load(content, { schema: yaml.JSON_SCHEMA });
  } catch (err) {
    throw usageError(
      `Failed to parse config file '${targetPath}': ${err instanceof Error ? err.message : String(err)}`,
      'InvalidConfig'
    );
  }
  const { config, warnings } = parseAgentsecConfig(raw, targetPath, options);
  return { config, warnings, digest };
}

function isPathInsideDir(targetPath: string, dirPath: string): boolean {
  const rel = path.relative(dirPath, targetPath);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function resolveSafeRealPath(p: string): string {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

/**
 * Resolves the effective triage/waiver file path for `test run` and `gate evaluate`.
 * Under protected CI policy, relative `triage` paths resolve against the protected policy
 * file's directory (never the candidate project directory), and symlink aliases pointing
 * inside the candidate checkout are rejected when the policy file lives outside it.
 */
export function resolveEffectiveTriagePath(
  cliTriage: string | undefined,
  config: AgentsecConfig,
  projectDir: string,
  policyProvenance?: ProtectedPolicyProvenance
): string | undefined {
  if (cliTriage) {
    const resolvedCli = path.resolve(cliTriage);
    if (policyProvenance) {
      const realProject = resolveSafeRealPath(projectDir);
      const realPolicy = resolveSafeRealPath(policyProvenance.source);
      const realCli = resolveSafeRealPath(resolvedCli);
      if (!isPathInsideDir(realPolicy, realProject) && isPathInsideDir(realCli, realProject)) {
        throw usageError(
          `Protected CI policy (${policyProvenance.source}) forbids --triage pointing inside the candidate project checkout (${realCli}).`,
          'ProtectedPolicyViolation'
        );
      }
    }
    return resolvedCli;
  }
  if (!config.triage) return undefined;

  if (policyProvenance) {
    const policyDir = path.dirname(policyProvenance.source);
    const resolved = path.isAbsolute(config.triage)
      ? path.resolve(config.triage)
      : path.resolve(policyDir, config.triage);
    const realProject = resolveSafeRealPath(projectDir);
    const realPolicy = resolveSafeRealPath(policyProvenance.source);
    const realTriage = resolveSafeRealPath(resolved);
    if (!isPathInsideDir(realPolicy, realProject) && isPathInsideDir(realTriage, realProject)) {
      throw usageError(
        `Protected CI policy (${policyProvenance.source}) waiver path '${config.triage}' resolves inside the candidate project checkout (${realTriage}). Store protected waivers outside the candidate checkout.`,
        'ProtectedPolicyViolation'
      );
    }
    return resolved;
  }

  return path.isAbsolute(config.triage)
    ? path.resolve(config.triage)
    : path.resolve(projectDir, config.triage);
}

/**
 * Merges a candidate project's `.agentsecrc` with an externally supplied protected CI policy.
 * Rejects any attempt by the candidate project to weaken protected thresholds, suppressions,
 * waivers, model provider, watches, or agentSecurity allowlists.
 */
export function enforceProtectedPolicy(
  candidate: AgentsecConfig,
  protectedCfg: AgentsecConfig,
  provenance: ProtectedPolicyProvenance,
  projectDir?: string
): AgentsecConfig {
  const rejectWeakening = (field: string, detail: string): never => {
    throw usageError(
      `Protected CI policy (${provenance.source}) forbids candidate project override of '${field}': ${detail}`,
      'ProtectedPolicyViolation'
    );
  };

  if (
    protectedCfg.failOn !== undefined &&
    candidate.failOn !== undefined &&
    SEVERITY_RANK[candidate.failOn] > SEVERITY_RANK[protectedCfg.failOn]
  ) {
    rejectWeakening('failOn', `candidate '${candidate.failOn}' is weaker than protected '${protectedCfg.failOn}'`);
  }
  if (protectedCfg.failOnGaps === true && candidate.failOnGaps === false) {
    rejectWeakening('failOnGaps', 'cannot disable failOnGaps');
  }
  if (candidate.ignoreRules && candidate.ignoreRules.length > 0) {
    const allowedIgnores = new Set(protectedCfg.ignoreRules ?? []);
    const extra = candidate.ignoreRules.filter((r) => !allowedIgnores.has(r));
    if (extra.length > 0) {
      rejectWeakening('ignoreRules', `unapproved rule suppression(s): ${extra.join(', ')}`);
    }
  }
  if (candidate.ignorePaths && candidate.ignorePaths.length > 0) {
    const allowedPaths = new Set(protectedCfg.ignorePaths ?? []);
    const extra = candidate.ignorePaths.filter((p) => !allowedPaths.has(p));
    if (extra.length > 0) {
      rejectWeakening('ignorePaths', `unapproved path exclusion(s): ${extra.join(', ')}`);
    }
  }

  // 01: Establish trusted waiver source BEFORE merging — omitted protected triage authorizes NO candidate waiver!
  if (candidate.triage !== undefined) {
    if (protectedCfg.triage === undefined) {
      rejectWeakening('triage', 'protected policy does not authorize a candidate waiver file');
    } else {
      const policyDir = path.dirname(provenance.source);
      const resolvedProtected = path.resolve(policyDir, protectedCfg.triage);
      const resolvedCandidate = projectDir
        ? path.resolve(projectDir, candidate.triage)
        : path.resolve(candidate.triage);
      if (resolveSafeRealPath(resolvedCandidate) !== resolveSafeRealPath(resolvedProtected)) {
        rejectWeakening('triage', 'candidate checkout cannot override protected waiver file');
      }
    }
  }

  if (
    protectedCfg.modelProvider !== undefined &&
    candidate.modelProvider !== undefined &&
    candidate.modelProvider !== protectedCfg.modelProvider
  ) {
    rejectWeakening('modelProvider', 'candidate checkout cannot override protected modelProvider');
  }
  if (protectedCfg.watch !== undefined && candidate.watch !== undefined) {
    const allowedWatch = new Set(protectedCfg.watch);
    const extra = candidate.watch.filter((w) => !allowedWatch.has(w));
    if (extra.length > 0) {
      rejectWeakening('watch', 'candidate checkout cannot add unapproved watch queries');
    }
  }
  if (protectedCfg.minScore !== undefined && candidate.minScore !== undefined && candidate.minScore < protectedCfg.minScore) {
    rejectWeakening('minScore', `candidate ${candidate.minScore} < protected ${protectedCfg.minScore}`);
  }
  if (protectedCfg.maxFails !== undefined && candidate.maxFails !== undefined && candidate.maxFails > protectedCfg.maxFails) {
    rejectWeakening('maxFails', `candidate ${candidate.maxFails} > protected ${protectedCfg.maxFails}`);
  }
  if (protectedCfg.allowNeedsHuman === false && candidate.allowNeedsHuman === true) {
    rejectWeakening('allowNeedsHuman', 'cannot allow NEEDS_HUMAN under protected policy');
  }
  if (protectedCfg.allowInconclusive === false && candidate.allowInconclusive === true) {
    rejectWeakening('allowInconclusive', 'cannot allow INCONCLUSIVE under protected policy');
  }

  // Thresholds the protected policy omits are held to the built-in defaults, so a candidate can only tighten them.
  for (const key of MONITOR_THRESHOLD_KEYS) {
    const cand = candidate.monitor?.[key];
    if (cand === undefined) continue;
    const spec = MONITOR_THRESHOLD_SPECS[key];
    const prot = protectedCfg.monitor?.[key];
    const baseline = prot ?? spec.default;
    if (spec.weakerWhen === 'higher' ? cand > baseline : cand < baseline) {
      rejectWeakening(
        `monitor.${key}`,
        `candidate ${cand} is weaker than ${prot === undefined ? 'built-in default' : 'protected'} ${baseline}`
      );
    }
  }

  // 01: Prevent candidate-only publicActions exemptions under protected policy (case-insensitive comparison)
  const candPublic = candidate.agentSecurity?.publicActions;
  const protPublic = protectedCfg.agentSecurity?.publicActions;
  if (candPublic !== undefined) {
    if (protPublic === undefined) {
      if (candPublic.length > 0) {
        rejectWeakening(
          'agentSecurity.publicActions',
          `protected policy omits publicActions; unapproved candidate exemption(s): ${candPublic.join(', ')}`
        );
      }
    } else {
      const allowedPublic = new Set(protPublic.map((a) => a.toLowerCase()));
      const extraPublic = candPublic.filter((a) => !allowedPublic.has(a.toLowerCase()));
      if (extraPublic.length > 0) {
        rejectWeakening(
          'agentSecurity.publicActions',
          `unapproved public action exemption(s): ${extraPublic.join(', ')}`
        );
      }
    }
  }

  // Build merged agentSecurity without ever restoring candidate-only publicActions when protected omitted it
  let mergedAgentSec: AgentSecurityPolicy | undefined;
  if (protectedCfg.agentSecurity || candidate.agentSecurity) {
    const { publicActions: _ignoredCandPublic, ...candRest } = candidate.agentSecurity ?? {};
    mergedAgentSec = {
      ...candRest,
      ...(protectedCfg.agentSecurity ?? {}),
    };
    if (protPublic !== undefined) {
      mergedAgentSec.publicActions = [...protPublic];
    } else {
      delete mergedAgentSec.publicActions;
    }
  }

  // Never let candidate.triage survive when protectedCfg.triage is omitted
  const { triage: _ignoredCandTriage, ...candTopRest } = candidate;
  return {
    ...candTopRest,
    ...protectedCfg,
    ...(protectedCfg.triage !== undefined ? { triage: protectedCfg.triage } : {}),
    ...(mergedAgentSec ? { agentSecurity: mergedAgentSec } : {}),
    // Candidate thresholds were verified above to be at least as strict, so tighter values take effect.
    ...(protectedCfg.monitor || candidate.monitor
      ? { monitor: { ...protectedCfg.monitor, ...candidate.monitor } }
      : {}),
  };
}

export function loadProjectConfig(
  projectDir: string,
  explicitPath?: string,
  protectedPolicyPath?: string
): LoadedProjectConfig {
  const envPolicyPath = protectedPolicyPath ?? process.env.AGENTSEC_POLICY_FILE;
  let protectedCfg: AgentsecConfig | undefined;
  let provenance: ProtectedPolicyProvenance | undefined;

  if (envPolicyPath) {
    const resolvedPolicy = path.resolve(envPolicyPath);
    if (!fs.existsSync(resolvedPolicy)) {
      throw usageError(`Protected policy file not found: ${resolvedPolicy}`, 'MissingPolicyFile');
    }
    const parsed = readAndParseConfigFile(resolvedPolicy, { strictTopLevel: true });
    protectedCfg = parsed.config;
    provenance = { source: resolvedPolicy, digest: parsed.digest, protected: true };
  }

  const targetPath = explicitPath
    ? path.resolve(explicitPath)
    : CONFIG_FILENAMES.map((f) => path.join(projectDir, f)).find((p) => fs.existsSync(p));

  if (!targetPath || !fs.existsSync(targetPath)) {
    if (explicitPath) {
      throw usageError(`Config file not found: ${path.resolve(explicitPath)}`, 'MissingConfigFile');
    }
    return {
      config: protectedCfg ?? {},
      warnings: [],
      ...(provenance ? { policyProvenance: provenance } : {}),
    };
  }

  const { config: candidateCfg, warnings } = readAndParseConfigFile(targetPath);
  const finalConfig =
    protectedCfg && provenance
      ? enforceProtectedPolicy(candidateCfg, protectedCfg, provenance, projectDir)
      : candidateCfg;

  return {
    path: targetPath,
    config: finalConfig,
    warnings,
    ...(provenance ? { policyProvenance: provenance } : {}),
  };
}

/**
 * Emits config warnings to stderr in human mode so misspelled top-level keys are never silently lost.
 */
export function emitConfigWarnings(warnings: string[], jsonEnabled: boolean): void {
  if (jsonEnabled || warnings.length === 0) return;
  for (const w of warnings) {
    process.stderr.write(`Warning: ${w}\n`);
  }
}

function globToRegex(pattern: string): RegExp {
  const norm = pattern.replace(/\\/g, '/').replace(/\/+$/, '');
  const hasGlob = /[*?]/.test(norm);
  const escaped = norm
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '<<<GLOBSTAR>>>')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]')
    .replace(/<<<GLOBSTAR>>>/g, '.*');
  return hasGlob
    ? new RegExp(`(^|/)${escaped}$`, 'i')
    : new RegExp(`(^|/)${escaped}(/.*)?$`, 'i');
}

export function applyConfigFilters(
  findings: Finding[],
  config: AgentsecConfig,
  projectDir?: string
): { findings: Finding[]; suppressedCount: number } {
  const ignoredRules = new Set((config.ignoreRules ?? []).map((r) => r.toUpperCase()));
  const ignoredPathRes = (config.ignorePaths ?? []).map(globToRegex);

  if (ignoredRules.size === 0 && ignoredPathRes.length === 0) {
    return { findings, suppressedCount: 0 };
  }

  let suppressedCount = 0;
  const kept: Finding[] = [];

  for (const f of findings) {
    if (ignoredRules.has(f.ruleId.toUpperCase())) {
      suppressedCount += 1;
      continue;
    }
    const rawFile = f.file ?? '';
    if (rawFile && ignoredPathRes.length > 0) {
      const rel = projectDir ? path.relative(projectDir, rawFile) : rawFile;
      const normalizedRel = rel.replace(/\\/g, '/');
      const normalizedAbs = rawFile.replace(/\\/g, '/');
      if (ignoredPathRes.some((re) => re.test(normalizedRel) || re.test(normalizedAbs))) {
        suppressedCount += 1;
        continue;
      }
    }
    kept.push(f);
  }

  return { findings: kept, suppressedCount };
}
