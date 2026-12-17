/**
 * Project-level configuration loader for `.agentsecrc.yaml` / `.agentsecrc.yml` / `.agentsecrc.json`.
 * CLI flags always take precedence over project config defaults.
 * Invalid values throw loudly (fail-closed); unknown keys emit warnings.
 */

import fs from 'node:fs';
import path from 'node:path';
import yaml from 'js-yaml';
import { ModelProviderKind } from '../models/modelProvider.js';
import { Finding, Severity } from '../types.js';
import { usageError } from './cliFlags.js';

export interface AgentSecurityPolicy {
  sensitiveClassifications?: string[];
  allowedSensitiveFields?: string[];
  allowedDataSpaces?: string[];
  allowedAdminCapabilities?: string[];
  publicActions?: string[];
  allowedOutputPaths?: Record<string, string[]>;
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
}

export interface LoadedProjectConfig {
  path?: string;
  config: AgentsecConfig;
  warnings: string[];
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
]);

function expectStringArray(val: unknown, key: string, source: string): string[] {
  if (!Array.isArray(val)) {
    throw usageError(`Invalid config in ${source}: '${key}' must be an array of strings`, 'InvalidConfig');
  }
  return val.map((v) => String(v).trim()).filter(Boolean);
}

function expectBool(val: unknown, key: string, source: string): boolean {
  if (typeof val === 'boolean') return val;
  throw usageError(`Invalid config in ${source}: '${key}' must be a boolean`, 'InvalidConfig');
}

function expectNumber(val: unknown, key: string, source: string): number {
  if (typeof val === 'number' && Number.isFinite(val)) return val;
  if (typeof val === 'string' && val.trim() !== '' && Number.isFinite(Number(val))) {
    return Number(val);
  }
  throw usageError(`Invalid config in ${source}: '${key}' must be a number`, 'InvalidConfig');
}

export function parseAgentsecConfig(
  raw: unknown,
  source = '<config>'
): { config: AgentsecConfig; warnings: string[] } {
  if (raw === null || raw === undefined) return { config: {}, warnings: [] };
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw usageError(`Invalid config in ${source}: root must be a YAML/JSON object`, 'InvalidConfig');
  }
  const obj = raw as Record<string, unknown>;
  const out: AgentsecConfig = {};
  const warnings: string[] = [];

  for (const key of Object.keys(obj)) {
    if (!KNOWN_KEYS.has(key)) {
      warnings.push(`Unknown config key '${key}' in ${source}`);
    }
  }

  const pick = (camel: string, kebab?: string): { key: string; val: unknown } | undefined => {
    if (camel in obj && obj[camel] !== undefined) return { key: camel, val: obj[camel] };
    if (kebab && kebab in obj && obj[kebab] !== undefined) return { key: kebab, val: obj[kebab] };
    return undefined;
  };

  const failOnEntry = pick('failOn', 'fail-on');
  if (failOnEntry) {
    const v = String(failOnEntry.val).toLowerCase() as Severity;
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
    const v = String(providerEntry.val).trim() as ModelProviderKind;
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
  if (minScoreEntry) out.minScore = expectNumber(minScoreEntry.val, minScoreEntry.key, source);

  const maxFailsEntry = pick('maxFails', 'max-fails');
  if (maxFailsEntry) out.maxFails = expectNumber(maxFailsEntry.val, maxFailsEntry.key, source);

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
    const policy: AgentSecurityPolicy = {};
    if (sec.sensitiveClassifications !== undefined) {
      policy.sensitiveClassifications = expectStringArray(
        sec.sensitiveClassifications,
        'agentSecurity.sensitiveClassifications',
        source
      );
    }
    if (sec.allowedSensitiveFields !== undefined) {
      policy.allowedSensitiveFields = expectStringArray(
        sec.allowedSensitiveFields,
        'agentSecurity.allowedSensitiveFields',
        source
      );
    }
    if (sec.allowedDataSpaces !== undefined) {
      policy.allowedDataSpaces = expectStringArray(
        sec.allowedDataSpaces,
        'agentSecurity.allowedDataSpaces',
        source
      );
    }
    if (sec.allowedAdminCapabilities !== undefined) {
      policy.allowedAdminCapabilities = expectStringArray(
        sec.allowedAdminCapabilities,
        'agentSecurity.allowedAdminCapabilities',
        source
      );
    }
    if (sec.publicActions !== undefined) {
      policy.publicActions = expectStringArray(
        sec.publicActions,
        'agentSecurity.publicActions',
        source
      );
    }
    if (sec.allowedOutputPaths !== undefined) {
      if (
        !sec.allowedOutputPaths ||
        typeof sec.allowedOutputPaths !== 'object' ||
        Array.isArray(sec.allowedOutputPaths)
      ) {
        throw usageError(
          `Invalid config in ${source}: 'agentSecurity.allowedOutputPaths' must be a map of actionName -> string[]`,
          'InvalidConfig'
        );
      }
      const outMap: Record<string, string[]> = {};
      for (const [act, paths] of Object.entries(sec.allowedOutputPaths as Record<string, unknown>)) {
        outMap[act] = expectStringArray(paths, `agentSecurity.allowedOutputPaths.${act}`, source);
      }
      policy.allowedOutputPaths = outMap;
    }
    out.agentSecurity = policy;
  }

  return { config: out, warnings };
}

export function loadProjectConfig(
  projectDir: string,
  explicitPath?: string
): LoadedProjectConfig {
  const targetPath = explicitPath
    ? path.resolve(explicitPath)
    : CONFIG_FILENAMES.map((f) => path.join(projectDir, f)).find((p) => fs.existsSync(p));

  if (!targetPath || !fs.existsSync(targetPath)) {
    return { config: {}, warnings: [] };
  }

  const content = fs.readFileSync(targetPath, 'utf8');
  let raw: unknown;
  try {
    raw = targetPath.endsWith('.json') ? JSON.parse(content) : yaml.load(content);
  } catch (err) {
    throw usageError(
      `Failed to parse config file '${targetPath}': ${err instanceof Error ? err.message : String(err)}`,
      'InvalidConfig'
    );
  }
  const { config, warnings } = parseAgentsecConfig(raw, targetPath);
  return { path: targetPath, config, warnings };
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
  // A plain directory or file path without globs matches that exact path OR anything underneath it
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
