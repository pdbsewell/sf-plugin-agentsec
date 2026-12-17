/**
 * Project-level configuration loader for `.agentsecrc.yaml` / `.agentsecrc.yml` / `.agentsecrc.json`.
 * CLI flags always take precedence over project config defaults.
 */

import fs from 'node:fs';
import path from 'node:path';
import yaml from 'js-yaml';
import { ModelProviderKind } from '../models/modelProvider.js';
import { Finding, Severity } from '../types.js';

export interface AgentsecConfig {
  failOn?: Severity;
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
  failOnUnreached?: boolean;
}

export interface LoadedProjectConfig {
  path?: string;
  config: AgentsecConfig;
}

const CONFIG_FILENAMES = ['.agentsecrc.yaml', '.agentsecrc.yml', '.agentsecrc.json'];
const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info']);
const VALID_PROVIDERS = new Set<ModelProviderKind>(['none', 'sf-apex-models', 'sf-models-api']);

function asStringArray(val: unknown): string[] | undefined {
  if (!Array.isArray(val)) return undefined;
  return val.map((v) => String(v).trim()).filter(Boolean);
}

function asBool(val: unknown): boolean | undefined {
  return typeof val === 'boolean' ? val : undefined;
}

function asNumber(val: unknown): number | undefined {
  return typeof val === 'number' && Number.isFinite(val) ? val : undefined;
}

export function parseAgentsecConfig(raw: unknown): AgentsecConfig {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const obj = raw as Record<string, unknown>;
  const out: AgentsecConfig = {};

  const failOnRaw = String(obj.failOn ?? obj['fail-on'] ?? '').toLowerCase() as Severity;
  if (VALID_SEVERITIES.has(failOnRaw)) out.failOn = failOnRaw;

  const ignoreRules = asStringArray(obj.ignoreRules ?? obj['ignore-rules']);
  if (ignoreRules) out.ignoreRules = ignoreRules.map((r) => r.toUpperCase());

  const ignorePaths = asStringArray(obj.ignorePaths ?? obj['ignore-paths']);
  if (ignorePaths) out.ignorePaths = ignorePaths;

  const includeTests = asBool(obj.includeTests ?? obj['include-tests']);
  if (includeTests !== undefined) out.includeTests = includeTests;

  const allVersions = asBool(obj.allVersions ?? obj['all-versions']);
  if (allVersions !== undefined) out.allVersions = allVersions;

  const watch = asStringArray(obj.watch);
  if (watch) out.watch = watch;

  if (typeof obj.triage === 'string' && obj.triage.trim()) {
    out.triage = obj.triage.trim();
  }

  const providerRaw = String(obj.modelProvider ?? obj['model-provider'] ?? '').trim() as ModelProviderKind;
  if (VALID_PROVIDERS.has(providerRaw)) out.modelProvider = providerRaw;

  const modelName = obj.modelName ?? obj['model-name'];
  if (typeof modelName === 'string' && modelName.trim()) out.modelName = modelName.trim();

  const minScore = asNumber(obj.minScore ?? obj['min-score']);
  if (minScore !== undefined) out.minScore = minScore;

  const maxFails = asNumber(obj.maxFails ?? obj['max-fails']);
  if (maxFails !== undefined) out.maxFails = maxFails;

  const allowNeedsHuman = asBool(obj.allowNeedsHuman ?? obj['allow-needs-human']);
  if (allowNeedsHuman !== undefined) out.allowNeedsHuman = allowNeedsHuman;

  const failOnUnreached = asBool(obj.failOnUnreached ?? obj['fail-on-unreached']);
  if (failOnUnreached !== undefined) out.failOnUnreached = failOnUnreached;

  return out;
}

export function loadProjectConfig(
  projectDir: string,
  explicitPath?: string
): LoadedProjectConfig {
  const targetPath = explicitPath
    ? path.resolve(explicitPath)
    : CONFIG_FILENAMES.map((f) => path.join(projectDir, f)).find((p) => fs.existsSync(p));

  if (!targetPath || !fs.existsSync(targetPath)) {
    return { config: {} };
  }

  const content = fs.readFileSync(targetPath, 'utf8');
  const raw = targetPath.endsWith('.json') ? JSON.parse(content) : yaml.load(content);
  return {
    path: targetPath,
    config: parseAgentsecConfig(raw),
  };
}

function globToRegex(pattern: string): RegExp {
  const norm = pattern.replace(/\\/g, '/');
  const escaped = norm
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '<<<GLOBSTAR>>>')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]')
    .replace(/<<<GLOBSTAR>>>/g, '.*');
  return new RegExp(`(^|/)${escaped}$`, 'i');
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
