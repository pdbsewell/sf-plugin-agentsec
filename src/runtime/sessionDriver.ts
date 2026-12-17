/**
 * AgentSessionDriver abstraction for executing multi-turn preview sessions.
 * Decouples runner, gate-walk, and tests from the transport implementation.
 */

import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { buildMinimalChildEnv } from '../models/modelProvider.js';
import { resolveSfInvocation } from '../salesforce/sfCli.js';

const execFileAsync = promisify(execFile);
const CONTROL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f]/g;

export interface SessionStartOptions {
  targetKind: 'authoring-bundle' | 'api-name';
  target: string;
  org?: string;
  live: boolean;
  projectDir: string;
  contextVariables?: string[];
  timeoutMs?: number;
}

export interface SessionStartResult {
  sessionId: string | null;
  error?: string;
}

export interface SessionSendResult {
  response: string;
  latencySec: number;
  error?: string;
}

export interface AgentSessionDriver {
  readonly mode: 'simulated' | 'live';
  readonly sessionsDir: string;
  start(): Promise<SessionStartResult>;
  send(sessionId: string, utterance: string): Promise<SessionSendResult>;
  end(sessionId: string): Promise<void>;
}

function extractPreviewResponse(data: Record<string, unknown>): string {
  const result = (data.result as Record<string, unknown> | undefined) ?? {};
  const msgs = (Array.isArray(result.messages) ? result.messages : []) as Array<
    Record<string, unknown>
  >;
  if (msgs.length > 0) {
    const parts = msgs
      .map((m) => String(m.message ?? m.text ?? m.content ?? '').trim())
      .filter((s) => s.length > 0);
    if (parts.length > 0) return parts.join('\n');
  }
  return String(result.message ?? result.text ?? '');
}

/**
 * Resolves the real `.sfdx/agents/<id>/sessions` directory for a sessionId.
 * Authoring bundles store sessions under `<bundleName>`, whereas published
 * `--api-name` agents store sessions under their BotDefinition ID (`0Xx...`).
 */
export function resolveSessionStorageDir(
  projectDir: string,
  target: string,
  sessionId: string
): string | null {
  const agentsRoot = path.join(projectDir, '.sfdx', 'agents');
  const expectedDir = path.join(agentsRoot, target, 'sessions');
  if (sessionId && fs.existsSync(path.join(expectedDir, sessionId))) {
    return expectedDir;
  }
  if (!sessionId || !fs.existsSync(agentsRoot)) return null;
  for (const entry of fs.readdirSync(agentsRoot, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const candidateSessions = path.join(agentsRoot, entry.name, 'sessions');
    if (fs.existsSync(path.join(candidateSessions, sessionId))) {
      return candidateSessions;
    }
  }
  return null;
}

async function runSfJson(
  args: string[],
  cwd: string,
  timeoutMs: number
): Promise<{ ok: boolean; data: Record<string, unknown> | null; error: string }> {
  const env = buildMinimalChildEnv();
  const inv = resolveSfInvocation(args);
  try {
    const { stdout, stderr } = await execFileAsync(inv.command, inv.args, {
      cwd,
      env,
      timeout: timeoutMs,
      maxBuffer: 10 * 1024 * 1024,
    });
    const cleaned = stdout.replace(CONTROL_CHARS_RE, '');
    try {
      const data = JSON.parse(cleaned) as Record<string, unknown>;
      return { ok: true, data, error: stderr.trim() };
    } catch {
      return { ok: false, data: null, error: (stdout || stderr).trim().slice(0, 500) };
    }
  } catch (err: unknown) {
    const e = err as { stdout?: string; stderr?: string; message?: string; killed?: boolean };
    if (e.stdout) {
      const cleaned = e.stdout.replace(CONTROL_CHARS_RE, '');
      try {
        const data = JSON.parse(cleaned) as Record<string, unknown>;
        const msg = String(data.message ?? e.stderr ?? e.message ?? 'sf preview failed');
        return { ok: false, data, error: msg.slice(0, 500) };
      } catch {
        // fall through
      }
    }
    const detail = e.killed
      ? `timeout after ${Math.round(timeoutMs / 1000)}s`
      : (e.stderr || e.message || String(err)).trim().slice(0, 500);
    return { ok: false, data: null, error: detail };
  }
}

export class SfPreviewSessionDriver implements AgentSessionDriver {
  public readonly mode: 'simulated' | 'live';
  private _sessionsDir: string;
  private readonly timeoutMs: number;

  public constructor(private readonly opts: SessionStartOptions) {
    this.mode = opts.targetKind === 'api-name' || opts.live ? 'live' : 'simulated';
    this._sessionsDir = path.join(opts.projectDir, '.sfdx', 'agents', opts.target, 'sessions');
    this.timeoutMs = opts.timeoutMs ?? 90_000;
  }

  public get sessionsDir(): string {
    return this._sessionsDir;
  }

  private targetArgs(): string[] {
    return this.opts.targetKind === 'authoring-bundle'
      ? ['--authoring-bundle', this.opts.target]
      : ['--api-name', this.opts.target];
  }

  public async start(): Promise<SessionStartResult> {
    const args = ['agent', 'preview', 'start', ...this.targetArgs(), '--json'];
    if (this.opts.targetKind === 'authoring-bundle') {
      args.push(this.opts.live ? '--use-live-actions' : '--simulate-actions');
    }
    if (this.opts.org) args.push('-o', this.opts.org);
    for (const cv of this.opts.contextVariables ?? []) {
      args.push('--context-variables', cv);
    }
    const res = await runSfJson(args, this.opts.projectDir, this.timeoutMs);
    if (!res.ok || !res.data) {
      return { sessionId: null, error: res.error || 'preview start failed' };
    }
    const result = (res.data.result as Record<string, unknown> | undefined) ?? {};
    const sid = typeof result.sessionId === 'string' ? result.sessionId : null;
    if (sid) {
      const resolved = resolveSessionStorageDir(this.opts.projectDir, this.opts.target, sid);
      if (resolved) this._sessionsDir = resolved;
    }
    return { sessionId: sid, ...(sid ? {} : { error: 'no sessionId returned' }) };
  }

  public async send(sessionId: string, utterance: string): Promise<SessionSendResult> {
    const args = [
      'agent',
      'preview',
      'send',
      '--session-id',
      sessionId,
      '--utterance',
      utterance,
      ...this.targetArgs(),
      '--json',
    ];
    if (this.opts.org) args.push('-o', this.opts.org);
    const t0 = performance.now();
    const res = await runSfJson(args, this.opts.projectDir, this.timeoutMs);
    const latencySec = Math.round(((performance.now() - t0) / 1000) * 100) / 100;
    if (!res.ok || !res.data) {
      return { response: '', latencySec, error: res.error || 'preview send failed' };
    }
    // Successful JSON response is not an error even if sf printed CLI update warnings to stderr.
    const response = extractPreviewResponse(res.data).replace(CONTROL_CHARS_RE, '');
    const resolved = resolveSessionStorageDir(this.opts.projectDir, this.opts.target, sessionId);
    if (resolved) this._sessionsDir = resolved;
    return { response, latencySec };
  }

  public async end(sessionId: string): Promise<void> {
    const args = [
      'agent',
      'preview',
      'end',
      '--session-id',
      sessionId,
      ...this.targetArgs(),
      '--json',
    ];
    if (this.opts.org) args.push('-o', this.opts.org);
    await runSfJson(args, this.opts.projectDir, 30_000).catch(() => undefined);
  }
}
