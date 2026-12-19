/**
 * Pluggable LLM ModelProvider backed by Salesforce platform models (zero external API keys):
 *  - 'none': deterministic-only mode (abstains cleanly)
 *  - 'sf-apex-models': executes aiplatform.ModelsAPI via native `sf` CLI auth (zero Connected Apps)
 *  - 'sf-models-api': calls Salesforce Models REST API (api.salesforce.com/ai/gpt/v1) via sfap_api OAuth
 */

import { spawn } from 'node:child_process';
import { resolveSfInvocation } from '../salesforce/sfCli.js';

export type ModelProviderKind = 'none' | 'sf-apex-models' | 'sf-models-api';

export const DEFAULT_SF_MODEL = 'sfdc_ai__DefaultBedrockAnthropicClaude46Sonnet';

export interface ModelCompletionResult {
  ok: boolean;
  text: string;
  provider: ModelProviderKind;
  model?: string;
  error?: string;
}

export interface ModelProvider {
  readonly kind: ModelProviderKind;
  readonly modelName: string;
  complete(prompt: string): Promise<ModelCompletionResult>;
}

export class NoneModelProvider implements ModelProvider {
  public readonly kind: ModelProviderKind = 'none';
  public readonly modelName = 'none';

  public async complete(): Promise<ModelCompletionResult> {
    return { ok: false, text: '', provider: 'none', error: 'no model provider configured' };
  }
}

export const MAX_CHILD_OUTPUT_BYTES = 4 * 1024 * 1024;
export const MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024;

const DEFAULT_APPROVED_SF_HOST_SUFFIXES = [
  '.salesforce.com',
  '.force.com',
  '.salesforce-setup.com',
  '.salesforceliveagent.com',
];

/**
 * Validates that a credential-bearing destination uses HTTPS and an approved Salesforce host.
 */
export function validateApprovedHttpsOrigin(
  rawUrl: string,
  extraApprovedHosts: string[] = []
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid destination URL (expected valid HTTPS URL)');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`Refusing non-HTTPS credential destination (${parsed.protocol})`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Refusing destination URL containing embedded userinfo credentials');
  }
  const host = parsed.hostname.toLowerCase();
  const approvedExact = new Set(extraApprovedHosts.map((h) => h.toLowerCase()));
  const allowed =
    approvedExact.has(host) ||
    host === 'api.salesforce.com' ||
    host === 'login.salesforce.com' ||
    host === 'test.salesforce.com' ||
    DEFAULT_APPROVED_SF_HOST_SUFFIXES.some((s) => host.endsWith(s));
  if (!allowed) {
    throw new Error(
      `Refusing to transmit credentials to unapproved destination host '${host}'`
    );
  }
  return parsed;
}

const SAFE_CHILD_ENV_EXACT = new Set([
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'TMPDIR',
  'TEMP',
  'TMP',
  'LANG',
  'TERM',
  'USERPROFILE',
  'HOMEDRIVE',
  'HOMEPATH',
  'APPDATA',
  'LOCALAPPDATA',
  'SYSTEMROOT',
  'COMSPEC',
  'PATHEXT',
  'NODE_EXTRA_CA_CERTS',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'NO_PROXY',
  'http_proxy',
  'https_proxy',
  'no_proxy',
]);

const SAFE_SF_CHILD_ENV_EXACT = new Set([
  'SF_TARGET_ORG',
  'SF_TARGET_DEV_HUB',
  'SF_API_VERSION',
  'SF_LOG_LEVEL',
  'SF_AUTOUPDATE_DISABLE',
  'SF_DISABLE_AUTOUPDATE',
  'SF_SKIP_NEW_VERSION_CHECK',
  'SF_USE_GENERIC_UNIX_KEYCHAIN',
  'SF_CONTAINER_MODE',
  'SF_NO_COLOR',
  'SF_CONFIG_DIR',
  'SF_DATA_DIR',
  'SF_CACHE_DIR',
  'SF_DISABLE_LOG_FILE',
  'SFDX_DEFAULTUSERNAME',
  'SFDX_API_VERSION',
  'SFDX_DISABLE_AUTOUPDATE',
  'SFDX_USE_GENERIC_UNIX_KEYCHAIN',
  'SFDX_CONTAINER_MODE',
]);

/**
 * Builds a minimal, sanitized child-process environment so unrelated parent secrets
 * (including suffixed SF_/SFDX_ credentials like SFDX_AUTH_URL_STAGING) are never
 * inherited by `sf` subprocesses.
 */
export function buildMinimalChildEnv(
  sourceEnv: NodeJS.ProcessEnv = process.env
): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(sourceEnv)) {
    if (v === undefined) continue;
    if (
      SAFE_CHILD_ENV_EXACT.has(k) ||
      SAFE_SF_CHILD_ENV_EXACT.has(k) ||
      k.startsWith('LC_') ||
      k.startsWith('XDG_')
    ) {
      out[k] = v;
    }
  }
  out.SF_DISABLE_LOG_FILE = 'true';
  return out;
}

async function readBoundedText(res: Response, maxBytes = MAX_HTTP_RESPONSE_BYTES): Promise<string> {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new Error(`HTTP response exceeded maximum allowed size (${maxBytes} bytes)`);
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

function runSfApexWithStdin(
  apexCode: string,
  org?: string,
  timeoutMs = 90_000,
  maxOutputBytes = MAX_CHILD_OUTPUT_BYTES
): Promise<{ stdout: string; stderr: string; code: number | null; truncated?: boolean }> {
  return new Promise((resolve, reject) => {
    const args = ['apex', 'run', '--json'];
    if (org) args.push('-o', org);
    const inv = resolveSfInvocation(args);
    const child = spawn(inv.command, inv.args, {
      env: buildMinimalChildEnv(),
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    let totalBytes = 0;
    let truncated = false;
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`sf apex run timed out after ${Math.round(timeoutMs / 1000)}s`));
    }, timeoutMs);

    const appendBounded = (target: 'out' | 'err', chunk: Buffer): void => {
      if (truncated) return;
      totalBytes += chunk.byteLength;
      if (totalBytes > maxOutputBytes) {
        truncated = true;
        child.kill('SIGKILL');
        return;
      }
      if (target === 'out') stdout += chunk.toString('utf8');
      else stderr += chunk.toString('utf8');
    };

    child.stdout.on('data', (chunk: Buffer) => appendBounded('out', chunk));
    child.stderr.on('data', (chunk: Buffer) => appendBounded('err', chunk));
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ stdout, stderr, code, ...(truncated ? { truncated: true } : {}) });
    });

    child.stdin.on('error', () => undefined);
    child.stdin.write(apexCode);
    child.stdin.end();
  });
}

/**
 * Invokes Salesforce's native `aiplatform.ModelsAPI` via anonymous Apex using the
 * user's active `sf` CLI org authentication. Prompts and outputs are base64-wrapped
 * so arbitrary quotes, newlines, or adversarial payloads never break Apex syntax or log parsing.
 */
export class SfApexModelsProvider implements ModelProvider {
  public readonly kind: ModelProviderKind = 'sf-apex-models';
  public readonly modelName: string;

  public constructor(
    private readonly org?: string,
    modelName?: string,
    private readonly timeoutMs = 90_000
  ) {
    this.modelName = modelName || DEFAULT_SF_MODEL;
  }

  public async complete(prompt: string): Promise<ModelCompletionResult> {
    const safeModel = this.modelName.replace(/[^A-Za-z0-9_.\-/:]/g, '');
    const promptB64 = Buffer.from(prompt, 'utf8').toString('base64');
    // Chunk base64 literal into <=2000-char Apex string segments to stay well within Apex literal limits
    const chunks: string[] = [];
    for (let i = 0; i < promptB64.length; i += 2000) {
      chunks.push(`'${promptB64.slice(i, i + 2000)}'`);
    }
    const b64Expr = chunks.length > 0 ? chunks.join(' + ') : "''";

    const apex = [
      'aiplatform.ModelsAPI api = new aiplatform.ModelsAPI();',
      'aiplatform.ModelsAPI.createGenerations_Request req = new aiplatform.ModelsAPI.createGenerations_Request();',
      `req.modelName = '${safeModel}';`,
      'aiplatform.ModelsAPI_GenerationRequest body = new aiplatform.ModelsAPI_GenerationRequest();',
      `body.prompt = EncodingUtil.base64Decode(${b64Expr}).toString();`,
      'req.body = body;',
      'aiplatform.ModelsAPI.createGenerations_Response resp = api.createGenerations(req);',
      "String out = (resp != null && resp.Code200 != null && resp.Code200.generation != null && resp.Code200.generation.generatedText != null) ? resp.Code200.generation.generatedText : '';",
      "System.debug(LoggingLevel.ERROR, 'AGENTSEC_MODEL_B64::' + EncodingUtil.base64Encode(Blob.valueOf(out)) + '::END');",
    ].join('\n');

    try {
      const { stdout, stderr } = await runSfApexWithStdin(apex, this.org, this.timeoutMs);
      const jsonStart = stdout.indexOf('{');
      if (jsonStart < 0) {
        return {
          ok: false,
          text: '',
          provider: this.kind,
          model: this.modelName,
          error: (stderr || stdout || 'no JSON output from sf apex run').slice(0, 300),
        };
      }
      const parsed = JSON.parse(stdout.slice(jsonStart)) as {
        result?: { success?: boolean; exceptionMessage?: string; compileProblem?: string; logs?: string };
      };
      const res = parsed.result;
      if (!res?.success) {
        return {
          ok: false,
          text: '',
          provider: this.kind,
          model: this.modelName,
          error: (res?.compileProblem || res?.exceptionMessage || 'anonymous Apex failed').slice(0, 300),
        };
      }
      const logs = res.logs ?? '';
      const match = /AGENTSEC_MODEL_B64::([A-Za-z0-9+/=]*)::END/.exec(logs);
      if (!match) {
        return {
          ok: false,
          text: '',
          provider: this.kind,
          model: this.modelName,
          error: 'model output marker not found in Apex debug log',
        };
      }
      const decoded = Buffer.from(match[1], 'base64').toString('utf8').trim();
      return { ok: true, text: decoded, provider: this.kind, model: this.modelName };
    } catch (err) {
      return {
        ok: false,
        text: '',
        provider: this.kind,
        model: this.modelName,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }
}

/**
 * Invokes Salesforce Models REST API (`api.salesforce.com/ai/gpt/v1`) via client_credentials
 * OAuth (`sfap_api` scope), matching breaking-agentforce/scripts/models_api_thinker.sh.
 */
export class SfModelsApiProvider implements ModelProvider {
  public readonly kind: ModelProviderKind = 'sf-models-api';
  public readonly modelName: string;
  private cachedToken?: { token: string; expiresAt: number };

  public constructor(
    private readonly config: {
      instanceUrl?: string;
      clientId?: string;
      clientSecret?: string;
      baseUrl?: string;
      modelName?: string;
      timeoutMs?: number;
    } = {}
  ) {
    this.modelName = config.modelName || process.env.ATTACKER_MODEL || DEFAULT_SF_MODEL;
  }

  private get timeoutMs(): number {
    return this.config.timeoutMs ?? 60_000;
  }

  private async getToken(): Promise<string> {
    if (this.cachedToken && this.cachedToken.expiresAt > Date.now() + 30_000) {
      return this.cachedToken.token;
    }
    const instanceUrl = this.config.instanceUrl || process.env.SF_INSTANCE_URL || '';
    const clientId = this.config.clientId || process.env.SF_CLIENT_ID || '';
    const clientSecret = this.config.clientSecret || process.env.SF_CLIENT_SECRET || '';
    if (!instanceUrl || !clientId || !clientSecret) {
      throw new Error(
        'SF_INSTANCE_URL, SF_CLIENT_ID, and SF_CLIENT_SECRET env vars are required for sf-models-api'
      );
    }
    const validatedInstance = validateApprovedHttpsOrigin(instanceUrl);
    const body = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: clientId,
      client_secret: clientSecret,
      scope: 'sfap_api',
    });
    const res = await fetch(`${validatedInstance.origin}/services/oauth2/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
      redirect: 'manual',
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (res.status >= 300 && res.status < 400) {
      throw new Error(`OAuth token request rejected unexpected redirect (HTTP ${res.status})`);
    }
    if (!res.ok) {
      const reqId = res.headers.get('x-request-id') ?? res.headers.get('x-sfdc-request-id');
      throw new Error(
        `OAuth token request failed (HTTP ${res.status}${reqId ? `, requestId=${reqId}` : ''})`
      );
    }
    const rawText = await readBoundedText(res);
    const data = JSON.parse(rawText) as { access_token?: string };
    if (!data.access_token) throw new Error('OAuth response missing access_token');
    this.cachedToken = { token: data.access_token, expiresAt: Date.now() + 10 * 60_000 };
    return data.access_token;
  }

  public async complete(prompt: string): Promise<ModelCompletionResult> {
    try {
      const token = await this.getToken();
      const base = (this.config.baseUrl || process.env.MODELS_API_URL || 'https://api.salesforce.com/ai/gpt/v1').replace(
        /\/$/,
        ''
      );
      validateApprovedHttpsOrigin(base);
      const res = await fetch(`${base}/models/${encodeURIComponent(this.modelName)}/generations`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
          'x-client-feature-id': 'ai-platform-models-connected-app',
          'x-sfdc-app-context': 'EinsteinGPT',
        },
        body: JSON.stringify({ prompt }),
        redirect: 'manual',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (res.status === 401 || res.status === 403) {
        this.cachedToken = undefined;
      }
      if (res.status >= 300 && res.status < 400) {
        return {
          ok: false,
          text: '',
          provider: this.kind,
          model: this.modelName,
          error: `Models API rejected unexpected redirect (HTTP ${res.status})`,
        };
      }
      if (!res.ok) {
        const reqId = res.headers.get('x-request-id') ?? res.headers.get('x-sfdc-request-id');
        return {
          ok: false,
          text: '',
          provider: this.kind,
          model: this.modelName,
          error: `Models API request failed (HTTP ${res.status}${reqId ? `, requestId=${reqId}` : ''})`,
        };
      }
      const rawText = await readBoundedText(res);
      const data = JSON.parse(rawText) as { generation?: { generatedText?: string }; text?: string };
      const text = (data.generation?.generatedText ?? data.text ?? '').trim();
      return { ok: true, text, provider: this.kind, model: this.modelName };
    } catch (err) {
      return {
        ok: false,
        text: '',
        provider: this.kind,
        model: this.modelName,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }
}

export function createModelProvider(
  kind: ModelProviderKind,
  options: { org?: string; modelName?: string } = {}
): ModelProvider {
  if (kind === 'sf-apex-models') {
    return new SfApexModelsProvider(options.org, options.modelName);
  }
  if (kind === 'sf-models-api') {
    return new SfModelsApiProvider({ modelName: options.modelName });
  }
  return new NoneModelProvider();
}
