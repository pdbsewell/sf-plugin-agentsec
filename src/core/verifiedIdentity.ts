/**
 * Works out which agent variables hold an identity that a verification action confirmed,
 * and how strong that check is.
 *
 * `verify_customer(email, pin)` that sets `verified_contact_id = @outputs.contactId` confirms an
 * identity. A lookup, or a validation of something that isn't a person or account, does not.
 */

import { findAction, type ProgramAction, type ProgramActionUse, type ProgramModel } from './agentProgram.js';

export interface VerificationAction {
  /** Topic and name under which the agent calls the action. */
  owner: string;
  name: string;
  definition: ProgramAction;
  use: ProgramActionUse;
  /** Identity variables set from its outputs. */
  identityVariables: string[];
  /** Everything it sets, including flags such as `is_verified`. */
  variables: string[];
  /** Inputs filled from the chat. */
  chatInputs: string[];
  /** False when a stranger who knows public details, such as an email address, could pass it. */
  strong: boolean;
}

export interface VerifiedIdentity {
  actions: VerificationAction[];
  /** Variables that only verification actions set, apart from fixed resets. */
  variables: Set<string>;
}

const VERIFICATION_RE = /verif|authenticat|validat|log_?in|sign_?in/i;
const VERIFIED_OUTPUT_RE = /verified|authenticated/i;
const IDENTITY_WORDS = new Set([
  'customer', 'contact', 'account', 'client', 'member', 'patient', 'user', 'employee',
  'subscriber', 'guest', 'person', 'owner', 'partner', 'email',
]);
const RECORD_WORDS = new Set([
  'order', 'case', 'quote', 'return', 'refund', 'invoice', 'ticket', 'address', 'payment', 'card',
  'booking', 'reservation', 'appointment', 'claim', 'contract', 'product', 'shipment', 'transaction',
]);
const SECRET_WORDS = new Set([
  'pin', 'otp', 'passcode', 'password', 'token', 'secret', 'dob', 'birth', 'birthdate', 'birthday', 'ssn', 'answer',
]);
/** `code` alone or with one of these is a secret. `partnerCode` or `countryCode` is not. */
const CODE_QUALIFIERS = new Set([
  'verification', 'verify', 'access', 'auth', 'authentication', 'security', 'one', 'time', 'sms', 'email', 'login', 'confirmation', 'input', 'user', 'entered',
]);

/** Splits `verifiedContactId`, `verified_contact_id` and `VerifiedContactID` into the same words. */
export function words(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((w) => w.toLowerCase());
}

function namesIdentity(name: string): boolean {
  const parts = words(name);
  return parts.some((w) => IDENTITY_WORDS.has(w)) && !parts.some((w) => RECORD_WORDS.has(w));
}

function isSecretInput(name: string): boolean {
  const parts = words(name);
  if (parts.some((w) => SECRET_WORDS.has(w))) return true;
  return parts.includes('code') && parts.every((w) => w === 'code' || CODE_QUALIFIERS.has(w));
}

export function isLiteral(source: string): boolean {
  return /^(?:"[^"]*"|'[^']*'|-?\d+(?:\.\d+)?|true|false|none|null)$/i.test(source.trim());
}

const topicOf = (where: string): string => (where ?? '').split(':', 1)[0];

/** The action definition a call runs, whatever name the topic gives it. */
export function definitionOf(program: ProgramModel, use: ProgramActionUse): ProgramAction | undefined {
  return findAction(program, use.ref ?? use.action, topicOf(use.where));
}

export function findVerifiedIdentity(
  program: ProgramModel,
  /** Whether the action's code uses this input. Return true when the code can't be read. */
  inputIsUsed: (definition: ProgramAction, input: string) => boolean = () => true
): VerifiedIdentity {
  /** The call whose outputs a `set` statement reads. */
  const callBefore = (where: string, line: number): ProgramActionUse | undefined => {
    const [topic, kind, name] = where.split(':');
    if (kind === 'action') {
      return program.actionUses.find((u) => u.where === topic && u.action === name);
    }
    return program.actionUses.filter((u) => u.where === where && u.line < line).at(-1);
  };

  const byUse = new Map<ProgramActionUse, VerificationAction>();
  const variables = new Set<string>();
  const seen = new Set(program.effects.map((e) => e.var));

  for (const name of seen) {
    const info = program.variables[name];
    if (!info || info.kind !== 'mutable' || info.external) continue;
    const writers: Array<{ use: ProgramActionUse; definition: ProgramAction }> = [];
    let onlyVerified = true;
    for (const effect of program.effects.filter((e) => e.var === name)) {
      const value = effect.value.trim();
      if (isLiteral(value)) continue;
      const output = /^@outputs\.([A-Za-z_]\w*)$/.exec(value)?.[1];
      const use = output ? callBefore(effect.where, effect.line) : undefined;
      const definition = use && definitionOf(program, use);
      const siblings = use
        ? program.effects.filter((e) => e.value.includes('@outputs.') && callBefore(e.where, e.line) === use)
        : [];
      const verifies =
        definition !== undefined &&
        (VERIFICATION_RE.test(`${definition.name} ${definition.target}`) ||
          siblings.some((e) => VERIFIED_OUTPUT_RE.test(e.value)));
      if (use && definition && verifies) writers.push({ use, definition });
      else onlyVerified = false;
    }
    // `@utils.setVariables` with `with name = ...` also writes the variable.
    if (Object.values(program.actions).some((a) => a.type === 'utils.setVariables' && a.with && name in a.with)) {
      onlyVerified = false;
    }
    if (!onlyVerified || writers.length === 0) continue;

    const identity = namesIdentity(name) && info.type.toLowerCase() !== 'boolean';
    if (identity) variables.add(name);
    for (const { use, definition } of writers) {
      let entry = byUse.get(use);
      if (!entry) {
        const chatInputs = Object.keys(use.args).filter((arg) => {
          const source = use.args[arg].trim();
          const variable = /^@variables\.(\w+)$/.exec(source)?.[1];
          return !isLiteral(source) && !(variable && program.variables[variable]?.trusted);
        });
        const trustedInput = Object.values(use.args).some((source) => {
          const variable = /^@variables\.(\w+)$/.exec(source.trim())?.[1];
          const v = variable ? program.variables[variable] : undefined;
          return v?.kind === 'linked' && v.trusted;
        });
        entry = {
          owner: topicOf(use.where),
          name: use.action,
          definition,
          use,
          identityVariables: [],
          variables: [],
          chatInputs,
          strong: trustedInput || chatInputs.some((i) => isSecretInput(i) && inputIsUsed(definition, i)),
        };
        byUse.set(use, entry);
      }
      if (!entry.variables.includes(name)) entry.variables.push(name);
      if (identity && !entry.identityVariables.includes(name)) entry.identityVariables.push(name);
    }
  }
  return { actions: [...byUse.values()], variables };
}
