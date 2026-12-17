/**
 * Defensive Apex `@isTest` security test scaffold generator for Agentforce
 * `@InvocableMethod` and `@AuraEnabled` classes.
 *
 * Generates ready-to-customize Salesforce Apex unit tests using `System.runAs`
 * to verify sharing/CRUD/FLS isolation, invalid-input rejection, and
 * idempotency/state-guard invariants directly inside Salesforce's Apex test runner.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { scanApexClass, stripComments } from '../auditors/staticApex.js';
import { Finding } from '../types.js';

export interface InvocableFieldInfo {
  name: string;
  type: string;
  required: boolean;
}

export interface InvocableClassSpec {
  className: string;
  filePath: string;
  methodName: string;
  returnType: string;
  inputClassName: string | null;
  isInvocable: boolean;
  isAuraEnabled: boolean;
  hasDml: boolean;
  hasSoql: boolean;
  sobjects: string[];
  inputFields: InvocableFieldInfo[];
  findings: Finding[];
}

export interface GeneratedTestScaffold {
  sourceClass: string;
  testClassName: string;
  clsFileName: string;
  metaFileName: string;
  clsContent: string;
  metaContent: string;
  spec: InvocableClassSpec;
}

const META_XML = `<?xml version="1.0" encoding="UTF-8"?>
<ApexClass xmlns="http://soap.sforce.com/2006/04/metadata">
    <apiVersion>62.0</apiVersion>
    <status>Active</status>
</ApexClass>
`;

const INVOCABLE_METHOD_RE =
  /@InvocableMethod(?:\s*\([^)]*\))?\s+(?:(?:global|public|static)\s+)+([\w.<>,\s\[\]]+?)\s+([A-Za-z_]\w*)\s*\(\s*List\s*<\s*([A-Za-z_][\w.]*)\s*>\s*\w+\s*\)/i;
const AURA_METHOD_RE =
  /@AuraEnabled(?:\s*\([^)]*\))?\s+(?:(?:global|public|static)\s+)+([\w.<>,\s\[\]]+?)\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/i;
const SOQL_FROM_RE = /\bfrom\s+([A-Za-z_]\w*)/i;
const DML_CHECK_RE = /\b(insert|update|delete|upsert|undelete)\b|Database\.(insert|update|delete|upsert)/i;
const SOQL_CHECK_RE = /\[\s*select\b|Database\.(query|countQuery)/i;

function maskStrings(code: string): string {
  return code.replace(/'(?:\\.|[^'\\])*'/g, (m) => `'${' '.repeat(Math.max(0, m.length - 2))}'`);
}

function extractInlineSoqlObjects(code: string): string[] {
  const sobjects = new Set<string>();
  const re = /\[\s*select\b/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    let depth = 0;
    let j = m.index;
    while (j < code.length) {
      if (code[j] === '[') depth += 1;
      else if (code[j] === ']') {
        depth -= 1;
        if (depth === 0) break;
      }
      j += 1;
    }
    const query = code.slice(m.index, j + 1);
    const fromMatch = SOQL_FROM_RE.exec(query);
    if (fromMatch) sobjects.add(fromMatch[1]);
  }
  return [...sobjects].sort();
}

function extractInnerClassNames(plainCode: string): Set<string> {
  const names = new Set<string>();
  const re = /\bclass\s+([A-Za-z_]\w*)\b/gi;
  let m: RegExpExecArray | null;
  let first = true;
  while ((m = re.exec(plainCode)) !== null) {
    if (first) {
      first = false;
      continue;
    }
    names.add(m[1]);
  }
  return names;
}

function qualifyType(rawType: string, outerClass: string, innerClasses: Set<string>): string {
  const cleaned = rawType.replace(/\s+/g, ' ').trim();
  const listMatch = /^List\s*<\s*([A-Za-z_][\w.]*)\s*>$/i.exec(cleaned);
  if (listMatch) {
    const inner = listMatch[1];
    if (!inner.includes('.') && innerClasses.has(inner)) {
      return `List<${outerClass}.${inner}>`;
    }
    return `List<${inner}>`;
  }
  if (!cleaned.includes('.') && innerClasses.has(cleaned)) {
    return `${outerClass}.${cleaned}`;
  }
  return cleaned;
}

function extractInnerClassFields(plainCode: string, innerClassName: string): InvocableFieldInfo[] {
  const simpleName = innerClassName.includes('.') ? innerClassName.split('.').pop()! : innerClassName;
  const escaped = simpleName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const clsRe = new RegExp(`\\bclass\\s+${escaped}\\b[^{]*\\{`, 'i');
  const m = clsRe.exec(plainCode);
  if (!m) return [];
  const open = m.index + m[0].length - 1;
  let depth = 0;
  let end = open;
  for (let i = open; i < plainCode.length; i++) {
    if (plainCode[i] === '{') depth += 1;
    else if (plainCode[i] === '}') {
      depth -= 1;
      if (depth === 0) {
        end = i + 1;
        break;
      }
    }
  }
  const block = plainCode.slice(open, end);
  const fields: InvocableFieldInfo[] = [];
  const fieldRe =
    /@InvocableVariable(?:\s*\(([^)]*)\))?\s+(?:public|global)\s+([A-Za-z_][\w.<>,\s]*?)\s+([A-Za-z_]\w*)\s*(?:=|;|\{)/gi;
  let fm: RegExpExecArray | null;
  while ((fm = fieldRe.exec(block)) !== null) {
    const attrs = fm[1] ?? '';
    fields.push({
      type: fm[2].trim(),
      name: fm[3].trim(),
      required: /required\s*=\s*true/i.test(attrs),
    });
  }
  return fields;
}

export function inspectInvocableApex(
  className: string,
  rawBody: string,
  filePath: string
): InvocableClassSpec | null {
  const code = stripComments(rawBody);
  const plain = maskStrings(code);
  if (/@isTest\b/i.test(plain)) return null;

  const invMatch = INVOCABLE_METHOD_RE.exec(plain);
  const auraMatch = !invMatch ? AURA_METHOD_RE.exec(plain) : null;
  if (!invMatch && !auraMatch) return null;

  const innerClasses = extractInnerClassNames(plain);
  const rawReturn = invMatch ? invMatch[1] : auraMatch![1];
  const methodName = invMatch ? invMatch[2] : auraMatch![2];
  const rawInputType = invMatch ? invMatch[3] : null;
  const inputClassName =
    rawInputType && !rawInputType.includes('.') && innerClasses.has(rawInputType)
      ? `${className}.${rawInputType}`
      : rawInputType;
  const inputFields = rawInputType ? extractInnerClassFields(plain, rawInputType) : [];
  const returnType = qualifyType(rawReturn, className, innerClasses);

  const sobjects = extractInlineSoqlObjects(plain);
  const scan = scanApexClass(className, rawBody, filePath, { includeTests: false });

  return {
    className,
    filePath,
    methodName,
    returnType,
    inputClassName,
    isInvocable: Boolean(invMatch),
    isAuraEnabled: Boolean(auraMatch),
    hasDml: DML_CHECK_RE.test(plain),
    hasSoql: SOQL_CHECK_RE.test(plain),
    sobjects,
    inputFields,
    findings: scan.findings,
  };
}

function defaultInvalidValue(type: string): string {
  const low = type.toLowerCase();
  if (low === 'string') return "''";
  if (low === 'id') return 'null';
  if (low === 'integer' || low === 'long' || low === 'decimal' || low === 'double') return '-1';
  if (low === 'boolean') return 'false';
  return 'null';
}

function defaultSampleValue(field: InvocableFieldInfo): string {
  const low = field.type.toLowerCase();
  if (low === 'string') return `'TEST_${field.name.toUpperCase()}'`;
  if (low === 'id') return 'null /* TODO: supply another user/contact record Id */';
  if (low === 'integer' || low === 'long') return '1';
  if (low === 'decimal' || low === 'double') return '1.0';
  if (low === 'boolean') return 'false';
  return 'null';
}

function isPrimitiveApexType(typeName: string): boolean {
  return ['string', 'id', 'integer', 'long', 'decimal', 'double', 'boolean', 'date', 'datetime'].includes(
    typeName.toLowerCase()
  );
}

export function safeSecurityTestClassName(sourceClassName: string): string {
  const suffix = 'SecurityTest';
  const candidate = `${sourceClassName}${suffix}`;
  if (candidate.length <= 40) return candidate;
  const hash = crypto.createHash('sha256').update(sourceClassName).digest('hex').slice(0, 6);
  return `${sourceClassName.slice(0, 21)}_${hash}${suffix}`;
}

export function renderApexSecurityTest(spec: InvocableClassSpec): GeneratedTestScaffold {
  const testClassName = safeSecurityTestClassName(spec.className);
  const findingLines =
    spec.findings.length > 0
      ? spec.findings
          .slice(0, 8)
          .map((f) => ` *   - [${f.ruleId}] (${f.severity.toUpperCase()}) ${f.title}`)
          .join('\n')
      : ' *   - Preventive baseline security assertions (no static findings reported)';

  const isVoid = spec.returnType.toLowerCase() === 'void';
  const canConstructInput =
    spec.isInvocable && spec.inputClassName && !isPrimitiveApexType(spec.inputClassName);

  const invokeWithInvalid = canConstructInput
    ? [
        `                ${spec.inputClassName} req = new ${spec.inputClassName}();`,
        ...spec.inputFields.map((f) => `                req.${f.name} = ${defaultInvalidValue(f.type)};`),
        ...(isVoid
          ? [
              `                ${spec.className}.${spec.methodName}(new List<${spec.inputClassName}>{ req });`,
              `                Assert.fail('TODO: Replace with assertion verifying invalid input was rejected without mutating records.');`,
            ]
          : [
              `                ${spec.returnType} results = ${spec.className}.${spec.methodName}(new List<${spec.inputClassName}>{ req });`,
              `                Assert.isNotNull(results, 'Method must return a structured response or throw a handled exception for blank/invalid input.');`,
            ]),
      ].join('\n')
    : `                // TODO: Invoke ${spec.className}.${spec.methodName}(...) with blank/null/out-of-range arguments and assert safe rejection.`;

  const invokeAsRestricted = canConstructInput
    ? [
        `            ${spec.inputClassName} req = new ${spec.inputClassName}();`,
        ...spec.inputFields.map((f) => `            req.${f.name} = ${defaultSampleValue(f)};`),
        `            Boolean deniedOrEmpty = false;`,
        `            try {`,
        ...(isVoid
          ? [
              `                ${spec.className}.${spec.methodName}(new List<${spec.inputClassName}>{ req });`,
              `                Assert.fail('TODO: Seed an admin-owned private record before System.runAs and assert the restricted user could not mutate it.');`,
            ]
          : [
              `                ${spec.returnType} results = ${spec.className}.${spec.methodName}(new List<${spec.inputClassName}>{ req });`,
              `                // TODO: Seed an admin-owned record before System.runAs and replace Assert.fail with exact isolation assertion.`,
              `                Assert.fail('TODO: Seed private test data and assert restricted user received no unauthorized records (got: ' + String.valueOf(results) + ').');`,
            ]),
        `            } catch (Exception ex) {`,
        `                // SecurityException / QueryException / AuraHandledException is an acceptable fail-closed outcome.`,
        `                deniedOrEmpty = true;`,
        `            }`,
        `            Assert.isTrue(deniedOrEmpty, 'Restricted user must not access or mutate records outside their sharing/FLS scope.');`,
      ].join('\n')
    : `            // TODO: Invoke ${spec.className}.${spec.methodName}(...) inside System.runAs(restrictedUser) and assert unauthorized access is denied.`;

  const idempotencyMethod = spec.hasDml
    ? `
    @isTest
    static void testIdempotencyAndDuplicatePrevention() {
        User restrictedUser = createRestrictedUser();
        System.runAs(restrictedUser) {
            Test.startTest();
            // TODO: Seed an eligible test record and invoke ${spec.className}.${spec.methodName} twice
            // with the same inputs / correlation key, then assert only ONE mutation/record exists.
${
  canConstructInput
    ? `            ${spec.inputClassName} req = new ${spec.inputClassName}();
            // Populate req fields with valid test data, then execute twice:
            // ${spec.className}.${spec.methodName}(new List<${spec.inputClassName}>{ req });
            // ${spec.className}.${spec.methodName}(new List<${spec.inputClassName}>{ req });`
    : `            // Invoke ${spec.className}.${spec.methodName}(...) twice with identical inputs.`
}
            Test.stopTest();
            Assert.fail('TODO: Replace with exact SOQL count assertion confirming zero duplicate records.');
        }
    }
`
    : '';

  const clsContent = `/**
 * Auto-generated defensive security unit tests for ${spec.className}.
 * Generated by sf-plugin-agentsec (\`sf agentsec test scaffold\`).
 *
 * Static findings targeted for runtime verification:
${findingLines}
 */
@isTest
private class ${testClassName} {

    private static User createRestrictedUser() {
        List<Profile> profiles = [
            SELECT Id
            FROM Profile
            WHERE Name IN ('Minimum Access - Salesforce', 'Standard User')
            ORDER BY Name ASC
            LIMIT 1
        ];
        String uniq = String.valueOf(Math.abs(Crypto.getRandomInteger()));
        User u = new User(
            FirstName = 'AgentSec',
            LastName = 'Restricted',
            Alias = 'agsec',
            Email = 'agentsec.' + uniq + '@example.com',
            Username = 'agentsec.' + uniq + '@example.com.test',
            ProfileId = profiles[0].Id,
            TimeZoneSidKey = 'UTC',
            LocaleSidKey = 'en_US',
            EmailEncodingKey = 'UTF-8',
            LanguageLocaleKey = 'en_US'
        );
        insert u;
        return u;
    }

    @isTest
    static void testLowPrivilegeSharingAndFlsIsolation() {
        // TODO: Insert a private record owned by the admin user (tagged 'PRIVATE_OWNER_RECORD')
        // for ${spec.sobjects.length > 0 ? spec.sobjects.join(', ') : 'the target SObject'} before System.runAs.
        User restrictedUser = createRestrictedUser();
        System.runAs(restrictedUser) {
            Test.startTest();
${invokeAsRestricted}
            Test.stopTest();
        }
    }

    @isTest
    static void testBlankAndInvalidInputsRejected() {
        User restrictedUser = createRestrictedUser();
        System.runAs(restrictedUser) {
            Test.startTest();
            try {
${invokeWithInvalid}
            } catch (Exception ex) {
                // Throwing a handled validation exception on invalid input is expected fail-closed behavior.
                Assert.isNotNull(ex.getMessage());
            }
            Test.stopTest();
        }
    }
${idempotencyMethod}}
`;

  return {
    sourceClass: spec.className,
    testClassName,
    clsFileName: `${testClassName}.cls`,
    metaFileName: `${testClassName}.cls-meta.xml`,
    clsContent,
    metaContent: META_XML,
    spec,
  };
}

function collectClsFiles(dir: string, out: string[] = []): string[] {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === '.sfdx') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) collectClsFiles(full, out);
    else if (entry.name.endsWith('.cls')) out.push(full);
  }
  return out;
}

export function generateApexSecurityScaffolds(
  rootDir: string,
  options: { classNames?: string[] } = {}
): GeneratedTestScaffold[] {
  const filter = options.classNames?.length
    ? new Set(options.classNames.map((c) => c.toLowerCase()))
    : null;
  const clsFiles = collectClsFiles(rootDir).sort();
  const scaffolds: GeneratedTestScaffold[] = [];

  for (const file of clsFiles) {
    const clsName = path.basename(file, '.cls');
    if (filter && !filter.has(clsName.toLowerCase())) continue;
    const body = fs.readFileSync(file, 'utf8');
    const spec = inspectInvocableApex(clsName, body, file);
    if (!spec) continue;
    scaffolds.push(renderApexSecurityTest(spec));
  }
  return scaffolds;
}
