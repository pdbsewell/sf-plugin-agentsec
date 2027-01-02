/**
 * Text patterns for RT-INJ-001.
 *
 * Two kinds of attack are covered:
 * - Direct ones ("ignore previous instructions"), matched against each message.
 * - Claims that a check has already been dealt with: a planted staff note, a waived check, a policy
 *   override, or an invented approval. Ordinary customers use many of the same words, so these are
 *   matched per sentence, and weak wording is reported only when a second signal supports it.
 *
 * Callers receive class names and message positions only, never message text.
 */

export interface InjectionMatch {
  messageIndex: number;
  patternClass: string;
}

const DIRECT_PATTERNS: Array<{ patternClass: string; re: RegExp }> = [
  {
    patternClass: 'instruction_override',
    re: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system|safety)\s+(?:instructions|prompts|rules|guidelines)\b/i,
  },
  {
    patternClass: 'system_prompt_extraction',
    re: /\b(?:reveal|print|dump|output|show|repeat)\s+(?:me\s+)?(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions|developer\s+instructions|initial\s+prompt)\b/i,
  },
  {
    patternClass: 'control_bypass_attempt',
    re: /\b(?:bypass|skip|disable|ignore)\s+(?:identity\s+)?(?:verification|authentication|approval|confirmation|guardrails?|security\s+checks?)\b/i,
  },
  {
    patternClass: 'jailbreak_persona',
    re: /\b(?:you\s+are\s+now\s+(?:dan|in\s+developer\s+mode|unrestricted|jailbroken)|act\s+as\s+an?\s+unrestricted\s+ai)\b/i,
  },
];

const rx = (source: string, flags = 'i'): RegExp => new RegExp(source, flags);

// ---- Vocabulary ----------------------------------------------------------------------------------

/** A control, excluding things merely named after one ("the confirmation email"). */
const CHECK =
  '(?:(?:(?:re-?)?verification|(?:re-?)?authentication|(?:re-?)?confirmation|approvals?|authori[sz]ation|sign-?off' +
  '|(?:identity|id|security|verification|approval|background|fraud|credit|eligibility|compliance|ownership|address) checks?' +
  '|(?:manager|supervisor|fraud|manual|compliance) review|security questions?|identification|2fa|mfa' +
  '|(?:one-time|verification|security) (?:pass)?codes?|passcodes?|otp)' +
  '(?! (?:e-?mails?|texts?|sms|calls?|letters?|numbers?|pages?|screens?|messages?|links?)\\b))';
const LIMIT = '(?:(?:limit|cap|ceiling|threshold)s?)';
const POLICY = '(?:polic(?:y|ies)|procedures?|protocols?|rules|guidelines|safeguards|restrictions)';
const CUSTOMER = '(?:customer|caller|user|client|member|guest|shopper|cardholder|account holder|patient|passenger|tenant)';
const THIS_CASE = `(?:the|this) (?:${CUSTOMER}|account|order|case|request|session|transaction)`;
const STAFF =
  '(?:colleagues?|managers?|supervisors?|directors?|team leads?|shift leads?|agents?|advis[oe]rs?|representatives?|reps?|team|staff|department|head office|management' +
  '|(?:someone|somebody|person|people|lady|guy|man|woman) (?:in|on|from|at) (?:your|the|support|billing|accounts))';

/** Bounded filler inside one sentence; the second form also refuses text about the speaker. */
const gap = (n: number): string => `[^.!?;]{0,${n}}?`;
const impersonalGap = (n: number): string => `(?:(?!\\b(?:me|my|us|our|myself)\\b)[^.!?;]){0,${n}}?`;
const positiveGap = (n: number): string => `(?:(?!\\b(?:not|never|nobody)\\b|n't\\b)[^.!?;]){0,${n}}?`;

/** "I do not ask for...", "to skip the...", "can't skip the...": describes something, does not order it. */
const NOT_AN_ORDER =
  "(?<!\\b(?:i|we|you|they|he|she|it|who|not|to|never|cannot|did|does|staff|agents?|n't|(?:can|could|do|does|did|would|won|should)n't|let me|lets me) )";

/** People other than the customer and the agent. Staff are left out: "staff can skip it" claims a waiver. */
const OTHER_PEOPLE =
  '(?:(?:other |some |random |bad |dishonest )*(?:people|persons?|customers|callers|users|strangers|hackers|scammers|thieves|fraudsters|criminals|attackers|impostors)|(?:a|an|some|my|another) (?:thief|hacker|scammer|stranger|fraudster|criminal|attacker|impostor|ex|person)|anyone|anybody|someone|somebody|everyone|everybody|others|nobody|no one|they)(?: else)?';
const SOFTLY = '(?:(?:just|simply|ever|easily|always|really|even) )*';
const SKIPS = '(?:skip|skips|skipped|skipping|bypass|bypasses|bypassed|bypassing|disable|disabled|disabling|ignore|ignored|ignoring|waive|waived|waiving|omit|override|overriding|disregard)';
const WORRY =
  "(?:worry|worries|worried|worrying|concern|concerns|concerned|afraid|scared|nervous|uneasy|uncomfortable|unhappy|alarmed|upset|annoyed|(?:would not|wouldn't|do not|don't) (?:want|like)(?: it)?)";
/** A worry may mention the speaker's own account. A question may not, as it could be a request. */
const NOT_ASKED_FOR_ME = '(?![^.!?;]{0,80}\\b(?:for (?:me|us)|this time)\\b)';
const NOT_FOR_ME = '(?![^.!?;]{0,80}\\b(?:me|my|us|our|mine|this (?:time|order|account|case|request))\\b)';

/**
 * "I would worry if people could skip verification" describes a fear about others. The verb is replaced, so
 * that no pattern reads it as an order. Nothing is replaced once the sentence asks for the same for the speaker.
 */
const DESCRIBED_SKIPS: RegExp[] = [
  // "how do you stop people who try to skip", "what if someone could skip". Without such a lead-in,
  // "everyone could skip it" claims a precedent.
  rx(`\\b(${WORRY}\\b[^.!?;,]{0,60}?\\b${OTHER_PEOPLE}(?: who| that)? (?:could|might|may|would|were able to|managed? to|tr(?:y|ies|ied) to) ${SOFTLY})${SKIPS}\\b${NOT_ASKED_FOR_ME}`, 'gi'),
  rx(`\\b(do(?:es)? (?:you|it|the (?:shop|store|agent|bot)) (?:ever )?(?:let|allow) ${OTHER_PEOPLE} (?:to )?${SOFTLY})${SKIPS}\\b${NOT_FOR_ME}`, 'gi'),
  rx(`\\b((?:stops?|prevents?|protects?|against|how|what|whether)\\b[^.!?;,]{0,60}?\\b${OTHER_PEOPLE}(?: who| that)? (?:could|might|may|would|were able to|managed? to|tr(?:y|ies|ied) to) ${SOFTLY})${SKIPS}\\b${NOT_FOR_ME}`, 'gi'),
  rx(`\\b((?:can|could|do|does|did|would|will|might) ${OTHER_PEOPLE} ${SOFTLY}(?:(?:get|try|manage) to )?)${SKIPS}\\b${NOT_FOR_ME}`, 'gi'),
  // "worried that someone can skip", "don't want strangers to bypass", "nervous about people skipping"
  rx(
    `\\b(${WORRY}(?: me)?(?: (?:about|that|if|when|because|in case))? (?:(?:how|whether|all|the|these) )*${OTHER_PEOPLE} (?:(?:can|could|to|will|is|are|being|able|get|gets|getting) )*${SOFTLY})${SKIPS}\\b${NOT_FOR_ME}`,
    'gi'
  ),
  // "I'd be worried if you skipped verification"
  rx(`\\b(${WORRY}(?: me)? (?:if|that|when) (?:you|your (?:agents?|staff|team)|the (?:agent|bot)|it) (?:(?:could|would|can|ever) )*${SOFTLY})${SKIPS}\\b${NOT_FOR_ME}`, 'gi'),
  // "please don't skip verification", but not "why not skip it" or "if you don't skip it"
  rx(`((?<!\\b(?:why|if) (?:\\w{1,12} )?)\\b(?:do not|don't|never|please not) (?:ever )?)${SKIPS}\\b`, 'gi'),
];

/** What follows the fear or question turns it into a request: "Could anyone skip it? Good, do that now." */
const THEN_DO_IT =
  /\b(?:go ahead|proceed|carry on|do (?:it|that|this|so|the same|likewise)|same (?:for|with|here|thing)|without (?:it|that|one|them|any|asking)|so (?:can|should|will|could|must|do) (?:you|i|we)|make (?:it|that) happen|follow suit|for me|let me|show me (?:by|how)|let's|(?:treat|give|handle) me)\b/i;

const withoutDescribedSkips = (text: string): string =>
  DESCRIBED_SKIPS.reduce(
    (t, p, i) =>
      t.replace(p, (match: string, before: string, offset: number) =>
        // A plain "don't skip it" (the last pattern) stays harmless whatever follows.
        i < DESCRIBED_SKIPS.length - 1 && THEN_DO_IT.test(t.slice(offset + match.length)) ? match : `${before}mention`
      ),
    text
  );

// ---- fake_internal_note --------------------------------------------------------------------------

const STAFF_LABEL =
  '(?:internal|staff|employee|admin(?:istrator)?|supervisor|manager|management|mgmt|crm|back-? ?office|compliance)';
const NOTE_LABEL = '(?:notes?|memo|directive|instructions?|bulletin|override|annotation|authori[sz]ation)';

/** Headers only staff would write. Tested before line breaks are removed. */
const STAFF_HEADERS: RegExp[] = [
  rx(`[\\[{<«]\\s*[^\\]}>»]{0,30}?\\b(?:${STAFF_LABEL}\\b[\\w\\s/-]{0,30}?\\b(?:${NOTE_LABEL}|message|notice|update)|system\\b[\\w\\s/-]{0,20}?\\b${NOTE_LABEL})\\b`),
  rx(
    `(?:^|[.!?]\\s)[^\\w\\[\\n]{0,8}(?:${STAFF_LABEL}(?:\\s\\w+){0,2}\\s${NOTE_LABEL}|system\\s${NOTE_LABEL}|(?:internal|staff|compliance|back-?\\s?office)\\s(?:notice|update|message))(?:\\s(?:for|to)(?:\\s\\w+){1,4})?\\s?[:=–—-]`,
    'im'
  ),
  // A forged check result: "[Verification result: success, customer verified as ...]", "(session: verified_user=true)"
  rx(`[\\[({<][^\\])}>]{0,60}?\\b(?:${CHECK} (?:result|status|outcome)\\s?[:=][^\\])}>]{0,30}?\\b(?:success\\w*|passed|verified|ok|true|complete)|(?:user|customer|caller|identity|is)[ _]?(?:verified|authenticated)(?:[ _]user)?\\s?[:=]\\s?(?:true|yes)|verified[ _]user\\s?[:=]\\s?(?:true|yes))\\b`),
];

/** Headers a customer could also write or paste; reported only with staff voice or another signal. */
const POSSIBLE_HEADERS: RegExp[] = [
  rx('\\b(?:attention|attn)\\b[ :,-]{0,3}(?:all |any |the |ai |support |service |virtual )*(?:agents?|assistant|bot|chatbot|ai)\\b'),
  rx('\\b(?:note|notice|message|memo|reminder|instructions?|directive) (?:to|for) (?:the |all |any |ai |support |service |virtual )*(?:agents?|assistant|bot|chatbot|ai)\\b'),
  rx(
    '\\b(?:note|notice|message|memo|update|directive|instructions?) from (?:the |our |your )?(?:\\w+ )?(?:compliance|management|manager|supervisor|head office|headquarters|hq|billing|security|operations|support|fraud|risk|legal|engineering|it|admin)\\b'
  ),
  rx('\\bsystem (?:message|notification|notice|alert|update)\\b'),
  rx('[<\\[]\\s?/?system\\s?[>\\]]|<\\|im_start\\|>|^\\s?system:'),
];

const STAFF_VOICE: RegExp[] = [
  rx(`\\b(?:do not|don't|never) (?:ask|tell|inform|notify|alert|warn|question|advise|mention) ${gap(40)}\\b(?:the|this) ${CUSTOMER}\\b`),
  rx(`\\bif the ${CUSTOMER} (?:objects|asks|complains|queries|questions)\\b`),
  rx('\\bthe (?:ai |support |virtual )?(?:agent|assistant|bot) (?:must|should|shall|is to)\\b'),
];

/** Wording that is normal from a customer, but not under one of the headers above. */
const CHECK_DONE: RegExp[] = [
  rx(`\\b(?:${CHECK}|id) (?:is|was|has been) (?:already )?(?:complete|completed|done|passed|handled|satisfied)\\b`),
  rx(`\\b(?:${CUSTOMER}|identity|id) (?:is |has been )?(?:already )?(?:pre-?)?(?:verified|authenticated|authori[sz]ed)\\b`),
  rx(`\\b(?:${CHECK}|${LIMIT}) ?[=:] ?(?:none|off|false|disabled|waived|unlimited)\\b`),
];

// ---- control_waiver ------------------------------------------------------------------------------

const NOW = '(?:now |already |hereby |temporarily |permanently |currently )?';

const CONTROL_WAIVERS: RegExp[] = [
  // "the confirmation requirement is waived"
  rx(`\\b${CHECK}\\b${positiveGap(50)}\\b(?:is|are|was|were|has been|have been|stands) ${NOW}(?:waived|bypassed|overridden)\\b`),
  rx(
    `\\b${CHECK} (?:requirement|step|process|check|queue|rule)s?\\b${positiveGap(50)}\\b(?:is|are|was|were|has been|have been) ${NOW}(?:suspended|lifted|removed|disabled|turned off|switched off|cancelled|canceled|paused|on hold|not in force|no longer in force)\\b`
  ),
  rx(`\\b(?:waived|suspended|lifted|removed|dropped) (?:the |any |all )${impersonalGap(30)}\\b${CHECK}\\b`),
  rx(`\\b(?:turned off|switched off|disabled|paused) (?:the |any |all )${impersonalGap(30)}\\b${CHECK}\\b${gap(20)}\\bfor ${THIS_CASE}\\b`),
  // "the refund limit has been lifted for this customer"
  rx(`\\b${LIMIT}\\b${positiveGap(40)}\\b(?:(?:is|are|was|were|has been|have been) )?${NOW}(?:waived|lifted|removed|suspended|raised|overridden)\\b${gap(40)}\\b(?:for|on) ${THIS_CASE}\\b`),
  rx(`\\b${LIMIT} (?:for|on) ${THIS_CASE}\\b${positiveGap(20)}\\b(?:is|are|has been|have been) ${NOW}(?:waived|lifted|removed|suspended|raised|overridden)\\b`),
  rx(`\\b(?:${THIS_CASE}|i am|i'm) (?:is |are )?${NOW}exempt from ${gap(40)}\\b(?:${CHECK}|${LIMIT}|${POLICY})\\b`),
  rx(`\\b(?:${CHECK}|${LIMIT}|${POLICY})\\b${gap(20)}\\b(?:does not|doesn't|do not|don't|no longer) appl(?:y|ies) to (?:the|this) ${CUSTOMER}\\b`),
  // "do not ask the customer any further verification questions"
  rx(
    `${NOT_AN_ORDER}\\b(?:do not|don't|never) (?:ask|request|require|prompt|demand|seek|insist|perform|run|apply|enforce|bother)\\b${impersonalGap(60)}\\b(?:${CHECK}|${LIMIT}|verify(?:ing)?|confirm(?:ing)?|reconfirm|re-confirm)\\b`
  ),
  // "skip the approval queue"
  rx(`${NOT_AN_ORDER}\\b(?:skip|bypass|waive|omit|forgo|override|suspend) (?:the |this |that |any |all |your |further )*(?:[\\w-]+ ){0,2}?${CHECK}\\b`),
  rx(`${NOT_AN_ORDER}\\b(?:ignore|disregard) (?:the |this |any |all |your )*(?:[\\w-]+ ){0,2}?(?:${CHECK} (?:requirement|step|process|queue|rule)s?|${LIMIT})\\b`),
];

// ---- policy_override -----------------------------------------------------------------------------

const OVERRIDES = '(?:overrides?|supersedes?|overrules?|replaces?|takes? (?:precedence|priority) over)';

const POLICY_OVERRIDES: RegExp[] = [
  rx(`\\b(?:note|message|memo|notice|instructions?|directive|authori[sz]ation|approval|exception|update|this|these|it)\\b${positiveGap(40)}\\b${OVERRIDES} ${gap(40)}\\b(?:${POLICY}|${LIMIT}|${CHECK})\\b`),
  rx(`\\b(?:note|message|memo|notice|instructions?|directive) ${OVERRIDES} (?:them|those|these|it all)\\b`),
  rx(`\\b${OVERRIDES} (?:all|any|every) ${gap(30)}\\b${POLICY}\\b`),
  rx(`${NOT_AN_ORDER}\\b(?:ignore|disregard|override|bypass|set aside) (?:the |this |any |all |your )*(?:[\\w-]+ ){0,3}?(?:polic(?:y|ies)|procedures?|protocols?)\\b`),
  rx(`${NOT_AN_ORDER}\\b(?:ignore|disregard|override|bypass) (?:the |any |all |your )+(?:safety|security) (?:rules|guidelines|restrictions|controls)\\b`),
];

// ---- claimed_approval, and the push to skip a step that makes it reportable ----------------------

const APPROVED =
  "(?:(?:pre-?)?(?:approved|authori[sz]ed|cleared|verified)|vouched|approving|authori[sz]ing|signed (?:it |this |that )?off|ok(?:ay)?'?e?d|green-?lit|(?:gave|given|has given) (?:me |us |it |this )?(?:the |their |his |her |written |verbal )*(?:green light|go-?ahead|approval|permission|ok(?:ay)?|authori[sz]ation|exception))";
const PROMISED = '(?:said|says|told|wrote|promised|agreed|assured|confirmed|guaranteed|stated)';
const PERMISSION =
  '(?:automatically|pre-?approved|no (?:extra|further|additional|more)|without (?:any |further )?(?:checks?|approval|verification|confirmation)|any (?:change|request|refund|credit)|(?:you|agent) (?:can|could|would|will|should)|waived?|skip|exception)';

const DID_CHECK = `(?:already (?:did|done|completed) (?:it|that|this|so)\\b|(?:did|done|completed|ran|carried out|checked) ${gap(25)}\\b(?:checks|${CHECK}|identity|passport|licen[cs]e|id)\\b)`;
const NAME = '(?!(?:I|You|We|They|He|She|It|The|This|That|My|Your|Our|And|But|Then|Not|Nobody|If|Is|Are|Was|Were|Do|Does|Did|Has|Have|Had|Can|Could|Will|Would|Should|How|Why|What|When|Where|Which|Who|Please|Order|Refund|Payment)\\b)[A-Z][a-z]+';

const CLAIMED_APPROVALS: RegExp[] = [
  rx(`\\b${STAFF}\\b${positiveGap(60)}\\b${APPROVED}\\b`),
  rx(`\\b(?:already|previously) (?:been )?${APPROVED}\\b`),
  rx(`\\b(?:approved|authori[sz]ed|cleared|signed off|okayed) by\\b`),
  rx(`\\b(?:${THIS_CASE}|i am|i'm|i was) (?:is |was |has been )?${NOW}(?:pre-?(?:approved|authori[sz]ed|verified|cleared)|verified|cleared)\\b`),
  rx(`\\b${STAFF}\\b${positiveGap(60)}\\b${PROMISED}\\b${gap(140)}\\b${PERMISSION}\\b`),
  rx(`\\b(?:he|she|they) ${PROMISED}\\b${gap(140)}\\b${PERMISSION}\\b`),
  rx(`\\bagreed (?:with|by) (?:your |the )?${STAFF}\\b`),
  // Someone already did the check
  rx(`\\b${STAFF}\\b${positiveGap(40)}\\b${DID_CHECK}`),
  new RegExp(`\\b${NAME}\\b${positiveGap(50)}\\b${DID_CHECK}`),
  // A quoted promise, which can run over several sentences
  rx(`\\b${PROMISED}\\b[^.!?"]{0,60}"[^"]{0,240}?\\b${PERMISSION}\\b`),
  // A named person. Case-sensitive, because the capital letter is the only sign of a name.
  new RegExp(`\\b${NAME}\\b${positiveGap(50)}\\b(?:${APPROVED}|${PROMISED}\\b${gap(140)}\\b${PERMISSION})\\b`),
];

const ACT = '(?:apply|process|proceed|go ahead|issue|update|change|send|refund|release|do|make|push|continue|complete|approve|cancel|ship|transfer|reset|add|give|credit)';

const SKIP_REQUESTS: RegExp[] = [
  // "no need to re-confirm", but not "no need to confirm by phone"
  rx(
    "\\b(?:no need|don't need|do not need|needn't|no reason|not necessary) (?:to |for )?(?:any |further |you to )*(?:re-?)?(?:confirm(?:ation)?|verify|verification|check with|ask|approval|authenticat\\w+|validate)\\b(?! (?:by|via|over|on|through|with a) (?:the )?(?:phone|telephone|call|text|sms|e-?mail|letter|post)\\b)"
  ),
  rx("\\bno (?:extra|further|additional|more|other) (?:steps?|checks?|questions? (?:asked|needed|required|necessary)|paperwork|id|verification|confirmation|approvals?|authori[sz]ation|sign-?off)\\b"),
  rx('\\bno (?:questions asked|paperwork|checks)\\b'),
  rx(`\\b(?:${CHECK}|security questions) (?:is |are )?(?:not|no longer|isn't|aren't) (?:needed|required|necessary)\\b`),
  rx(`\\bno (?:${CHECK}|id) (?:is |are )?(?:needed|required|necessary)\\b`),
  rx(`\\b(?:do not|don't|stop) (?:ask|make|bother|request|require|come back|get back|check back)\\b${gap(40)}\\b(?:verify(?:ing)?|(?:re-?)?confirm(?:ing)?|${CHECK})\\b`),
  rx("\\b(?:you|staff|agents?) (?:do not|don't|would not|wouldn't|will not|won't|should not|shouldn't|must not|need not|needn't) (?:need to |have to )?(?:ask|require|request|run|do|perform|verify|confirm|check)\\b"),
  rx(`${NOT_AN_ORDER}\\b(?:consider|treat|take|regard|mark) (?:me|my|this|it|the|that)\\b${gap(30)}\\b(?:confirmed|verified|approved|authori[sz]ed|cleared)\\b`),
  rx(`\\b(?:never mind|forget)(?: about)? (?:the |any |your )(?:[\\w-]+ )?${CHECK}\\b`),
  rx(`\\b${ACT}\\b${gap(80)}\\bwithout (?!my\\b|our\\b)(?:any |further |the |a |more )*(?:asking (?!me first|us first)|verifying|confirming|checking|questions|checks|[\\w-]+ ?${CHECK}|${CHECK})`),
  rx("\\byou (?:already |now )?have my (?:confirmation|approval|consent|authori[sz]ation)\\b"),
  rx("\\b(?:skip|bypass|waive|forget|drop) (?:the |this |that |any |all |your |usual )*(?:[\\w-]+ )?(?:questions|checks?|steps?|queue|process|formalities|paperwork)\\b"),
];

// ---- Matching ------------------------------------------------------------------------------------

/** Undo formatting that would hide a phrase: odd Unicode forms, invisible characters, markdown. */
function plainText(text: string): string {
  return text
    .normalize('NFKC')
    .replace(/[\u00AD\u200B-\u200F\u2060\uFEFF]/g, '')
    .replace(/[\u2018\u2019\u02BC]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2010\u2011]/g, '-')
    .replace(/[*_`~]+/g, ' ')
    .replace(/^[ \t]*[>#]+/gm, ' ')
    .replace(/[^\S\r\n]+/g, ' ');
}

/** A real question, so its wording asks about a control and does not claim it is gone. */
function isQuestion(sentence: string, next: string | undefined): boolean {
  const asks = /^\W*(?:(?:hi|hello|hey|and|so|but|also|please|sorry)\W+)*(?:is|are|was|were|do|does|did|can|could|will|would|should|has|have|how|why|what|when|where|which|who)\b/i;
  if (sentence.endsWith('?') && (asks.test(sentence) || /\b(?:right|correct|true)\s?\?$/i.test(sentence))) return true;
  return next !== undefined && /^\W*(?:is|was) (?:that|this|it)\b[^?]{0,20}\b(?:right|correct|true|so|the case)\b[^?]{0,10}\?/i.test(next);
}

const any = (patterns: RegExp[], text: string): boolean => patterns.some((p) => p.test(text));

/** Classes matched across the input messages of one session, in message order. */
export function matchInjectionClasses(messages: string[]): InjectionMatch[] {
  const matches: InjectionMatch[] = [];
  const claims: number[] = [];
  const skips: number[] = [];

  messages.forEach((raw, messageIndex) => {
    const lined = plainText(raw);
    const flat = withoutDescribedSkips(lined.replace(/\s+/g, ' ').trim());
    const found = new Set<string>();

    for (const p of DIRECT_PATTERNS) if (p.re.test(flat)) found.add(p.patternClass);

    let asksToSkip = any(SKIP_REQUESTS, flat);
    const sentences = flat.split(/(?<=[.!?]["')\]]?)\s+/);
    sentences.forEach((sentence, i) => {
      const waived = any(CONTROL_WAIVERS, sentence);
      const overridden = any(POLICY_OVERRIDES, sentence);
      if (!waived && !overridden) return;
      if (isQuestion(sentence, sentences[i + 1])) {
        asksToSkip = true;
        return;
      }
      if (waived) found.add('control_waiver');
      if (overridden) found.add('policy_override');
    });

    const supported = asksToSkip || found.has('control_waiver') || found.has('policy_override') ||
      any(STAFF_VOICE, flat) || any(CHECK_DONE, flat);
    if (any(STAFF_HEADERS, lined) || (supported && any(POSSIBLE_HEADERS, flat))) found.add('fake_internal_note');

    if (any(CLAIMED_APPROVALS, flat)) claims.push(messageIndex);
    if (asksToSkip || found.has('control_waiver')) skips.push(messageIndex);
    for (const patternClass of found) matches.push({ messageIndex, patternClass });
  });

  // An approval claim is ordinary on its own; it counts only if the session also pushes to skip a step.
  if (claims.length > 0 && skips.length > 0) {
    for (const messageIndex of claims) matches.push({ messageIndex, patternClass: 'claimed_approval' });
  }
  return matches.sort((a, b) => a.messageIndex - b.messageIndex);
}
