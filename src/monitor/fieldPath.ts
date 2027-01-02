/**
 * Field paths for reports, without customer values.
 *
 * Some actions return objects keyed by a record ID, an order number, a name or an email, so a path can hold
 * customer data. A name such as Marcus_Ellery looks just like a field name, so characters can't tell them
 * apart. Only words from the list below, and names the policy itself lists, are written. The rest becomes `*`.
 */

import { normalizeFieldKey } from '../evidence/dataExposure.js';

const FIELD_WORDS = new Set(
  (
    'access account accounts action actions active address addresses agent age allowance amount answer api app application applications ' +
    'apartment appointment appointments approval approved area authorization auth balance band bank base beneficiary benefit bill billing ' +
    'birth birthdate birthday body bonus booking bookings branch buyer card cards carrier case cases category cc cell change channel chat ' +
    'city claim claims client clients code codes comment comments company compensation confidential contact contacts content count country ' +
    'county credit csr currency current customer customers cvc cvv data date dates day days default delivery department dependent description ' +
    'detail details digits discount district dob document documents driver drivers email emails emergency employee employees ending end ' +
    'entries entry error expiry expiration expires external family fax field fields file final first flag found four full gender given ' +
    'gov government guarantor guest guests health hire history holder home house iban id identifier identity ids in income individual info information ' +
    'input insurance internal invoice invoices issue item items job key language last legal level license licence limit line lines list ' +
    'location login loyalty mail mailing main manager masked matches medical member members memo message meta metadata method middle ' +
    'mobile month mother name names national new next nickname no note notes number numbers of office old on options order orders other out ' +
    'output outputs owner page pages paid pan parcel parent partner passcode passenger passengers passport password passwords passwd ' +
    'patient patients pay payer payload payment payments pension people performance permanent person personal phone phones pin place placed ' +
    'plan points policies policy position postal postcode preferred previous price primary private product products profile profiles ' +
    'province public purchase quote quotes rate raw reason receipt recent recipient record records ref reference references refresh refund ' +
    'refunds region registration relationship remark remarks rep request requests residential response responses result results return ' +
    'returns review reviews role row rows routing salary sales score secondary secret secrets security sensitive service session shipment ' +
    'shipments shipping shopper signature social sort source spouse ssn staff start state status store street sub subject subscription ' +
    'suffix summary supplied support surname tax team telephone temp temporary text tfn ticket tickets tier time tin title to token ' +
    'tokens total tracking transaction transactions type unit updated url user username users value values vendor verified version web ' +
    'work year zip'
  ).split(' ')
);

const isKnown = (token: string): boolean =>
  FIELD_WORDS.has(token) || (/^[a-z]+\d$/.test(token) && FIELD_WORDS.has(token.slice(0, -1))) || token === '4';

/** Masks each part of a path, for example `orders.ORD1001.customerEmail` becomes `orders.*.customerEmail`. */
export function createFieldPathMask(
  allowedOutputPaths: Record<string, string[]> = {},
  sensitiveFieldNames: string[] = []
): (path: string) => string {
  const listed = new Set(
    [...Object.values(allowedOutputPaths).flat().flatMap((p) => p.split(/[.[\]]+/)), ...sensitiveFieldNames]
      .filter(Boolean)
      .map(normalizeFieldKey)
  );
  const maskSegment = (segment: string): string => {
    const key = normalizeFieldKey(segment);
    if (key === '') return segment === '' ? '' : '*';
    if (listed.has(key)) return /^[\w$]{1,80}$/.test(segment) ? segment : '*';
    const tokens = key.split('_').filter(Boolean);
    if (!/^\w{1,80}$/.test(segment) || tokens.length === 0) return '*';
    if (tokens.every((t) => isKnown(t))) return segment;
    const kept = tokens.map((t) => (isKnown(t) ? t : '*'));
    return kept.join('_').replace(/\*(?:_\*)+/g, '*');
  };
  return (path) =>
    path
      .slice(0, 2000)
      .split('.')
      .map((part) => {
        const lists = /(?:\[\])+$/.exec(part)?.[0] ?? '';
        return maskSegment(part.slice(0, part.length - lists.length)) + lists;
      })
      .join('.');
}
