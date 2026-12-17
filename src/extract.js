const URL_RE = /\bhttps?:\/\/[^\s<>"'`]+/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g;
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const HASH_RE = /\b[a-fA-F0-9]{32,64}\b/g;
const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const DOMAIN_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi;

// Extensions that look like TLDs in filenames, not domains.
const FILE_EXT = new Set([
  'jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'bmp', 'ico', 'pdf', 'doc', 'docx',
  'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'csv', 'json', 'xml', 'html', 'htm', 'js',
  'css', 'php', 'py', 'rb', 'sh', 'exe', 'dll', 'zip', 'gz', 'tar', '7z', 'rar',
  'mp3', 'mp4', 'avi', 'mov', 'log', 'conf', 'ini', 'yml', 'yaml', 'md',
]);

const TRAILING = /[.,;:!?)\]}>'"]+$/;

/** Turn common defanged forms back into readable indicators. */
export function refang(input) {
  return String(input ?? '')
    .replace(/\bhxxps?:\/\//gi, (m) => m.replace(/xx/i, 'tt'))
    .replace(/\bfxp:\/\//gi, 'ftp://')
    .replace(/\[\.\]|\(\.\)|\{\.\}/g, '.')
    .replace(/\[:\]|\(:\)/g, ':')
    .replace(/\[@\]|\(@\)|\[at\]|\(at\)/gi, '@')
    .replace(/\[dot\]/gi, '.')
    .replace(/\[:\/\//g, '://');
}

/** Make indicators safe to paste into chat, tickets or a report. */
export function defang(value) {
  return String(value ?? '')
    .replace(/https?:\/\//gi, (m) => (m.toLowerCase().startsWith('https') ? 'hxxps://' : 'hxxp://'))
    .replace(/\./g, '[.]')
    .replace(/@/g, '[at]');
}

/** public | private | invalid, for IPv4 strings. */
export function classifyIpv4(value) {
  const parts = String(value).split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return 'invalid';

  const [a, b] = parts;
  const priv =
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 192 && b === 0) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224;
  return priv ? 'private' : 'public';
}

function validDomain(value) {
  const lower = value.toLowerCase();
  if (TRAILING.test(lower)) return false;
  const tld = lower.split('.').pop();
  if (!tld || FILE_EXT.has(tld)) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(lower)) return false; // an IP, not a domain
  return lower.length <= 253;
}

function trimUrl(value) {
  return value.replace(TRAILING, '');
}

/**
 * Extract indicators from text. Order matters: URLs and emails are removed
 * from the working copy first so their hostnames are not double-reported as
 * bare domains.
 */
export function extractIndicators(text, { publicOnly = false } = {}) {
  const source = String(text ?? '');
  const found = new Map();
  const add = (type, value, extra = {}) => {
    const key = `${type}:${value.toLowerCase()}`;
    if (!found.has(key)) found.set(key, { type, value, ...extra });
  };

  let working = source;

  for (const match of source.matchAll(URL_RE)) {
    const url = trimUrl(match[0]);
    if (url.length > 6) add('url', url);
  }

  for (const match of source.matchAll(EMAIL_RE)) {
    add('email', match[0].toLowerCase());
  }

  for (const match of source.matchAll(CVE_RE)) {
    add('cve', match[0].toUpperCase());
  }

  for (const match of source.matchAll(HASH_RE)) {
    const value = match[0].toLowerCase();
    if (/^[a-f0-9]{64}$/.test(value)) add('sha256', value);
    else if (/^[a-f0-9]{40}$/.test(value)) add('sha1', value);
    else if (/^[a-f0-9]{32}$/.test(value)) add('md5', value);
  }

  for (const match of source.matchAll(IPV4_RE)) {
    const classification = classifyIpv4(match[0]);
    if (classification === 'invalid') continue;
    if (publicOnly && classification === 'private') continue;
    add('ip', match[0], { scope: classification });
  }

  // Remove URL and email substrings before hunting bare domains.
  for (const match of source.matchAll(URL_RE)) working = working.replace(match[0], ' ');
  for (const match of source.matchAll(EMAIL_RE)) working = working.replace(match[0], ' ');

  for (const match of working.matchAll(DOMAIN_RE)) {
    const domain = match[0].toLowerCase();
    if (!validDomain(domain)) continue;
    if (publicOnly && (domain.endsWith('.local') || domain.endsWith('.internal'))) continue;
    add('domain', domain);
  }

  const order = ['ip', 'domain', 'url', 'email', 'sha256', 'sha1', 'md5', 'cve'];
  return [...found.values()].sort(
    (a, b) => order.indexOf(a.type) - order.indexOf(b.type) || a.value.localeCompare(b.value),
  );
}

export function summarize(indicators) {
  const counts = {};
  for (const indicator of indicators) counts[indicator.type] = (counts[indicator.type] || 0) + 1;
  return { total: indicators.length, counts };
}
