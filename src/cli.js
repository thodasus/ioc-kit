import { readFile } from 'node:fs/promises';
import { extractIndicators, refang, summarize } from './extract.js';
import { toTable, toJson, toCsv, toMarkdown } from './report.js';

const USAGE = `ioc-kit — extract indicators of compromise from text

Usage
  ioc-kit [file] [options]
  cat report.txt | ioc-kit [options]

With no file, reads standard input. Defanged input (hxxp, [.], [at]) is
refanged before extraction.

Options
  --json            JSON output (counts + indicators)
  --csv             CSV output
  --md              Markdown table
  --defang          Defang the output so it is safe to paste into chat/tickets
  --public-only     Drop private and reserved IP addresses
  --types <list>    Only these types: ip,domain,url,email,sha256,sha1,md5,cve
  --help, -h        This help

Exit codes
  0  indicators found      1  no indicators      2  usage or input error
`;

const TYPES = ['ip', 'domain', 'url', 'email', 'sha256', 'sha1', 'md5', 'cve'];

export function parseArgs(argv) {
  const flags = {};
  const positional = [];
  const valued = new Set(['types']);

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      flags.help = true;
      continue;
    }
    if (['--json', '--csv', '--md', '--defang', '--public-only'].includes(arg)) {
      flags[arg.slice(2)] = true;
      continue;
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      const key = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
      if (!valued.has(key)) throw Object.assign(new Error(`Unknown option --${key}`), { code: 'USAGE' });
      const value = eq === -1 ? argv[(i += 1)] : arg.slice(eq + 1);
      if (value === undefined) throw Object.assign(new Error(`--${key} needs a value`), { code: 'USAGE' });
      flags[key] = value;
      continue;
    }
    positional.push(arg);
  }
  return { flags, positional };
}

async function readStdin() {
  if (process.stdin.isTTY) return '';
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

export async function main(argv = process.argv.slice(2)) {
  const { flags, positional } = parseArgs(argv);
  if (flags.help) {
    process.stdout.write(USAGE);
    return 0;
  }

  const formats = ['json', 'csv', 'md'].filter((f) => flags[f]);
  if (formats.length > 1) {
    process.stderr.write('Pick one output format: --json, --csv or --md.\n');
    return 2;
  }

  let text;
  if (positional.length) {
    if (positional.length > 1) {
      process.stderr.write('Pass at most one input file. Combine multiple files with cat first.\n');
      return 2;
    }
    try {
      text = await readFile(positional[0], 'utf8');
    } catch (err) {
      process.stderr.write(`Cannot read ${positional[0]}: ${err.code === 'ENOENT' ? 'no such file' : err.message}\n`);
      return 2;
    }
  } else {
    text = await readStdin();
    if (!text.trim()) {
      process.stderr.write('No input. Pass a file or pipe text into ioc-kit.\n');
      return 2;
    }
  }

  if (!text.trim()) {
    process.stderr.write('Input is empty.\n');
    return 2;
  }

  let wanted = null;
  if (typeof flags.types === 'string') {
    wanted = new Set(flags.types.split(',').map((t) => t.trim().toLowerCase()).filter(Boolean));
    const unknown = [...wanted].filter((t) => !TYPES.includes(t));
    if (unknown.length) {
      process.stderr.write(`Unknown type(s): ${unknown.join(', ')}. Valid: ${TYPES.join(', ')}\n`);
      return 2;
    }
  }

  const indicators = extractIndicators(refang(text), { publicOnly: Boolean(flags['public-only']) }).filter(
    (i) => !wanted || wanted.has(i.type),
  );

  if (!indicators.length) {
    process.stderr.write('No indicators found.\n');
    return 1;
  }

  const shouldDefang = Boolean(flags.defang);
  const options = { shouldDefang };
  let output;
  if (flags.json) output = toJson(indicators, { ...options, source: positional[0] || 'stdin' });
  else if (flags.csv) output = toCsv(indicators, options);
  else if (flags.md) output = toMarkdown(indicators, options);
  else output = toTable(indicators, options);

  process.stdout.write(`${output}\n`);

  const { total, counts } = summarize(indicators);
  const breakdown = Object.entries(counts).map(([type, n]) => `${n} ${type}`).join(', ');
  process.stderr.write(`${total} indicator${total === 1 ? '' : 's'}: ${breakdown}\n`);
  return 0;
}
