import { defang } from './extract.js';

const WIDTHS = { type: 7, value: 60 };

function pad(value, width) {
  return String(value).padEnd(width);
}

export function toTable(indicators, { shouldDefang = false } = {}) {
  const rows = indicators.map((i) => ({
    type: i.type,
    value: shouldDefang ? defang(i.value) : i.value,
    note: i.scope === 'private' ? 'private' : '',
  }));
  const typeWidth = Math.max(4, WIDTHS.type, ...rows.map((r) => r.type.length));
  const lines = [`${pad('TYPE', typeWidth)}  ${pad('INDICATOR', WIDTHS.value)}  NOTE`];
  lines.push(`${'-'.repeat(typeWidth)}  ${'-'.repeat(WIDTHS.value)}  ${'-'.repeat(8)}`);
  for (const row of rows) {
    lines.push(`${pad(row.type, typeWidth)}  ${pad(row.value.slice(0, WIDTHS.value), WIDTHS.value)}  ${row.note}`);
  }
  return lines.join('\n');
}

export function toJson(indicators, { shouldDefang = false, source = null } = {}) {
  return JSON.stringify(
    {
      source,
      counts: indicators.reduce((acc, i) => {
        acc[i.type] = (acc[i.type] || 0) + 1;
        return acc;
      }, {}),
      indicators: indicators.map((i) => ({
        type: i.type,
        value: shouldDefang ? defang(i.value) : i.value,
        ...(i.scope ? { scope: i.scope } : {}),
      })),
    },
    null,
    2,
  );
}

function csvCell(value) {
  const text = String(value);
  return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

export function toCsv(indicators, { shouldDefang = false } = {}) {
  const lines = ['type,value,scope'];
  for (const i of indicators) {
    lines.push([
      csvCell(i.type),
      csvCell(shouldDefang ? defang(i.value) : i.value),
      csvCell(i.scope || ''),
    ].join(','));
  }
  return lines.join('\n');
}

export function toMarkdown(indicators, { shouldDefang = false } = {}) {
  const lines = ['| Type | Indicator | Note |', '| --- | --- | --- |'];
  for (const i of indicators) {
    const value = shouldDefang ? defang(i.value) : i.value;
    lines.push(`| ${i.type} | \`${value.replace(/\|/g, '\\|')}\` | ${i.scope === 'private' ? 'private' : ''} |`);
  }
  return lines.join('\n');
}
