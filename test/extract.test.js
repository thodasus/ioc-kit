import test from 'node:test';
import assert from 'node:assert/strict';
import { extractIndicators, refang, defang, classifyIpv4 } from '../src/extract.js';

test('refangs the usual defanged notation', () => {
  assert.equal(refang('hxxp://evil[.]example[.]com'), 'http://evil.example.com');
  assert.equal(refang('hxxps://a(.)b[/]x'), 'https://a.b[/]x');
  assert.equal(refang('analyst[at]example[dot]com'), 'analyst@example.com');
});

test('defangs output for safe pasting', () => {
  assert.equal(defang('http://evil.example.com/x'), 'hxxp://evil[.]example[.]com/x');
  assert.equal(defang('https://a.b'), 'hxxps://a[.]b');
  assert.equal(defang('user@host.com'), 'user[at]host[.]com');
});

test('classifies public, private and invalid IPv4', () => {
  assert.equal(classifyIpv4('8.8.8.8'), 'public');
  assert.equal(classifyIpv4('192.168.1.10'), 'private');
  assert.equal(classifyIpv4('10.0.0.4'), 'private');
  assert.equal(classifyIpv4('172.20.3.1'), 'private');
  assert.equal(classifyIpv4('127.0.0.1'), 'private');
  assert.equal(classifyIpv4('999.1.1.1'), 'invalid');
  assert.equal(classifyIpv4('1.2.3'), 'invalid');
});

test('extracts each indicator type with hashes classified by length', () => {
  const sha256 = 'a'.repeat(64);
  const sha1 = 'b'.repeat(40);
  const md5 = 'c'.repeat(32);
  const text = `C2 at http://evil.example.com/gate hit 185.220.101.4.
    Contact analyst@corp.example.org. Exploits CVE-2021-44228.
    ${sha256} ${sha1} ${md5}`;

  const found = extractIndicators(text);
  const values = found.map((i) => `${i.type}:${i.value}`);
  assert.ok(values.includes('url:http://evil.example.com/gate'));
  assert.ok(values.includes('ip:185.220.101.4'));
  assert.ok(values.includes('email:analyst@corp.example.org'));
  assert.ok(values.includes('cve:CVE-2021-44228'));
  assert.ok(values.includes(`sha256:${sha256}`));
  assert.ok(values.includes(`sha1:${sha1}`));
  assert.ok(values.includes(`md5:${md5}`));
});

test('does not report a URL hostname as a separate bare domain', () => {
  const found = extractIndicators('see https://evil.example.com/path for details');
  const domains = found.filter((i) => i.type === 'domain').map((i) => i.value);
  assert.deepEqual(domains, []);
  assert.equal(found.filter((i) => i.type === 'url').length, 1);
});

test('ignores filenames that look like domains', () => {
  const found = extractIndicators('open screenshot.png and report.pdf and notes.txt');
  assert.equal(found.filter((i) => i.type === 'domain').length, 0);
});

test('flags private addresses and can drop them', () => {
  const text = 'beacon to 10.1.2.3 and 8.8.4.4';
  const all = extractIndicators(text);
  const priv = all.find((i) => i.value === '10.1.2.3');
  assert.equal(priv.scope, 'private');
  const publicOnly = extractIndicators(text, { publicOnly: true });
  assert.deepEqual(publicOnly.map((i) => i.value), ['8.8.4.4']);
});

test('deduplicates case-insensitively', () => {
  const found = extractIndicators('evil.example.com EVIL.EXAMPLE.COM Evil.Example.Com');
  assert.equal(found.filter((i) => i.type === 'domain').length, 1);
});
