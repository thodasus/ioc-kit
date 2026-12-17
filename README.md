# ioc-kit

Extract indicators of compromise from unstructured text — an email, a ticket, a vendor report, a chat paste — and get a clean, deduplicated list you can paste into a case.

Built for the first five minutes of incident triage, when the indicators are buried in prose and you need them in a spreadsheet, not a paragraph.

```console
$ cat phish.txt | ioc-kit --defang

TYPE   INDICATOR                                                      NOTE
------  ------------------------------------------------------------------  ------
ip      185.220.101.4
domain  evil-example[.]com
url     hxxp://evil-example[.]com/gate
email   billing[at]evil-example[.]com
sha256  9f2c...e41a
cve     CVE-2021-44228

6 indicators: 1 ip, 1 domain, 1 url, 1 email, 1 sha256, 1 cve
```

## Usage

```bash
# From a file
node bin/ioc-kit.js report.txt

# From standard input, defanged output
cat email.txt | node bin/ioc-kit.js --defang

# Only network indicators, JSON for a case file
node bin/ioc-kit.js report.txt --types ip,domain,url --json > iocs.json

# Markdown table for a ticket
node bin/ioc-kit.js report.txt --md
```

No installation and no dependencies — Node 20 or newer.

## What it recognises

| Type | Notes |
|---|---|
| `ip` | IPv4, validated octet by octet; private and reserved ranges are marked |
| `domain` | Real hostnames only — filenames like `report.pdf` are ignored |
| `url` | `http`/`https`, trailing punctuation trimmed |
| `email` | Addresses, lowercased |
| `sha256` / `sha1` / `md5` | Classified by length, not by guessing |
| `cve` | `CVE-YYYY-NNNN+` |

Input is **refanged first**, so `hxxp://evil[.]example[.]com` and `analyst[at]corp[.]com` are understood. Output can be **defanged** with `--defang`, which is what you want before pasting indicators into a chat, a ticket or public issue.

## Options

| Flag | Effect |
|---|---|
| `--json` | JSON with counts and indicator types |
| `--csv` | `type,value,scope` |
| `--md` | Markdown table |
| `--defang` | Defang every indicator in the output |
| `--public-only` | Drop private and reserved IP addresses |
| `--types ip,domain` | Restrict to specific types |

## Honest limits

- **Regex, not a parser.** It finds what looks like an indicator. It will miss obfuscated or split strings, and homoglyph domains need a human.
- **No IPv6 yet.** The false-positive rate on unbracketed IPv6 is high enough that it would do more harm than good.
- **`scope: private` means the address is not routable on the public internet.** It is still a valid indicator inside an incident — that is why it is marked rather than dropped.
- **Extraction is not enrichment.** Nothing here resolves DNS, checks reputation or fetches URLs. Treat the output as a starting point, not a verdict.

## Tests

```bash
node --test test/
```

## License

MIT
