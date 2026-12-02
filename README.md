# REAPER — SQLi / XSS / upload tester

SQL injection, reflected XSS, and file-upload testing for **authorized**
security testing. Point it at a URL, a saved Burp request, a curl command,
a Burp XML export, or a whole site to crawl - REAPER finds the parameters
and tests them the same way either way.

REAPER pairs with the rest of this toolset: [WRAITH](https://github.com/cyberraavan/WRAITH)
finds accessible pages, [BANSHEE](https://github.com/cyberraavan/BANSHEE) finds
hidden parameters and headers, and REAPER tests what either of them turns up.

**Only test systems you own or have written permission to test.**

## What it does, and does not do

- **SQL injection**: error-based (a broken quote should surface a database
  error), boolean-based blind (a true condition and a false condition should
  differ), and optionally time-based blind (`--time-based`, opt-in because
  each candidate costs real seconds of target response time, and it requires
  the delay to reproduce once before reporting it).
- **Reflected XSS**: a unique, harmless marker (`"'><reaper<random>>`) is
  sent back and checked for in the raw response - reflected unescaped is a
  finding, reflected HTML-escaped is noted but not flagged as exploitable.
- **File upload testing**: a benign text file, never an exploit payload, is
  uploaded under about a dozen filenames and content-types (`.php`, `.jsp`,
  `.aspx`, `.svg`, a double extension, a `.jpg` control, ...). If the
  response or the page reveals where it was stored, REAPER fetches that URL
  back and confirms the file is there - it does **not** upload or run any
  code that would prove execution. A finding here is a lead ("this
  extension was accepted and is publicly reachable"), not proof of RCE;
  verify that part by hand.

REAPER sends real traffic and real probe payloads - it is not invisible, and
a fragile application can misbehave under any of this, including the control
requests. It does not exfiltrate data, does not execute JavaScript, and does
not deploy live exploit code.

## Install

Needs Python 3.10 or newer.

```sh
git clone https://github.com/cyberraavan/REAPER.git
cd REAPER
pip install -r requirements.txt
```

On Kali, use a virtual environment:

```sh
git clone https://github.com/cyberraavan/REAPER.git && cd REAPER
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
./venv/bin/python reaper.py -u "https://example.com/page?id=1" --authorized
```

## Console

Run REAPER with no arguments to open a full-screen console, built with
[Textual](https://textual.textualize.io/):

```sh
python reaper.py
```

Fill in the sidebar - a **target URL**, which checks to run, an optional
**upload endpoint**, and **rate** - then press **EXECUTE**. A Rules of
Engagement prompt confirms the target and an estimated request count before
anything is sent. Results land in the **FINDINGS** tab as they come in.

The console covers the common case: one URL (optionally crawled), SQLi/XSS,
and one upload endpoint. Importing a raw request, a curl command, or a Burp
XML export is command-line only - there's no sensible way to browse to a
file from inside a terminal console, and a single command is simpler anyway.

| Key | Action |
|---|---|
| `Enter` | run the checks on the target in the sidebar |
| `Ctrl+S` | save a JSON report to `reports/` |
| `Ctrl+L` | clear the log |
| `Ctrl+Q` | quit |
| `Esc` | abort on the Rules of Engagement prompt |

## Command line

### Where the target comes from

```sh
reaper.py -u "https://target/page?id=1"                      # a URL - every GET param is tested
reaper.py -u "https://target/api" -X POST -d 'id=1&q=2'       # a URL with POST data
reaper.py -u "https://target/" --crawl                        # spider the site, test every link and form
reaper.py --request saved-request.txt --scheme https          # Burp "Copy to file" / Repeater save
reaper.py --curl curl-command.txt                             # Burp "Copy as curl command", pasted into a file
reaper.py --burp-xml proxy-history.xml                        # Burp "Save items" XML export, every item
reaper.py --upload-url "https://target/upload"                # a bare upload form, nothing else
```

By default every GET/POST parameter found in the target is tested. To target
one exact spot instead - a header, a JSON field, a specific part of a path -
put the literal word `INJECT` there yourself (in the URL, a `-H` header, a
raw request, or a curl command) and REAPER tests only that spot:

```sh
reaper.py -u "https://target/" -H "X-Forwarded-For: INJECT"
reaper.py --request raw.txt --scheme https   # raw.txt's JSON body has {"id": INJECT}
```

### Checks and options

```sh
reaper.py -u "https://target/page?id=1" --sqli               # SQLi only
reaper.py -u "https://target/page?id=1" --sqli --time-based  # also time-based blind
reaper.py -u "https://target/page?id=1" --xss                # XSS only
reaper.py -u "https://target/" --crawl --sqli --xss          # crawl, test everything found
```

| Option | Default | Meaning |
|---|---|---|
| `-u` / `--request` / `--curl` / `--burp-xml` | - | exactly one target source |
| `--scheme` | `https` | scheme to use with `--request` (which has no scheme of its own) |
| `--crawl` | off | with `-u`, spider the site instead of testing one page |
| `--depth` / `--max-pages` | 2 / 40 | crawl limits |
| `-X` / `-H` / `-d` | `GET` / none / none | method, headers, body for `-u` |
| `--sqli` / `--xss` | both on if neither given | which checks to run |
| `--upload-url` / `--upload-field` | none / `file` | a file-upload endpoint to test |
| `--time-based` / `--delay` | off / 5 | time-based blind SQLi, and its delay in seconds |
| `-c` / `-r` | 10 / 10 | parallel workers / max requests per second |
| `-t` | 10 | timeout in seconds |
| `-o` | none | JSON output file |
| `-k` | off | skip TLS certificate verification |
| `--authorized` | off | skip the confirmation prompt |
| `--proxy` | none | route all requests through this proxy |

### Using a proxy (including Tor)

`--proxy` takes any URL `httpx` understands: `http://127.0.0.1:8080` (Burp,
for example) or `socks5://127.0.0.1:9050` (a running Tor instance). REAPER
only ever sends its requests through that one proxy; it does not rotate or
manage the proxy itself.

To keep a Tor circuit rotating (a fresh exit IP every so often) while REAPER
runs, run [SHROUD](https://github.com/cyberraavan/SHROUD) alongside Tor and
point `--proxy` at Tor directly (`socks5://127.0.0.1:9050`) - SHROUD and
REAPER don't talk to each other, SHROUD just keeps signalling Tor to rotate.
Note that Tor's exit IPs are a well-known, widely published list; many WAFs
block them outright, so this is not a reliable way to get past a WAF that
already blocks Tor itself.

## Behaviour

- **Scope.** Every request's host must match the target's host (every page
  or form a crawl finds is already restricted to that same host). Nothing
  else is contacted.
- **Error signatures.** Error-based SQLi looks for known MySQL, PostgreSQL,
  SQLite, SQL Server and Oracle error text in the response, not just any
  500. False positives are still possible on an application that prints its
  own unrelated errors - read the `detail` field.
- **One shared rate limit.** `-c` only helps once enough workers exist to
  reach `-r`; `-r` is the real, shared limit across every parameter, URL,
  and upload attempt in the run.
- It stops after 20 failed requests in a row.

## Files

| File | What it is |
|---|---|
| `reaper.py` | the request model, the SQLi/XSS/upload detectors, and the CLI |
| `parsers.py` | raw-request, curl-command and Burp-XML import |
| `crawler.py` | the same-host spider for `--crawl` |
| `ui.py` | the Textual console (`python reaper.py` with no arguments) |
| `reaper.tcss` | the console's colour theme |

## Disclaimer

REAPER is for authorized security testing and education. It sends real,
detection-oriented probe traffic and real (but harmless) file uploads to the
target; it does not exfiltrate data, execute script payloads, or deploy
live exploit code, but a fragile application can still misbehave under any
request it is sent. You are responsible for having permission before
testing any target. The author accepts no liability for misuse.

**Made by CyberRaavan**
