# Local Network Exposure Checker

COMP H2702 – Scripting for Cybersecurity · Individual Project · **Scenario D**

A small, **local-only** Python tool that checks which of a fixed list of TCP ports are
OPEN or CLOSED on `127.0.0.1`, collects safe banner / HTTP evidence from the open ports,
and produces an analyst-friendly exposure report (console + TXT + CSV + JSON).

> **Scope:** localhost (`127.0.0.1`) and the supplied ports only. Non-local targets are
> rejected by default. Do not use this on public, university, home-router or cloud systems.

## Security problem
Every listening port is part of a machine's attack surface. Before anything can be hardened,
an analyst needs to know *what is listening* and *what it reveals about itself*. The tool
answers that for a controlled set of ports and explains the result. An open port is
**exposure, not automatically a vulnerability** – it matters when the service is unexpected,
unpatched, unauthenticated or reachable by people who should not reach it.

## Requirements
- Python 3.8+ (tested on 3.13). **No third-party packages** (standard library only).

## Project layout
```
exposure_checker.py        main program
local_test_services.py     supplied safe test services (HTTP 18080, banners 19090 / 20001)
data/targets.txt           target list (127.0.0.1 only)
data/ports.txt             fixed ports: 18080, 19090, 20001, 20002
tests/                     unit tests
sample_output/             example TXT / CSV / JSON reports
reports/                   new reports are written here
```

## How to run
Terminal 1 – start the safe local test services and leave it running:
```
python local_test_services.py
```
Terminal 2 – run the checker from the project root:
```
python exposure_checker.py
```
Settings are constants at the top of `exposure_checker.py` (file names, `TIMEOUT`,
`APPROVED_TARGETS`, `RISKY_PORTS`), so there are no command-line options to remember.

Run the tests (no services needed):
```
python -m unittest discover -s tests -v
```
Expected result with the test services running: `18080`, `19090`, `20001` OPEN and
`20002` CLOSED. (Port 20002 could rarely be used by another local program.)

## What it does
1. **Load** targets and ports from files (comments/blank lines ignored, invalid or duplicate ports reported, not fatal).
2. **Validate** each target: must be a literal IP; loopback allowed; anything else rejected unless you add it to `APPROVED_TARGETS`.
3. **Check** each port with a TCP connect → `OPEN` / `CLOSED` (refused) / `FILTERED` (timeout) / `ERROR`.
4. **Collect evidence** from open ports: read the banner; if the service is silent, send one normal `GET /` and record status code and content type.
5. **Assess** each port (INFO / LOW / MEDIUM / HIGH) with a short plain-English interpretation.
6. **Report** a summary (open/closed counts, highest risk) and save TXT, CSV and JSON.

## Risk logic
| Situation | Level | Reason |
|---|---|---|
| Closed port | INFO | Nothing listening |
| Open, banner service | LOW | Version disclosure helps fingerprinting; confirm expected |
| Open, HTTP (cleartext) | MEDIUM | Reachable web service; check content, auth, binding |
| Open, unidentified | MEDIUM | Unknown process owns the port |
| Open, risky port (21, 23, 445, 3389) | HIGH | Commonly abused service |
| Timeout | LOW | Possibly filtered; verify manually |

## Error handling
Missing/unreadable input files, invalid or duplicate ports, non-IP or non-local targets,
refused connections, timeouts, silent services, unwritable output
folder, and "test services not running" are all handled with clear messages (no crash).

## Limitations
TCP connect checks only (no UDP, no service fingerprinting beyond banners/HTTP); a banner
can be fake or absent; results are a point-in-time snapshot; the risk levels are a simple
rule-based heuristic, not a vulnerability assessment.
