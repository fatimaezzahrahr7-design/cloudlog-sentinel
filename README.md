# CloudLog Sentinel

**Deterministic log analysis for cloud infrastructure.** Parse application, system, and orchestrator logs into ranked incidents with rule explanations, supporting evidence, severity, and practical investigation steps.

CloudLog Sentinel helps engineers sift noisy log streams for a small set of documented event patterns. It accepts common structured and text formats, groups related events, and produces reports that are repeatable and straightforward to inspect.

> No machine learning or external analysis service is used. Every finding comes from an explicit rule; a same-origin login correlation is suspicious activity, not proof of compromise.

## Contents

- [Capabilities](#capabilities)
- [How it works](#how-it-works)
- [Detection rules](#detection-rules)
- [Install and run](#install-and-run)
- [Web workspace and API](#web-workspace-and-api)
- [Example analysis](#example-analysis)
- [Testing](#testing)
- [Limitations and roadmap](#limitations-and-roadmap)
- [License](#license)

## Capabilities

- Parses JSON Lines, ISO-timestamped text, and classic syslog. JSON aliases such as `ts`/`timestamp`/`@timestamp`, `msg`/`message`, and `severity`/`level` are recognized.
- Normalizes `DEBUG`/`NOTICE` to INFO, `WARN` to WARNING, `SEVERE` to ERROR, and `FATAL`/`ALERT`/`EMERG` to CRITICAL. Levels inferred for some unlabelled syslog lines are marked `level_inferred`. Indented stack traces are attached to the preceding event.
- Applies five deterministic detectors for critical events, repeated failures, authentication patterns, restart loops, and resource-pressure warnings.
- Returns ranked incidents with rule IDs, explanations, time ranges, event counts, sampled evidence, and recommended investigation steps.
- Writes JSON and Markdown reports from the same report data. The CLI supports severity filters and CI-friendly exit codes.
- Continues past unparseable lines and isolates detector errors so one failing rule does not hide other findings.

## How it works

The CLI and optional web workspace share the same parser, analyzer, detection rules, and report builder.

```mermaid
flowchart LR
    Files[Log files] --> CLI[Command-line interface]
    Browser[Browser workspace] --> API[Optional FastAPI API]
    CLI --> AnalyzeFiles[Analyzer.analyze_files]
    AnalyzeFiles --> ParseFiles[LogParser.parse_file]
    API --> ParseText[LogParser.parse_lines]
    ParseFiles --> Events[Parsed LogEvent records]
    ParseText --> Events
    Events --> AnalyzeEvents[Analyzer.analyze_events]
    AnalyzeEvents --> Detectors[Five deterministic detectors]
    Detectors --> Incidents[Rule grouping and severity]
    Incidents --> Ranked[Analyzer sorts incidents and assigns IDs]
    Ranked --> Report[Report builder]
    Report --> CLIReports[CLI report writing]
    CLIReports --> JSON[JSON report]
    CLIReports --> Markdown[Markdown report]
    Report --> APIResponse[FastAPI JSON response]
```

| Module | Role |
| --- | --- |
| `parser.py`, `patterns.py` | Format parsing, timestamp and level normalization, shared signatures and keyword inference |
| `analyzer.py`, `detectors.py` | Pipeline orchestration, rule evaluation, event grouping, ranking, and incident IDs |
| `config.py`, `severity.py` | Validated thresholds and severity scoring |
| `reports.py` | JSON and Markdown report generation |
| `cli.py` | File and directory input, report output, filters, and exit codes |
| `api.py`, `static/` | Optional FastAPI endpoints and same-origin browser workspace |

## Detection rules

The five detectors produce six rule identifiers because the authentication detector can report either a failure burst or a later same-origin login correlation. Defaults come from `DetectionConfig` and are configurable in code.

| Rule ID | What triggers it and how events are grouped | Default condition | Base severity |
| --- | --- | --- | --- |
| `critical_event` | A CRITICAL event. Matching normalized messages group by source and host. | One event | CRITICAL |
| `repeated_failure` | Repeated ERROR events with the same normalized signature, source, and host. Numbers, IPv4 addresses, and UUIDs are normalized; authentication and restart signatures are excluded. | 5 events in 300 seconds | MEDIUM |
| `auth_brute_force` | Recognized authentication failures from one parsed IPv4 origin. Missing origins are not pooled. SSH, PAM, login, and credentials wording is supported across the parsed formats. | 5 failures in 120 seconds | MEDIUM |
| `auth_compromise` | A successful login from the same origin strictly after the final failure in a qualifying burst and within the following 120 seconds. This legacy rule ID remains for compatibility. The correlation does not prove unauthorized access. | Qualifying burst followed by a correlated success | HIGH |
| `restart_loop` | Restart/crash messages grouped by workload identity when available, along with source and host; otherwise identical normalized messages are grouped. | 3 events in 600 seconds | HIGH |
| `resource_pressure` | An explicitly WARNING-level message matching disk, filesystem, storage, memory, or CPU usage, utilization, pressure, throttling, saturation, or exhaustion terms. Inferred warnings and messages marked normal, resolved, cleared, or below threshold are excluded. | One qualifying warning; no universal percentage assumed | LOW |

Repeated failures, authentication bursts, and restart loops increase by one severity level at each three-times-threshold step, capped at CRITICAL. Burst windows include their time boundary. Overlapping qualifying windows merge; separated windows remain separate. Each successful login is associated with at most one preceding qualifying authentication burst.

Incident evidence contains up to five events (the first four and last); the JSON report keeps the full event count, and the Markdown report marks when evidence is sampled. Recommendations are investigation steps, not confirmed findings. Authentication and restart signatures are excluded from the repeated-failure rule to reduce duplicate incidents. Critical and repeated-failure groups are separated by host.

## Install and run

The core library and CLI have no mandatory third-party runtime dependencies. FastAPI and Uvicorn are optional web dependencies; pytest and httpx are separate development/testing dependencies.

```bash
git clone https://github.com/fatimaezzahrahr7-design/cloudlog-sentinel.git
cd cloudlog-sentinel
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e .
```

Run the bundled mixed-format logs:

```bash
python -m cloudlog_sentinel samples --year 2026 -o reports/mixed
```

For core-only development tooling (without API tests), install the development extra:

```bash
python -m pip install -e ".[dev]"
```

The CLI accepts files or directories containing `.log`, `.jsonl`, `.json`, and `.txt` files:

```bash
# JSON report, high severity and above
cloudlog-sentinel samples/app_events.jsonl -f json --min-severity high

# Use as a CI gate: exit 1 if any incident is HIGH or worse
cloudlog-sentinel /var/log/myapp/ --fail-on high -q
```

`python -m cloudlog_sentinel ...` is equivalent to the installed command.

| Option | Behavior |
| --- | --- |
| `paths` | One or more files or directories; directories are searched for `.log`, `.jsonl`, `.json`, and `.txt` files. |
| `-o`, `--output-dir` | Report directory; defaults to `reports`. |
| `-f`, `--format` | `json`, `markdown`, or `both`; defaults to `both`. |
| `--min-severity` | Include incidents at or above `low`, `medium`, `high`, or `critical`. |
| `--fail-on` | Exit with code 1 when an incident at or above the selected severity exists. |
| `--year` | Year assumed for syslog timestamps; defaults to the current year. |
| `-q`, `--quiet` | Suppress console output. |

Exit codes are `0` for success, `1` when `--fail-on` is reached, `2` for invalid arguments, and `3` for unreadable inputs or unwritable output.

As a library:

```python
from cloudlog_sentinel.analyzer import Analyzer
from cloudlog_sentinel.reports import build_report, render_markdown

result = Analyzer().analyze_files(["samples/app_events.jsonl"])
print(render_markdown(build_report(result)))
```

## Web workspace and API

Install the optional web dependencies and start the local FastAPI application:

```bash
python -m pip install -e ".[web]"
python -m uvicorn cloudlog_sentinel.api:app --reload
```

Open <http://127.0.0.1:8000/>. The workspace accepts pasted log text or `.log` and `.txt` files, including drag-and-drop. It displays loading, empty, error, and result states; lets you inspect incident evidence and recommendations; and exports the actual API report as JSON.

| Endpoint | Behavior |
| --- | --- |
| `GET /api/health` | Returns `{"status":"ok"}` when the service responds. |
| `POST /api/analyze` | Accepts JSON with a non-empty `log_text` string and returns the structured report as JSON. |
| `GET /docs` | FastAPI interactive API documentation. |

Request bodies are limited to 1 MiB. Submitted logs are analyzed in memory and are not written to disk by the API. The response uses the report builder's schema: tool/version, generation time, inputs, summary, and incidents. Incident records include rule, title, severity, description, timestamps, count, sources, evidence, and recommendation.

## Example analysis

The following figures are output from the repository's bundled mixed sample logs, not a performance or accuracy claim:

```text
Parsed 70 events from 3 file(s) (3 unparseable line(s) skipped)
Events by level -> INFO: 25, WARNING: 8, ERROR: 33, CRITICAL: 4
Incidents: 8 (CRITICAL: 3, HIGH: 2, MEDIUM: 2, LOW: 1)
  INC-001 [CRITICAL] Critical event on payment-service (pay-02): Database unavailable: circuit breaker open...
  INC-004 [HIGH] Successful login after authentication failures from 203.0.113.45
  INC-005 [HIGH] Restart loop detected on kubelet / billing-worker-7d9f8b6c5-x2k4p_prod
  INC-008 [LOW] Resource pressure warning on node-exporter: disk usage 82% on /var/lib/docker
Report written: reports/mixed/incident_report.json
Report written: reports/mixed/incident_report.md
```

### Authentication correlation example

In the bundled syslog sample, 14 failed authentication attempts from `203.0.113.45` occur over 79 seconds. A same-origin successful login appears 33 seconds after the final failure, producing a HIGH-severity `auth_compromise` correlation.

| Location | Time | Level | Evidence |
| --- | --- | --- | --- |
| `samples/syslog_auth_kernel.log:7` | 2026-12-10 10:02:00 UTC | ERROR | Failed password for invalid user admin from `203.0.113.45` |
| `samples/syslog_auth_kernel.log:20` | 2026-12-10 10:03:19 UTC | ERROR | Final failed password for deploy from `203.0.113.45` |
| `samples/syslog_auth_kernel.log:21` | 2026-12-10 10:03:52 UTC | INFO | Accepted password for deploy from `203.0.113.45` |

The shared IP and timing establish a correlation only; they do not prove the same person was involved or that the login was unauthorized.

Full report examples are in [`examples/`](examples/).

| Sample file | Format and contents |
| --- | --- |
| `samples/app_events.jsonl` | JSON Lines with field aliases, epoch time, and a truncated record; includes database failures, a circuit breaker, and disk-full PANIC. |
| `samples/syslog_auth_kernel.log` | Syslog without a year; includes failed SSH logins followed by a same-origin success, a kernel OOM event, and routine logins. |
| `samples/platform_text.log` | Timestamped text; includes nginx timeouts, a disk warning, named workload restarts, a stack trace, and malformed lines. |

The isolated fixtures in [`samples/scenarios/README.md`](samples/scenarios/README.md) use documentation IPv4 ranges and cover normal activity, authentication formats, resource warnings, independent restart workloads, and multiple incidents.

Run the mixed samples:

```bash
python -m cloudlog_sentinel samples --year 2026 -o reports/mixed
```

Run the isolated scenarios:

```bash
python -m cloudlog_sentinel samples/scenarios --year 2026 -o reports/scenarios
```

## Testing

The complete suite includes API tests that import FastAPI, so install both the development and web extras:

```bash
python -m pip install -e ".[dev,web]"
python -m pytest -q
```

The tests cover parsing, malformed and incomplete fields, detection thresholds and boundaries, event grouping, duplicate prevention, evidence and explanations, report output, API endpoints, CLI behavior, and the scenario fixtures.

## Project structure

```text
cloudlog-sentinel/
├── src/cloudlog_sentinel/  # Python package, API, and static frontend
├── tests/                  # Automated test suite
├── samples/                # Mixed logs and isolated scenario fixtures
├── examples/               # JSON and Markdown report examples
├── docs/                   # Project documentation and release notes
├── pyproject.toml
└── README.md
```

## Limitations and roadmap

- Rules are deterministic keyword/signature checks and thresholds; they cannot identify novel or obfuscated behavior.
- Unusual traffic volume is not detected because there is no baseline or request-rate aggregation rule.
- Authentication correlation uses a parsed IPv4 origin and a short time window, not verified account identity. It is not proof of compromise.
- Resource-pressure detection relies on explicit WARNING-level messages and known vocabulary. It does not calculate utilization or apply a universal percentage threshold.
- Inferred levels are based on keywords and can be wrong. The resource rule excludes inferred warnings.
- IPv6 authentication origins, logfmt (`key=value`), and multi-line JSON are not currently parsed. Syslog timestamps contain no year, so the CLI uses the supplied `--year` or assumes the current year.
- Files are read into memory; very large inputs may use substantial memory. The web API also enforces a 1 MiB request-body limit.

Potential future work includes logfmt and IPv6 support, streaming large inputs, and traffic-volume rules with a clearly defined baseline. These are not current capabilities.

## License

MIT. See [`LICENSE`](LICENSE).
