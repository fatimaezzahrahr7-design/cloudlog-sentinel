# Scenario datasets

These small, synthetic fixtures are for deterministic rule checks, not production baselines.
The IP addresses use documentation ranges. Each file is intentionally isolated so it can be
analyzed on its own:

- `normal_activity.log` — routine requests and a latency warning; expected to produce no incidents.
- `authentication_formats.log` — five failed authentication events across JSON, timestamped text,
  and syslog formats from one origin.
- `resource_pressure.log` — explicit disk utilization warnings from a monitoring source.
- `independent_workloads.log` — two restart observations for each of two pods; they must not be
  combined into one restart loop.
- `mixed_incidents.jsonl` — repeated dependency failures, an authentication burst, a single pod
  restart loop, and a resource warning in one stream.

Run all fixtures with:

```bash
cloudlog-sentinel samples/scenarios --year 2026 -o reports/scenarios
```

The expected per-file results are covered by `tests/test_scenarios.py`.
