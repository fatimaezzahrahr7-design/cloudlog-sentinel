# CloudLog Sentinel - Incident Report

_Generated 2026-12-13 18:42:46 UTC by CloudLog Sentinel v0.2.0_

## Summary

| Metric | Value |
| --- | --- |
| Files analysed | 3 |
| Events parsed | 70 |
| Lines skipped (unparseable) | 3 |
| Time range | 2026-12-10 07:50:01 UTC to 2026-12-10 13:10:00 UTC |
| Incidents detected | 8 |

**Incidents by severity**

| Severity | Count |
| --- | ---: |
| CRITICAL | 3 |
| HIGH | 2 |
| MEDIUM | 2 |
| LOW | 1 |

**Events by level**

| Level | Count |
| --- | ---: |
| INFO | 25 |
| WARNING | 8 |
| ERROR | 33 |
| CRITICAL | 4 |

**Inputs**

| File | Events | Skipped lines |
| --- | ---: | ---: |
| `samples\app_events.jsonl` | 28 | 1 |
| `samples\platform_text.log` | 17 | 2 |
| `samples\syslog_auth_kernel.log` | 25 | 0 |

## Incidents

### INC-001 - [CRITICAL] Critical event on payment-service (pay-02): Database unavailable: circuit breaker open, rejecting all payment r...

- **Rule:** `critical_event`
- **Window:** 2026-12-10 09:16:02 UTC to 2026-12-10 09:16:02 UTC (0s)
- **Events:** 1
- **Sources:** payment-service

The rule triggers on CRITICAL-level events. 1 event(s) with the same normalized message from 'payment-service (pay-02)' were logged between 2026-12-10T09:16:02Z and 2026-12-10T09:16:02Z.

**Evidence**

| Location | Time | Level | Message |
| --- | --- | --- | --- |
| `samples\app_events.jsonl:21` | 2026-12-10 09:16:02 UTC | CRITICAL | Database unavailable: circuit breaker open, rejecting all payment requests |

**Recommended action:** Inspect the event and affected host or service, verify the underlying cause, and follow the appropriate recovery procedure.

### INC-002 - [CRITICAL] Critical event on kernel (db-01): Out of memory: Killed process 4121 (postgres) total-vm:8123456kB, a...

- **Rule:** `critical_event`
- **Window:** 2026-12-10 12:41:19 UTC to 2026-12-10 12:41:19 UTC (0s)
- **Events:** 1
- **Sources:** kernel

The rule triggers on CRITICAL-level events. 1 event(s) with the same normalized message from 'kernel (db-01)' were logged between 2026-12-10T12:41:19Z and 2026-12-10T12:41:19Z.

**Evidence**

| Location | Time | Level | Message |
| --- | --- | --- | --- |
| `samples\syslog_auth_kernel.log:23` | 2026-12-10 12:41:19 UTC | CRITICAL | Out of memory: Killed process 4121 (postgres) total-vm:8123456kB, anon-rss:7345612kB |

**Recommended action:** Inspect the event and affected host or service, verify the underlying cause, and follow the appropriate recovery procedure.

### INC-003 - [CRITICAL] Critical event on postgres (db-01): PANIC: could not write to file "pg_wal/xlogtemp.9": No space left o...

- **Rule:** `critical_event`
- **Window:** 2026-12-10 12:45:07 UTC to 2026-12-10 12:45:41 UTC (34s)
- **Events:** 2
- **Sources:** postgres

The rule triggers on CRITICAL-level events. 2 event(s) with the same normalized message from 'postgres (db-01)' were logged between 2026-12-10T12:45:07Z and 2026-12-10T12:45:41Z.

**Evidence**

| Location | Time | Level | Message |
| --- | --- | --- | --- |
| `samples\app_events.jsonl:28` | 2026-12-10 12:45:07 UTC | CRITICAL | PANIC: could not write to file "pg_wal/xlogtemp.9": No space left on device |
| `samples\app_events.jsonl:29` | 2026-12-10 12:45:41 UTC | CRITICAL | PANIC: could not write to file "pg_wal/xlogtemp.12": No space left on device |

**Recommended action:** Inspect the event and affected host or service, verify the underlying cause, and follow the appropriate recovery procedure.

### INC-004 - [HIGH] Successful login after authentication failures from 203.0.113.45

- **Rule:** `auth_compromise`
- **Window:** 2026-12-10 10:02:00 UTC to 2026-12-10 10:03:52 UTC (1m 52s)
- **Events:** 15
- **Sources:** sshd

At least 5 failed authentication attempts from 203.0.113.45 occurred within a 120s window targeting 6 account(s) (admin, deploy, oracle, root, test). Overlapping qualifying windows were grouped into 14 failures spanning 79s. A successful login from the same origin was logged at 2026-12-10T10:03:52Z, within 120s after the final failure. This correlation is suspicious but does not establish unauthorized access.

**Evidence**

| Location | Time | Level | Message |
| --- | --- | --- | --- |
| `samples\syslog_auth_kernel.log:7` | 2026-12-10 10:02:00 UTC | ERROR | Failed password for invalid user admin from 203.0.113.45 port 51200 ssh2 |
| `samples\syslog_auth_kernel.log:8` | 2026-12-10 10:02:07 UTC | ERROR | Failed password for root from 203.0.113.45 port 51207 ssh2 |
| `samples\syslog_auth_kernel.log:9` | 2026-12-10 10:02:13 UTC | ERROR | Failed password for ubuntu from 203.0.113.45 port 51214 ssh2 |
| `samples\syslog_auth_kernel.log:10` | 2026-12-10 10:02:18 UTC | ERROR | Failed password for invalid user test from 203.0.113.45 port 51221 ssh2 |
| `samples\syslog_auth_kernel.log:21` | 2026-12-10 10:03:52 UTC | INFO | Accepted password for deploy from 203.0.113.45 port 51302 ssh2 |

_Showing 5 of 15 events._

**Recommended action:** Review the successful session and its subsequent activity with the account owner. Revoke sessions or rotate credentials if the login is confirmed to be unauthorized.

### INC-005 - [HIGH] Restart loop detected on kubelet / billing-worker-7d9f8b6c5-x2k4p_prod

- **Rule:** `restart_loop`
- **Window:** 2026-12-10 11:30:04 UTC to 2026-12-10 11:34:57 UTC (4m 53s)
- **Events:** 5
- **Sources:** kubelet

The target 'billing-worker-7d9f8b6c5-x2k4p_prod' from 'kubelet' met the threshold of 3 restart/crash events in a rolling 600s window. Overlapping qualifying windows were grouped into 5 events spanning 293s.

**Evidence**

| Location | Time | Level | Message |
| --- | --- | --- | --- |
| `samples\platform_text.log:10` | 2026-12-10 11:30:04 UTC | WARNING | Back-off restarting failed container worker in pod billing-worker-7d9f8b6c5-x2k4p_prod |
| `samples\platform_text.log:11` | 2026-12-10 11:30:34 UTC | WARNING | Back-off restarting failed container worker in pod billing-worker-7d9f8b6c5-x2k4p_prod |
| `samples\platform_text.log:12` | 2026-12-10 11:31:16 UTC | WARNING | Back-off restarting failed container worker in pod billing-worker-7d9f8b6c5-x2k4p_prod |
| `samples\platform_text.log:13` | 2026-12-10 11:32:42 UTC | WARNING | Back-off restarting failed container worker in pod billing-worker-7d9f8b6c5-x2k4p_prod |
| `samples\platform_text.log:14` | 2026-12-10 11:34:57 UTC | WARNING | Back-off restarting failed container worker in pod billing-worker-7d9f8b6c5-x2k4p_prod |

**Recommended action:** Inspect the crashing workload (exit codes, OOM kills, recent config changes) and check its resource limits before it exhausts the node.

### INC-006 - [MEDIUM] Repeated failure on payment-service (pay-02): Connection to postgres-primary:5432 refused (attempt 1/10)

- **Rule:** `repeated_failure`
- **Window:** 2026-12-10 09:14:00 UTC to 2026-12-10 09:15:24 UTC (1m 24s)
- **Events:** 8
- **Sources:** payment-service

The same error signature met the threshold of 5 events in a rolling 300s window on 'payment-service (pay-02)'. Overlapping qualifying windows were grouped into 8 events spanning 84s.

**Evidence**

| Location | Time | Level | Message |
| --- | --- | --- | --- |
| `samples\app_events.jsonl:13` | 2026-12-10 09:14:00 UTC | ERROR | Connection to postgres-primary:5432 refused (attempt 1/10) |
| `samples\app_events.jsonl:14` | 2026-12-10 09:14:12 UTC | ERROR | Connection to postgres-primary:5432 refused (attempt 2/10) |
| `samples\app_events.jsonl:15` | 2026-12-10 09:14:24 UTC | ERROR | Connection to postgres-primary:5432 refused (attempt 3/10) |
| `samples\app_events.jsonl:16` | 2026-12-10 09:14:36 UTC | ERROR | Connection to postgres-primary:5432 refused (attempt 4/10) |
| `samples\app_events.jsonl:20` | 2026-12-10 09:15:24 UTC | ERROR | Connection to postgres-primary:5432 refused (attempt 8/10) |

_Showing 5 of 8 events._

**Recommended action:** Check the failing dependency named in the message (connectivity, credentials, capacity) and look for a change or deploy shortly before the first occurrence.

### INC-007 - [MEDIUM] Repeated failure on nginx: upstream timed out (110: Connection timed out) while reading respon...

- **Rule:** `repeated_failure`
- **Window:** 2026-12-10 09:20:11 UTC to 2026-12-10 09:22:26 UTC (2m 15s)
- **Events:** 6
- **Sources:** nginx

The same error signature met the threshold of 5 events in a rolling 300s window on 'nginx'. Overlapping qualifying windows were grouped into 6 events spanning 135s.

**Evidence**

| Location | Time | Level | Message |
| --- | --- | --- | --- |
| `samples\platform_text.log:3` | 2026-12-10 09:20:11 UTC | ERROR | upstream timed out (110: Connection timed out) while reading response header from upstream, client: 10.0.4.17, upstream: "http://10.0.2.5:8080/checkout" |
| `samples\platform_text.log:4` | 2026-12-10 09:20:38 UTC | ERROR | upstream timed out (110: Connection timed out) while reading response header from upstream, client: 10.0.4.21, upstream: "http://10.0.2.5:8080/checkout" |
| `samples\platform_text.log:5` | 2026-12-10 09:21:05 UTC | ERROR | upstream timed out (110: Connection timed out) while reading response header from upstream, client: 10.0.4.17, upstream: "http://10.0.2.5:8080/checkout" |
| `samples\platform_text.log:6` | 2026-12-10 09:21:32 UTC | ERROR | upstream timed out (110: Connection timed out) while reading response header from upstream, client: 10.0.4.33, upstream: "http://10.0.2.5:8080/checkout" |
| `samples\platform_text.log:8` | 2026-12-10 09:22:26 UTC | ERROR | upstream timed out (110: Connection timed out) while reading response header from upstream, client: 10.0.4.17, upstream: "http://10.0.2.5:8080/checkout" |

_Showing 5 of 6 events._

**Recommended action:** Check the failing dependency named in the message (connectivity, credentials, capacity) and look for a change or deploy shortly before the first occurrence.

### INC-008 - [LOW] Resource pressure warning on node-exporter: disk usage 82% on /var/lib/docker

- **Rule:** `resource_pressure`
- **Window:** 2026-12-10 09:05:30 UTC to 2026-12-10 09:05:30 UTC (0s)
- **Events:** 1
- **Sources:** node-exporter

The log source 'node-exporter' emitted 1 WARNING event(s) matching a resource-pressure pattern over 0s. This records the source's warning; it does not independently confirm resource exhaustion.

**Evidence**

| Location | Time | Level | Message |
| --- | --- | --- | --- |
| `samples\platform_text.log:2` | 2026-12-10 09:05:30 UTC | WARNING | disk usage 82% on /var/lib/docker |

**Recommended action:** Verify current utilization and the emitting check's configured threshold. Confirm that pressure persists and review capacity trends before changing limits or capacity.
