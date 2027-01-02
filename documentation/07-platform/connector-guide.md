# Writing a connector

A connector is a program you run next to another product. It reads that product's detections or
telemetry, maps them to a small subset of [OCSF 1.10.0](https://schema.ocsf.io/1.10.0/) and posts them
to OpenXDR over HTTPS. OpenXDR stores the events, links them to assets, correlates alerts into
incidents and triages them. You need no change to OpenXDR and no code inside it.

Contract: [OpenAPI](../openapi/integration-v1.yaml) and one JSON Schema per class:
[2004 Detection Finding](../openapi/connector/ocsf-1.10.0-detection-finding.schema.json),
[4001 Network Activity](../openapi/connector/ocsf-1.10.0-network-activity.schema.json),
[4003 DNS Activity](../openapi/connector/ocsf-1.10.0-dns-activity.schema.json).
Other classes are rejected. This is an OCSF subset, not full OCSF compatibility.

## 1. Prerequisites

An OpenXDR administrator does this once:

1. Set `HOST_CREDENTIAL_KEY` on the server. The one-line installer already does. Without it the whole
   integration API answers 503 and no token can be issued. See [deployment](../deployment.md).
2. Upgrade **every** server node to a version that has this API, then turn on
   `CONNECTOR_INGEST_ENABLED` in the console under system settings, runtime parameters. It is off by default.
3. Create an integration with the scope `events:write` and **exactly one** asset group. The group decides who
   can see the data and which assets it can be linked to. It cannot be changed later: to write to another
   group, create another integration. Add `incidents:read` if the connector should read results back.
4. Issue a token (`oxi_…`). It is shown once and expires, after 90 days unless set otherwise. To rotate it,
   issue a second token, switch the connector, then revoke the first.

The console's integrations page has a "Generic connectors" card. It shows whether ingest is on, the endpoint to
post to and, for each integration that can write events, when its token was last used and how many alerts it
raised in the last 24 hours.

Create one integration per product instance. Rate limits, rule IDs and event visibility are all per integration.

## 2. Send your first events

```bash
export XDR=https://xdr.example.com
read -rs OPENXDR_TOKEN && export OPENXDR_TOKEN
```

The token goes in a header, never in the URL. Passing the header on standard input, as below, keeps it
out of the process list. Each example is one complete NDJSON line. Times are filled in because events
older than seven days are rejected.

```bash
post() {
  printf 'Authorization: Bearer %s\n' "$OPENXDR_TOKEN" |
    curl -sS -H @- -H 'Content-Type: application/x-ndjson' --data-binary "$1" "$XDR/api/integration/v1/events"
}
now=$(date +%s)000
```

A detection. This one becomes an alert:

```bash
post '{"metadata":{"uid":"finding-'$now'","version":"1.10.0","product":{"name":"ExampleEDR"}},"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":4,"time":'$now',"is_alert":true,"finding_info":{"uid":"finding-'$now'","title":"Credential dumping tool started","analytic":{"uid":"EDR-1042","name":"Credential dumping","type_id":1}},"device":{"hostname":"web-1","ip":"10.0.0.5","type_id":0},"evidences":[{"process":{"name":"dump.exe","pid":4242,"cmd_line":"dump.exe --all"},"user":{"name":"alice"}}]}'
```

A connection:

```bash
post '{"metadata":{"uid":"conn-'$now'","version":"1.10.0","product":{"name":"ExampleNDR"}},"class_uid":4001,"category_uid":4,"activity_id":6,"type_uid":400106,"severity_id":1,"time":'$now',"end_time":'$now',"src_endpoint":{"ip":"10.0.0.5","port":51544},"dst_endpoint":{"ip":"203.0.113.10","port":443},"connection_info":{"direction_id":2,"protocol_name":"tcp","protocol_num":6},"traffic":{"bytes_out":1840,"bytes_in":9120}}'
```

A DNS transaction:

```bash
post '{"metadata":{"uid":"dns-'$now'","version":"1.10.0","product":{"name":"ExampleNDR"}},"class_uid":4003,"category_uid":4,"activity_id":6,"type_uid":400306,"severity_id":1,"time":'$now',"src_endpoint":{"ip":"10.0.0.5","port":40112},"dst_endpoint":{"ip":"10.0.0.53","port":53},"connection_info":{"direction_id":3,"protocol_name":"udp"},"query":{"hostname":"www.example.com","type":"A"},"rcode_id":0,"answers":[{"rdata":"203.0.113.80","type":"A","ttl":300}]}'
```

The answer is 202 with one entry per line. `unmapped` lists the fields that were kept but not understood:

```json
{"events":[{"line":1,"id":"6f0c…","unmapped":[]}]}
```

202 means the events are safely queued, or already stored on an installation without a queue. To see what
became of one (lookups are limited to about one per second, so check samples rather than every event, and wait
`Retry-After` seconds on 429):

```bash
printf 'Authorization: Bearer %s\n' "$OPENXDR_TOKEN" | curl -sS -H @- "$XDR/api/integration/v1/events/<id>"
```

```json
{"id":"6f0c…","status":"stored","time":"2026-12-23T09:00:00Z","classUid":2004,"assetId":"0b7e…","assetRole":"device",
 "alerts":[{"id":"91d2…","ruleId":"ext:<integration ID>:EDR-1042","incidentId":"c51a…"}]}
```

404 means the event is not processed yet, does not exist or belongs to another integration. `incidentId` is
filled in once correlation has run, so poll every few seconds. This call is for debugging: ordinary calls are
limited to 60 per minute per integration, so do not check every event.

## 3. Fields

The schemas are authoritative. This is the part that needs explaining.

### Every event

| Field | Rule |
|---|---|
| `metadata.uid` | Required, 1 to 256 bytes. Your stable ID for this record, see [section 5](#5-identity-and-resending) |
| `metadata.version` | Exactly `1.10.0` |
| `metadata.product.name` | Required. A label only: trust comes from the token, not from this field |
| `class_uid`, `category_uid` | 2004 with 2, 4001 with 4, 4003 with 4 |
| `activity_id`, `type_uid` | `type_uid` = `class_uid` × 100 + `activity_id` |
| `severity_id` | See [section 4](#4-severity). For plain telemetry use 1 |
| `time` | UTC epoch **milliseconds**, an integer. At most 7 days old and 5 minutes ahead of the server |
| `end_time` | Optional, not before `time`. Decides whether the event is late, see below |

### 2004 Detection Finding

| Field | Rule |
|---|---|
| `finding_info.uid` | Required. This occurrence of the finding |
| `is_alert`, `activity_id` | An alert is created only for `is_alert: true` with `activity_id: 1` (Create). Everything else is stored as evidence |
| `finding_info.title` | Required for alerts. The server trims the title and replaces runs of whitespace and control characters, including line breaks, with one space. Include visible text |
| `finding_info.analytic.uid` | Required for alerts. Use a stable rule identifier without control characters. The alert's rule ID is `ext:<integration ID>:<analytic uid>` |
| `finding_info.analytic.name` | Optional human-readable rule or policy name shown in triage, AI block reviews and the console |
| `count` | Optional positive integer (`>= 1`) recording how many times the rule or block matched in this event window |
| `device` | The affected host, if you know it. Not the sensor that saw the traffic. `hostname` must equal the asset's hostname |
| `evidences[]` | Up to 32 entries with `src_endpoint`, `dst_endpoint`, `connection_info`, `process`, `container`, `file`, `user`, `http_request`. The endpoints are read from the first entry that has any. All of it is optional |

Put process, container, file and user inside `evidences[]`. At the top level they are treated as unknown fields.

If `src_endpoint` is a reverse proxy, put the client it names in `evidences[].http_request.x_forwarded_for`, an array
of 1 to 16 IP addresses. An empty array or anything that is not an address rejects the line. Alerts from different
clients are kept apart, and triage and the console show the address as a claim that has not been verified. It is never
used to find the asset, to correlate or to match threat intelligence. Send it only when the proxy sets the
header itself: a header that clients can write lets an attacker name anyone.

There is one case where the platform may block that address. If an administrator has marked the proxy as a gateway whose
forwarded addresses can be trusted, the platform accepts a TCP alert with a single address, sent from the gateway, with
`direction_id` 3 (lateral). It then checks in traffic records that the client was connected to the gateway. Use 3 only
when you know that the proxy opened the connection and the server answered.

If the product protects several websites, put the one the request was for in `evidences[].http_request.url.hostname`,
without a port and at most 256 bytes. Alerts for different sites are kept apart, and triage and the console show the
name. It is never used to find the asset, to match threat intelligence or to respond. Prefer the name of the configured
site over the raw `Host` header, and leave the field out if there is none: an empty name rejects the line.

For HTTP detections or WAF bans, you can also send `evidences[].http_request.http_method` (1 to 16 ASCII letters or `-`,
normalized to uppercase, such as `GET` or `POST`), `evidences[].http_request.url.path` (starting with `/`, up to 512
bytes, with query string `?…` and fragment `#…` stripped—no `?`, `#`, whitespace or control characters),
`finding_info.analytic.name` and top-level `count` (`>= 1`). Never include cookies, tokens, query parameter values or
request bodies. Invalid values in `count`, `http_method` or `url.path` are ignored and stored under `unmapped` instead
of rejecting the event. These fields are shown in triage, AI block reviews and the console as leads only: they never
affect attribution, deduplication, threat intelligence or automatic response.

If the product bans a visitor rather than an address, put an opaque ID of that ban in `metadata.correlation_uid` on every
alert the ban causes, and keep it the same when the visitor changes address. Never use a session ID, cookie or account
name as the value. When one ban shows up from 5 or more addresses within 24 hours, the AI reviewer does not block those
addresses one by one: the visitor is already stopped, and the addresses usually belong to a proxy pool. Leave the field
out when an alert covers several bans.

### 4001 and 4003

At least one of `src_endpoint` and `dst_endpoint` needs a valid `ip`. The source is the side that
**initiated** the connection, also for inbound traffic. When `connection_info` is present OCSF requires
`direction_id`; use 0 if you do not know. ICMP has no ports, so leave them out.
For 4003, `query.hostname` is required when `query` is present, and `rdata` in every answer.

### Community ID and traffic lookup

Use `connection_info.community_uid` for a Community ID v1 string. Keep the source-specific connection ID in
`connection_info.uid`. For 2004 both belong under `evidences[].connection_info`. For 4001 and 4003 use the
top-level `connection_info`. Include `direction_id` in either case.

To serve traffic lookups, implement [Traffic Query v1](../openapi/traffic-query-v1.yaml) separately from
event ingestion. Accept authenticated HTTPS `POST /v1/query` requests for a single sensor. Reject unknown
request keys with 400. Apply all filters together, including both the original address and the inclusive
time window even when `communityId` is present. Match either direction and compare `peer` to the opposite
endpoint. Use interval overlap for sessions and the transaction timestamp for records. Return whole-session
counters and a stable unique session ID. A Community ID can recur.

Read the newest `limit + 1` matches, return up to `limit` (default 50) and set `truncated` if there was
another match. Return 200 with an empty array for no matches. Answer within 8 seconds and 1 MiB. Send only
the protocol fields listed in the contract. Omit bodies, queries, credentials, cookies and raw summaries.
Use a dedicated read-only adapter token and keep sensor credentials on the adapter.

The view `activity` is optional. It returns request counts for one address and lets the AI that reviews blocks
tell a scan from normal use. Answer 400 if you do not support it. Reviews then work without the counts.

### Unknown fields

Fields outside the subset are not an error. They are stored under `unmapped`, listed in the response, and no
detection rule or threat intelligence match reads them. If a field you rely on shows up there, it is in the
wrong place or not supported yet. You may also send your own top-level `unmapped` object: it is stored as is and
not listed in the response. Anything other than an object there is a 400.

### Which asset an event belongs to

Candidates are tried in order: `device` (address, then hostname), source, destination for 2004; source, then
destination for 4001 and 4003. The first one matching **exactly one** active asset in the integration's group
wins, and the match is reported as `assetRole`. Two assets with the same address match nothing.

An event that arrives more than 10 minutes after its `end_time` (or `time`) is never linked, because the
address may have moved. Neither is one that happened before OpenXDR first saw the asset. Send promptly, and set `end_time` for records that are written when something ends.

Unlinked events are kept, belong to the integration's group, and their alerts are correlated and triaged too.

### What connector data cannot do

- It never triggers an automatic response. If an incident contains a connector alert, or the AI read connector
  data while judging it, OpenXDR only proposes an action for a person to approve.
- It never closes an incident automatically, and it never reopens one that was closed on evidence OpenXDR
  collected itself. Incidents with connector alerts, or judged with connector data in view, go to a person.
- It is not counted when OpenXDR works out suppressions, checks whether a login attack succeeded, or decides
  which hosts it may collect evidence from.
- It does not feed multi-event detections such as brute force or lateral movement. Single-event rules and
  threat intelligence do run on it.

## 4. Severity

| `severity_id` | Meaning | Severity of the alert |
|---|---|---|
| 1 | Informational | 1 |
| 2 | Low | 2 |
| 3 | Medium | 3 |
| 4 | High | 4 |
| 5 | Critical | 5 |
| 6 | Fatal | 5 |
| 0, 99 | Unknown, Other | An alert with this severity is rejected. Fine for anything else |

If your product has no severity, choose one per rule and let the user override it. Do not send everything as
an alert: each one is correlated, and incidents that contain only connector alerts share a triage budget of
30 per hour by default (`CONNECTOR_TRIAGE_PER_HOUR`). Incidents over the budget wait for the next hour.

## 5. Identity and resending

Delivery is at least once. OpenXDR recognizes a repeated event from the integration, `metadata.uid`, `time`
and the submitted content together, so:

- Derive `metadata.uid` from the source record, for example its native ID or a hash of the raw line. Never use
  a random value or the time of sending: after a restart the same record would become a second event.
- Two different records need different uids, even in the same millisecond. A connection ID is not enough for
  DNS, where one connection carries many queries.
- Resend **the same bytes**. Do not refresh a timestamp or add a retry counter.
- Correcting an event and sending it again creates a new event. Events cannot be updated or deleted.

Move your read position only after a 202, and write it to disk. A crash then costs a resend, not data.

## 6. Limits, errors and retries

Each event can produce up to eight threat intelligence alerts. OpenXDR keeps the highest severities,
using the rule ID to break ties. This limit leaves direct finding alerts and Sigma matches unaffected.

Send up to 500 lines and 1 MiB per request. Each UTF-8 line must fit in 64 KiB. After field projection
and JSON escaping, the event must fit in 256 KiB. Use unique keys and avoid NUL
(`\u0000`), empty strings in known fields and fractional numbers in integer fields.

Errors look like `{"error":{"code":"…","message":"…","requestId":"…"}}`. Log the `requestId`, not the token.
`message` is English text for people and may change. Branch on `code`.

| Status | Meaning | What to do |
|---|---|---|
| 202 | Every line accepted | Advance |
| 400 with `error.lines` | Those lines are invalid. **Nothing** from the batch was accepted | Drop and log the listed lines, resend the rest at once. At most 50 are listed, so repeat until it passes |
| 400 without `error.lines` | The request itself is wrong | Stop and fix |
| 401 | Token missing, expired or revoked, or the integration is disabled | Stop, keep the position |
| 403 | The token lacks `events:write`, or the integration does not have exactly one group | Stop, keep the position |
| 404 | This server has no such endpoint | Check the URL and version |
| 413 | The request is over 1 MiB. Nothing was accepted | Split the batch and send the parts |
| 429 | Quota exhausted, queue backed up or no recent queue sample | Wait `Retry-After` seconds, resend the same bytes |
| 503, code `not_enabled` | The switch in section 1 is off | Tell the operator, keep retrying slowly |
| 503, other 5xx, timeout | Part of the batch may be stored already | Back off exponentially up to about a minute, resend the same bytes |

```json
{"error":{"code":"invalid_argument","message":"…","requestId":"…",
  "lines":[{"line":3,"code":"expired","field":"time","message":"…"}]}}
```

`line` counts from 1 within the request. `field` is missing when the problem is not one field. `code` is one of:

| `code` | Meaning |
|---|---|
| `expired` | `time` is more than 7 days old |
| `clock_ahead` | `time` or `end_time` is more than 5 minutes ahead of the server |
| `too_large` | The line exceeds 64 KiB, the projected JSON exceeds 256 KiB or the encoded event exceeds the queue message limit |
| `invalid` | Everything else |

For `429 rate_limited`, each server node gives each integration a separate budget of
`CONNECTOR_EVENTS_PER_MINUTE` units per minute (default 30000, minimum 512). The server charges
the batch after reading the body and before parsing, including batches that fail validation.
The cost is the larger of the line count and the byte count divided by 2048 rounded up, capped at
512 units. For example, 20 lines in 100 KiB cost 50 units.

All connectors share a queue separate from agents. `429 backpressure` means more than 1000 messages
are pending or the last successful sample is over 60 seconds old. If no sample exists, the server
tries once on first use and returns backpressure if that fails.

Three things that are easy to get wrong:

- **Do not let content get an event dropped.** Command lines, DNS names and log messages are chosen by
  attackers and may contain NUL or invalid UTF-8. Replace such characters with a visible escape. If you pass
  them on, the line is rejected and the attack goes unseen.
- **Long outages expire data.** After 7 days `time` is too old and those lines come back in `error.lines`.
  Drop them and send the rest.
- **Check the clock.** A source running more than 5 minutes fast has all its events rejected.

Do not follow redirects, because the token would go with them, and do not disable certificate checks.
For a private CA, add it to the trust store.

## 7. Upgrading and rolling back

**OpenXDR, upgrade:** upgrade all server nodes first, then turn on `CONNECTOR_INGEST_ENABLED`, then start
connectors. A node on an older version does not process connector events. They wait
in the queue for an upgraded node.

**OpenXDR, roll back:** the reverse. Stop connectors, turn the switch off, wait until
`openxdr_queue_pending_messages{shard="connector"}` is 0, and only then install the older version. See
[cluster operation](cluster.md). Connectors lose nothing meanwhile, as long as the source keeps its data and the
break is shorter than 7 days.

**Your connector:** an upgrade that changes the mapping changes the submitted content, so records that were in
flight can be stored twice. Let the old version finish its batch before replacing it. Keep the `metadata.uid`
and `analytic.uid` schemes stable: suppressions and history refer to the rule ID.

## 8. Checklist

- [ ] Every event validates against the published schema in your unit tests
- [ ] Running twice over the same input returns the same event IDs
- [ ] Killed in the middle of a batch, it continues without a gap
- [ ] One bad line in a batch costs only that line, and is logged with its origin
- [ ] The source rotates its files, and nothing is skipped
- [ ] The token appears in no log, URL or command line
- [ ] One finding with a matching asset and one without both reach an incident
