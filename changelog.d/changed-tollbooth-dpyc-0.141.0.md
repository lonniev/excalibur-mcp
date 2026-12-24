- tollbooth-dpyc 0.140.0 → 0.141.0, with the `[telemetry]` extra enabled
  alongside the existing `[nostr,modal]` extras. Request-driven OpenTelemetry
  metrics (paid-tool calls, duration, sats, debit denials, demand, LLM usage,
  upstream HTTP, Neon queries, async jobs, and process CPU/RSS) are collected
  in process and published on `service_status` as `telemetry_version` 1 plus a
  compact `telemetry` snapshot. No operator code change: the wheel records
  those metrics itself when the extra is installed. 0.141.0 also adds the
  shared Neon SQL-over-HTTP client at `tollbooth.neon_http`; this service did
  not duplicate that client.
