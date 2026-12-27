- Nostr agents now publish a NIP-17 kind 10050 DM inbox list naming
  `wss://relay.tollbooth-dpyc.org`, so clients such as 0xchat can find where
  to send the agent messages. `provision_nostr_agent` signs and publishes it
  with the kind-0 profile and NIP-65 relay list. Existing agents get the
  same event on MCP startup and on the scheduler tick, and only when the
  stored inbox-list id is still missing.
