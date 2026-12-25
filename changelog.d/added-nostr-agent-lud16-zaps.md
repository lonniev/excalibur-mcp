- The Nostr agent can carry a Lightning address (`lud16`) so readers can zap
  its posts from Nostr apps such as 0xchat, Primal, and Damus.
  `provision_nostr_agent` accepts optional `lud16` (omit to keep, "" to clear,
  like `nip05`), `get_nostr_agent` returns it, and the kind-0 profile publishes
  it when set. Channels → Nostr shows and edits it, and suggests the address
  Agentic Pay holds for the patron's wallet with a one-click
  "Use from AgenticPay" when it differs.
