- tollbooth-dpyc 0.138.0 → 0.139.0. Ledger notarization is removed: the tools
  `notarize_ledger`, `get_notarization_proof` and `list_notarizations`, the
  modules `tollbooth.ots` and `tollbooth.tools.notarization`, the
  `ots_enabled` and `ots_calendars` arguments on `OperatorRuntime` and
  `TollboothConfig` (passing them raises `TypeError`), and the empty `ots`
  extra. Schema preparation is version 7 and no longer creates the `anchors`
  table; existing tables are left in place. This service did not pass those
  arguments or import those modules. The README no longer lists the
  notarization tools.
