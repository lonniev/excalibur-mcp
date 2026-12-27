- Dynamic-block resolve, refine, and the LLM preflight now go through
  `tollbooth.llm_call.ask`, so the SDK records OpenRouter on `llm.by_system`
  and `http.hosts`. At startup the process calls `declare_llm_endpoint`, so
  Pricing Studio can draw the Excalibur → OpenRouter uses edge after a
  recycle, before the next resolve. This needs the SDK release that adds
  those `ask` parameters and `declare_llm_endpoint`; bump the pin after that
  wheel is on PyPI.
- Kept quirks: the funding probe is still a bare `ping` with no system
  prompt and a 12s timeout below the wheel's 30s floor; resolve and refine
  still raise `httpx.HTTPStatusError` so refund classification can read the
  status.
