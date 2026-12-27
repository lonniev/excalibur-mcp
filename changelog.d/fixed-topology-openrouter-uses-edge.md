- Dynamic-block resolve, refine, and the LLM preflight now record OpenRouter
  on `service_status` telemetry, and the process declares `openrouter.ai` as
  an upstream host at startup. Pricing Studio can draw the Excalibur →
  OpenRouter uses edge after a recycle, before the next resolve.
