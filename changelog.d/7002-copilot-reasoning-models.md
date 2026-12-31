### Fixed

- **The Copilot answers with OpenAI's reasoning models (#7002).** Every
  question carried `max_tokens` and a temperature. Models such as o3 and
  gpt-5 take neither, so every question ended in a 400. When a model
  refuses one of the two, SpatiumDDI now asks again at once without it.
  The limit goes out under the name the model knows
  (`max_completion_tokens`), and the temperature is left to the model.
  This is remembered for an hour, so only the first question takes
  longer. It holds for Azure OpenAI, Google Gemini and every compatible
  server, and for the daily digest. Such a model spends part of the
  limit on thinking: raise `max_tokens` in the provider's options when
  its answers break off.
