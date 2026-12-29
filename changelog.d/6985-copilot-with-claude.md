### Fixed

- Operator Copilot: a question is answered again with an Anthropic (Claude) provider. Every question ended in `AsyncMessages.stream() got an unexpected keyword argument 'temperature'`, while Test said the connection was fine: Anthropic no longer takes `temperature` and `top_p`, and SpatiumDDI always sent the first. Both are left out for this vendor, so a `temperature` in the provider's options has no effect there (#6985)
