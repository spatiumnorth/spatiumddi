### Fixed

- Settings → AI → Operator Daily Digest no longer says the digest goes through every audit-forward target: it now says only enabled targets whose own minimum severity and resource type filters accept an info `ai.digest` event receive it, and names syslog and generic webhooks among the transports. The Copilot docs no longer say the digest fires at 09:00 local; it runs at 08:00 UTC (#5194).
