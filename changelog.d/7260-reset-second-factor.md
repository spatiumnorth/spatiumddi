### Fixed

- **A lost second factor can now be reset.** A superadmin can use **Reset second factor** on the Users page (or `POST /api/v1/users/{id}/reset-mfa`) for someone who lost their authenticator and recovery codes. It asks you to confirm your own identity, is audited and ends that user's sessions. A stored second factor that can no longer be decrypted now says so and names the ways out, instead of answering with a server error (#7260).
