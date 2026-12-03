### Fixed

- The Copilot's approve-a-change-request proposal now refuses up front when applying it needs a superadmin (a permanent delete, a Trash purge or an approval-workflow control change), and when the approved request's execution fails the Apply answer and the proposal card report the failure with its reason instead of "applied" (#5238, #5280)
