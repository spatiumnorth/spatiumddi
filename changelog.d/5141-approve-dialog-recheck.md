### Fixed

- The Requests page Approve dialog now says when it cannot re-check what approving does now, labels the stored text as what the requester read at submit, and keeps "Approve and provision" disabled until the re-check has answered. A re-check the server refuses (a 4xx approve would also answer) is shown as final, without a Retry (#5141).
