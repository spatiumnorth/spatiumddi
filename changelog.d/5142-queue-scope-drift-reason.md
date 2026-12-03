### Fixed

- The Change Requests queue now disables Approve, with the reason and Reject kept, on every pending request whose scope changed since it was queued, on a reload and for every other approver, instead of only on the page that saw the refused press. A single request read through the API says the same, and the Operator Copilot no longer prepares an approval of such a request that its Apply would refuse (#5142).
