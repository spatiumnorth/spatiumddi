### Fixed

- The Change Requests queue now disables Approve, with the reason and Reject kept, on every pending request whose scope changed since it was queued, on a reload and for every other approver, instead of only on the page that saw the refused press. The queue asks for each approvable row's scope check after the list is drawn (Approve reads "Checking…" until it answers), so the list itself stays as fast as before. A single request read through the API says the same, and the Operator Copilot no longer prepares an approval of such a request that its Apply would refuse (#5142).
