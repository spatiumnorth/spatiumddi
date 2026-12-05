### Fixed

- The approval policy dialog no longer says a Threshold above 1 applies to bulk operations: every gated operation is counted one row at a time, so such a policy holds nothing yet. The dialog hint and the `min_count` description in the API schema say so, and the Policies list marks the policy "matches nothing". (#5192)
