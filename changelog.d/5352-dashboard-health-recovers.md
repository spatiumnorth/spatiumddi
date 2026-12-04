### Fixed

- The Dashboard's Platform health card no longer turns into "Platform health failed to load" and stays that way until a page reload. When the sign-in token expired while the tab sat in the background, the health poll got the signed-out reply, which has no component list, and the card broke on it. The card now waits for the next full reply and comes back by itself, and a dashboard panel that fails to draw tries again when its data changes.
