### Fixed

- Sign out while the API does not answer is finished later. The console showed
  the sign-in page although the server had not ended the session, and the next
  page load was signed in again. The sign-in page now says that the sign-out is
  not confirmed and repeats it every ten seconds, and a page load no longer
  restores that session. A sign-in from that
  page finishes the open sign-out first.
