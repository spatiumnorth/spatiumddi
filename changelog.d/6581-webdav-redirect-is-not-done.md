### Fixed

- **A WebDAV backup that the server only redirected to its sign-in page is
  a failed backup (#6581).** When a sign-in proxy in front of the server
  stopped accepting the user name and password, every backup was recorded
  as a success with its file name and size, while nothing was stored.
  Delete answered success and the archive stayed, and Download handed out
  the sign-in page as the archive. Each of these now fails and says where
  the server sent the request, and so do Test connection and the archive
  list. A redirect is still followed when it leads to the same file on the
  same server, for example from `http://` to `https://`, so a destination
  that works that way goes on working, and Test connection names the
  address to type instead. From `http://` to `https://` the password goes
  along only from port 80 to 443; when another port answers 401 for that
  reason, the message names the address too. An archive is no longer sent
  on to another server. A destination that worked that way fails from now
  on, so press Test connection on each WebDAV destination after the
  update.
