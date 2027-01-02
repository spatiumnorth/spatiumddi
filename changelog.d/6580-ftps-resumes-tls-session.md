### Fixed

- **An FTPS backup destination works with a server that asks for TLS session
  reuse (#6580).** FTP opens a second connection for every listing and every
  file. vsftpd and ProFTPD, with TLS switched on and nothing else changed,
  take it only when it resumes the TLS session of the first one. SpatiumDDI
  started a new session each time, so Test connection, the backup and the
  archive list failed (vsftpd: "522 SSL connection failed"). They resume the
  session now, with TLS 1.2 and TLS 1.3. If you set `require_ssl_reuse=NO`
  on the server only for SpatiumDDI, you can take it back.
