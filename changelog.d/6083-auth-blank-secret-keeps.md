### Fixed

- **Edit Auth Provider no longer removes the stored secret when its field is left blank** ([#6083](https://github.com/spatiumnorth/spatiumddi/issues/6083)). Pressing "Replace stored secrets", or changing the server address or a TLS setting, and then saving with the field blank now keeps the bind password, client secret, private key or shared secret, and Test uses the saved one. To remove it, tick "Clear stored secret"; the dialog says so before you save.
