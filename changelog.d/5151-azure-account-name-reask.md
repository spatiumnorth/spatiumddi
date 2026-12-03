### Fixed

- Changing the storage account name of an Azure Blob backup destination now asks for the account key again, in the console and in the API, as a changed host does for the other destination kinds. Moving such a destination from a connection string to an account key with a new account name is still accepted, and the connection string the save removes is not asked for. (#5151)
