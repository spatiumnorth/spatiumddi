### Fixed

- **Windows DNS and DHCP server dialogs: putting the old address back now empties the typed user name too (#6711).** The password was emptied but a user name typed for the new address stayed, and Save stored it with the old password, so the sign-in to the Windows server failed. The API's refusal for a new address now also names every missing sign-in field at once, instead of one per try.
