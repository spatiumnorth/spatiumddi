### Fixed

- New Subnet, New IP Block and Allocate IP hold Create (Allocate) until their custom-field reads have answered, and the button says so while it waits, so an early press no longer stores a field's Default Value over the value inherited from the block chain, or a Default Value another client has since changed. If one of those reads fails, the dialog says so, offers Retry, and Create sends only the values typed (#5082).
