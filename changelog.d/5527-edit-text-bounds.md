### Fixed

- Editing a customer, provider, circuit, ASN, alert rule, conformity policy or site now refuses an over-long text value with a 422 naming the field, as creating one does, instead of the nameless "A supplied value cannot be stored as sent."; a site save reports "A sibling site with this code already exists" only for a real code clash (#5527).
