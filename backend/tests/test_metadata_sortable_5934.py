"""Base.metadata must be topologically sortable (#5934).

Three two-way FK pairs (ip_address/dns_record, ip_address/nmap_scan,
asn/provider) made ``sorted_tables`` emit an SAWarning on every api start.
The back-pointer FKs carry ``use_alter=True`` so the sort completes.
"""

import warnings

from sqlalchemy import exc as sa_exc

from app.models.base import Base


def test_sorted_tables_emits_no_sawarning() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error", sa_exc.SAWarning)
        tables = Base.metadata.sorted_tables
    assert {t.name for t in tables} == set(Base.metadata.tables)
