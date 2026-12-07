"""The four IOC groups analysts count by — Domains, URLs, Hashes, IPs.

Each group is one or more `IocType`s: Hashes are MD5/SHA1/SHA256, IPs are
IPv4/IPv6. Other kinds (email addresses, filenames, registry keys, …)
belong to no group, so the groups needn't add up to the IOC total.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..models.enums import IocType

__all__ = ["IOC_GROUPS", "IocGroup", "ioc_group"]


@dataclass(frozen=True, slots=True)
class IocGroup:
    key: str  # the `ioc_group=` query value
    label: str  # plural, as shown on the counter
    types: frozenset[IocType]


IOC_GROUPS: tuple[IocGroup, ...] = (
    IocGroup("domain", "Domains", frozenset({IocType.DOMAIN})),
    IocGroup("url", "URLs", frozenset({IocType.URL})),
    IocGroup("hash", "Hashes", frozenset({IocType.MD5, IocType.SHA1, IocType.SHA256})),
    IocGroup("ip", "IPs", frozenset({IocType.IPV4, IocType.IPV6})),
)

_BY_KEY = {group.key: group for group in IOC_GROUPS}


def ioc_group(key: str | None) -> IocGroup | None:
    """The group for a query value; `None` for blank or unknown values."""
    return _BY_KEY.get(key or "")
