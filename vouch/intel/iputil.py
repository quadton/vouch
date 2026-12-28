"""IP address and network helpers shared by the intelligence subsystem."""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from typing import Any


def parse_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an address and normalize IPv4-mapped IPv6 to plain IPv4."""
    if not isinstance(raw_ip, str):
        raise ValueError("IP address must be text")
    text = raw_ip.strip()
    if not text or len(text) > 64:
        raise ValueError("invalid IP address")
    ip = ipaddress.ip_address(text)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip


def normalize_ip(raw_ip: str) -> str:
    return str(parse_ip(raw_ip))


def is_ipv4_mapped(raw_ip: str) -> bool:
    ip = ipaddress.ip_address(raw_ip.strip())
    return isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None


def is_public_ip(raw_ip: str) -> bool:
    """True only for globally routable unicast addresses.

    Private, loopback, link-local, multicast, reserved, unspecified and
    documentation ranges return False. These addresses must never be sent to
    an external intelligence provider.
    """
    try:
        ip = parse_ip(raw_ip)
    except ValueError:
        return False
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    # Python marks documentation and other special ranges private/global in
    # different versions. is_global is the final guard.
    return bool(ip.is_global)


def validate_public_ip(raw_ip: str) -> str:
    """Return canonical text for a public address or raise ValueError."""
    ip = parse_ip(raw_ip)
    if not is_public_ip(str(ip)):
        raise ValueError("address is not public")
    return str(ip)


def subnet_text(raw_ip: str, prefix_v4: int = 24, prefix_v6: int = 64) -> str:
    ip = parse_ip(raw_ip)
    prefix = prefix_v4 if ip.version == 4 else prefix_v6
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def ip_version(raw_ip: str) -> int:
    return parse_ip(raw_ip).version


@dataclass(frozen=True)
class SubnetPolicy:
    """Prefix matching rules for one network category.

    ``None`` disables subnet matching for that address family. A higher prefix
    length is stricter (a smaller network).
    """

    prefix_v4: int | None = 24
    prefix_v6: int | None = 64

    def prefix_for(self, raw_ip: str) -> int | None:
        return self.prefix_v4 if parse_ip(raw_ip).version == 4 else self.prefix_v6


# Matching is deliberately more specific for hosting networks (unrelated cloud
# tenants can share a /24) and disabled for mobile/CGNAT IPv4 (thousands of
# subscribers share one address). IPv6 mobile subscribers usually get their own
# /64, so /64 remains useful. Public Wi-Fi is often shared by unrelated guests,
# so subnet matching is disabled there.
DEFAULT_SUBNET_RULES: dict[str, dict[str, int | None]] = {
    "hosting_datacenter": {"v4": 28, "v6": 124},
    "mobile_carrier": {"v4": None, "v6": 64},
    "public_wifi": {"v4": None, "v6": None},
    "education_network": {"v4": 24, "v6": 64},
    "corporate_network": {"v4": 24, "v6": 64},
    "residential_isp": {"v4": 24, "v6": 64},
    "unknown": {"v4": 24, "v6": 64},
    "default": {"v4": 24, "v6": 64},
}

# Network categories whose shared addresses must not create alt-account
# matches on their own.
SHARED_ADDRESS_CATEGORIES = frozenset(
    {"mobile_carrier", "public_wifi", "education_network", "corporate_network"}
)


def load_subnet_rules(raw: str | dict[str, Any] | None = None) -> dict[str, dict[str, int | None]]:
    """Merge optional operator JSON overrides with the documented defaults."""
    rules: dict[str, dict[str, int | None]] = {
        key: dict(value) for key, value in DEFAULT_SUBNET_RULES.items()
    }
    if not raw:
        return rules
    parsed: Any = raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            return rules
    if not isinstance(parsed, dict):
        return rules
    for category, value in parsed.items():
        if not isinstance(value, dict):
            continue
        target = rules.setdefault(str(category), {"v4": 24, "v6": 64})
        for family, key in ((4, "v4"), (6, "v6")):
            if key not in value:
                continue
            option = value[key]
            if option is None or option is False:
                target[key] = None
                continue
            try:
                number = int(option)
            except (TypeError, ValueError):
                continue
            if 0 <= number <= (32 if family == 4 else 128):
                target[key] = number
    return rules


def subnet_policy_for(
    categories: set[str] | list[str] | tuple[str, ...],
    rules: dict[str, dict[str, int | None]] | None = None,
) -> SubnetPolicy:
    """Pick the strictest applicable policy for the network categories."""
    active = rules or DEFAULT_SUBNET_RULES
    selected = active.get("default", DEFAULT_SUBNET_RULES["default"])
    # Most specific / restrictive category wins, in a documented order.
    for category in (
        "public_wifi",
        "mobile_carrier",
        "hosting_datacenter",
        "education_network",
        "corporate_network",
        "residential_isp",
    ):
        if category in categories and category in active:
            selected = active[category]
            break
    return SubnetPolicy(prefix_v4=selected.get("v4"), prefix_v6=selected.get("v6"))


def subnet_hash_text(raw_ip: str, policy: SubnetPolicy) -> str | None:
    """Return the subnet text for the active policy, or None when disabled."""
    prefix = policy.prefix_for(raw_ip)
    if prefix is None:
        return None
    ip = parse_ip(raw_ip)
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
