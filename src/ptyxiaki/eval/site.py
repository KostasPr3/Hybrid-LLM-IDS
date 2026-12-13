"""Network profiles for the evaluation commands (Phase 5C spec C3).

A site profile holds what is network-specific: the protected hosts (the servers being defended, whose
reply-shaped alerts the filter drops), the whitelist, the home net, and the attacker address as seen
in the capture. The lab is the default and is built from the constants the detector already uses
(`detect/rules/filters.py`), so a command run without `--site` behaves exactly as before. Other
networks are committed JSON files under `config/sites/<name>.json`, next to the lab defaults; adding
one changes nothing for the lab.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path

from ptyxiaki.detect.rules.filters import DEFAULT_PROTECTED_HOSTS, DEFAULT_WHITELIST

REPO_ROOT = Path(__file__).resolve().parents[3]
SITES_DIR = REPO_ROOT / "config" / "sites"
LAB_NAME = "lab"


class SiteError(ValueError):
    """A site profile is missing or malformed."""


@dataclass(frozen=True)
class Site:
    name: str
    protected_hosts: frozenset[str]
    whitelist: frozenset[str]
    home_net: tuple[str, ...] = ()
    attacker_seen: str | None = None
    victim_servers: frozenset[str] = frozenset()
    nat_address: str | None = None
    raw: dict = field(default_factory=dict, compare=False)

    def in_home_net(self, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in ipaddress.ip_network(net) for net in self.home_net)


#: The lab, exactly the sets the evaluation filter has always used.
LAB = Site(
    name=LAB_NAME,
    protected_hosts=DEFAULT_PROTECTED_HOSTS,
    whitelist=DEFAULT_WHITELIST,
    home_net=("192.168.56.0/24",),
    attacker_seen="192.168.56.10",
    victim_servers=DEFAULT_PROTECTED_HOSTS,
)


def _addresses(raw: dict, key: str, path: object) -> frozenset[str]:
    values = raw.get(key, [])
    if not isinstance(values, list):
        raise SiteError(f"{path}: {key!r} must be a list of addresses")
    for value in values:
        try:
            ipaddress.ip_address(value)
        except (TypeError, ValueError) as exc:
            raise SiteError(f"{path}: {key!r} holds a bad address {value!r}") from exc
    return frozenset(values)


def load_site(name_or_path: str | None = None) -> Site:
    """The site named `name_or_path` (a name under `config/sites/`, or a path); None or "lab" is the lab."""
    if name_or_path is None or name_or_path == LAB_NAME:
        return LAB
    path = Path(name_or_path)
    if not path.suffix:
        path = SITES_DIR / f"{name_or_path}.json"
    if not path.is_file():
        raise SiteError(f"site profile {name_or_path!r} not found ({path})")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SiteError(f"{path}: not JSON: {exc}") from exc
    if not isinstance(raw, dict) or not raw.get("name"):
        raise SiteError(f"{path}: a site profile is a JSON object with a 'name'")
    if raw["name"] == LAB_NAME:
        raise SiteError(f"{path}: the name 'lab' is reserved for the built-in lab defaults")
    for key in ("protected_hosts", "whitelist"):
        if key not in raw:
            raise SiteError(f"{path}: missing {key!r} (write [] for none)")
    home_net = raw.get("home_net", [])
    try:
        for net in home_net:
            ipaddress.ip_network(net)
    except (TypeError, ValueError) as exc:
        raise SiteError(f"{path}: bad home_net {home_net!r}") from exc
    return Site(
        name=str(raw["name"]),
        protected_hosts=_addresses(raw, "protected_hosts", path),
        whitelist=_addresses(raw, "whitelist", path),
        home_net=tuple(home_net),
        attacker_seen=raw.get("attacker_seen"),
        victim_servers=_addresses(raw, "victim_servers", path),
        nat_address=raw.get("nat_address"),
        raw=raw,
    )
