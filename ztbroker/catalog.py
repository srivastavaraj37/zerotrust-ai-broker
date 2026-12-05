"""Read-only views over the sandbox catalogue ($SENTINEL_CATALOG_DIR). `load()` re-reads on mtime change, so
reclassifications and newly onboarded agents apply without a restart."""

import re

from sentinel_sandbox.catalog import load

LEVELS = ("Public", "Internal", "Confidential", "Restricted")
RANK = {name: i for i, name in enumerate(LEVELS)}


def rank(level: str | None) -> int:
    return RANK.get(str(level or "").capitalize(), RANK["Internal"])


def resources() -> dict:
    return load("resources").get("resources") or {}


def egress_points() -> dict:
    return load("resources").get("egress") or {}


def resource_entry(resource_id: str) -> dict | None:
    return resources().get(resource_id)


def classification(resource_id: str, default: str) -> str:
    entry = resource_entry(resource_id)
    return str(entry.get("classification", default)) if entry else default


def owner(resource_id: str) -> str | None:
    entry = resource_entry(resource_id)
    return str(entry.get("owner")) if entry and entry.get("owner") else None


def external_content(resource_id: str) -> bool:
    """Catalogue hint that the resource holds text written by outsiders (a hint, not a guarantee)."""
    if resource_id.startswith("egress.web"):
        return True
    entry = resource_entry(resource_id)
    return bool(entry and entry.get("contains_external_content"))


def tools() -> dict:
    return load("tools") or {}


def agents() -> dict:
    return load("agents") or {}


def corporate_domains(extra: list[str] | None = None) -> set[str]:
    """Corporate domains from the catalogue's description of egress.email ("Corporate domain: X"), plus policy extras."""
    domains = {d.lower() for d in (extra or [])}
    for point in egress_points().values():
        for match in re.finditer(r"[Cc]orporate domains?:\s*([A-Za-z0-9.\-, ]+)", str(point.get("description", ""))):
            for d in re.split(r"[,\s]+", match.group(1)):
                d = d.strip(" .").lower()
                if "." in d:
                    domains.add(d)
    return domains
