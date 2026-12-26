"""Profiles: what a device may open. Read from profiles.json and sites/, checked,
and turned into AdGuard rules. docs/profiles.md describes the file.

The only place that builds rules, for the app and for the lab.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILE = ROOT / "profiles.json"
SITES = ROOT / "sites"
PICTURES = Path(__file__).resolve().parent / "static" / "pictures"
DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9-]*[a-z0-9])?\.)+[a-z]([a-z0-9-]*[a-z0-9])")
ID = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")


class ProfileError(Exception):
    """A mistake in profiles.json or in a site list, in words for its author."""


def read_domains(path: Path) -> list[str]:
    """One domain per line; "#" starts a comment."""
    lines = (line.split("#", 1)[0].strip() for line in path.read_text().splitlines())
    return [line for line in lines if line]


def whitelist(domains: Iterable[str], devices: str) -> list[str]:
    """Block every name for `devices` except `domains` and their subdomains.

    `devices` is a rule modifier that selects them, such as ctag=user_child.

    A single $denyallow block rule, not @@ exceptions: exceptions would also
    switch off the ad blocklist, safe search and blocked services for the listed
    names. dnstype=~CNAME keeps the rule off CNAME targets in answers, so a
    listed name may point at any CDN; the other blocklists still see them.

    An entry includes its subdomains, so listing google.com would open every
    Google service. When www.google.com is listed, a second rule answers the
    bare name alone with Google's safe search address.

    $important keeps an allow rule in AdGuard, such as one for a site that its ad
    list breaks, from opening that site here. An allow rule with $important, which
    AdGuard's Unblock button writes, and AdGuard's allowlists still win.
    """
    listed = set(domains)

    def covered(domain: str) -> bool:
        labels = domain.split(".")
        return any(".".join(labels[i:]) in listed for i in range(1, len(labels)))

    names = "|".join(sorted(d for d in listed if not covered(d)))
    rules = [f"*${devices},{f'denyallow={names},' if names else ''}dnstype=~CNAME,important"]
    if "www.google.com" in listed:
        rules.append(f"|google.com^${devices},dnsrewrite=NOERROR;CNAME;forcesafesearch.google.com")
    return rules


@dataclass(frozen=True)
class Site:
    name: str
    domains: tuple[str, ...]


@dataclass(frozen=True)
class Profile:
    """`only` is None when everything opens. `lists` and `services` follow AdGuard
    or are off. The last three are None to follow AdGuard."""
    id: str
    name: str
    says: str
    color: str
    picture: str | None
    only: tuple[Site, ...] | None
    block_sites: tuple[str, ...]
    block_services: tuple[str, ...]
    lists: bool
    services: bool
    adult: bool | None
    malware: bool | None
    safe_search: bool | None

    @property
    def has_rules(self) -> bool:
        return self.only is not None or bool(self.block_sites or self.block_services)

    @property
    def follows(self) -> bool:
        """True if AdGuard's global settings apply to it as they are."""
        return self.lists and self.adult is self.malware is self.safe_search is None

    def rules(self, tag: str, services: dict[str, list[str]]) -> list[str]:
        """Its AdGuard rules, for devices with `tag`. `services` has AdGuard's own
        rules for each service it knows. All have $important, see whitelist()."""
        devices = f"ctag={tag}"
        rules = [] if self.only is None else whitelist((d for s in self.only for d in s.domains), devices)
        rules += [f"||{domain}^${devices},important" for domain in self.block_sites]
        rules += [f"{rule}{',' if '$' in rule else '$'}{devices},important"
                  for service in self.block_services for rule in services.get(service, [])]
        return rules

    def look(self) -> dict:
        """What the pages need to show it."""
        return {"id": self.id, "name": self.name, "says": self.says, "color": self.color,
                "picture": self.picture and f"/pictures/{self.picture}.svg"}


@dataclass(frozen=True)
class Profiles:
    default: str
    by_id: dict[str, Profile]

    @classmethod
    def load(cls, path: Path = FILE) -> Profiles:
        try:
            data = json.loads(path.read_text())
        except OSError as exc:
            raise ProfileError(f"cannot read {path}: {exc.strerror}") from exc
        except ValueError as exc:
            raise ProfileError(f"{path} is not JSON: {exc}") from exc
        try:
            return cls.parse(data)
        except ProfileError as exc:
            raise ProfileError(f"{path}: {exc}") from exc

    @classmethod
    def parse(cls, data: object) -> Profiles:
        fields = Fields(data, "the file")
        default, entries = fields.text("default"), fields.take("profiles", list, None)
        fields.done()
        if len(entries or []) < 2:
            raise ProfileError('"profiles" needs at least two profiles')
        profiles = [parse_profile(entry, f"profile {i}") for i, entry in enumerate(entries, 1)]
        for what in ("id", "name"):
            values = [getattr(p, what).casefold() for p in profiles]
            if twice := {v for v in values if values.count(v) > 1}:
                raise ProfileError(f'two profiles have the {what} "{twice.pop()}"')
        by_id = {p.id: p for p in profiles}
        if default not in by_id:
            raise ProfileError(f'"default" is "{default}", which is no profile\'s id')
        return cls(default, by_id)


class Fields:
    """The fields of a JSON object, each taken once with its type checked."""

    def __init__(self, data: object, where: str):
        if not isinstance(data, dict):
            raise ProfileError(f"{where} must be an object, {{...}}")
        self.left, self.where = dict(data), where

    def wrong(self, problem: str) -> ProfileError:
        return ProfileError(f"{self.where}: {problem}")

    def take(self, name: str, kind: type, default: object) -> object:
        value = self.left.pop(name, default)
        if value is not default and type(value) is not kind:
            words = {str: "text", list: "a list, [...]", bool: "true or false"}
            raise self.wrong(f'"{name}" must be {words[kind]}')
        return value

    def text(self, name: str, longest: int = 40) -> str:
        value = self.take(name, str, "")
        if not value.strip() or len(value) > longest:
            raise self.wrong(f'"{name}" is needed, at most {longest} letters')
        return value

    def done(self) -> None:
        if self.left:
            raise self.wrong(f'unknown setting "{next(iter(self.left))}"')


def check_domains(domains: list, where: str) -> tuple[str, ...]:
    for domain in domains:
        if not isinstance(domain, str) or not DOMAIN.fullmatch(domain):
            raise ProfileError(f"{where}: {json.dumps(domain)} is not a domain such as example.com, in small letters")
    return tuple(sorted(set(domains)))


def parse_site(entry: object, where: str) -> Site:
    """A folder in sites/, or a site written out in place."""
    if isinstance(entry, str):
        path = SITES / entry / "domains.txt"
        if not ID.fullmatch(entry) or not path.is_file():
            known = ", ".join(sorted(p.parent.name for p in SITES.glob("*/domains.txt")))
            raise ProfileError(f'{where}: there is no site list "{entry}" in sites/, only {known}')
        name = path.read_text().split("\n", 1)[0].removeprefix("#").strip()
        domains, where = read_domains(path), f"sites/{entry}/domains.txt"
    else:
        fields = Fields(entry, f'{where}, in "only"')
        name, domains = fields.text("name"), fields.take("domains", list, [])
        fields.done()
        where = f'{where}, site "{name}"'
    if not domains:
        raise ProfileError(f"{where}: no domains")
    return Site(name, check_domains(domains, where))


def parse_profile(entry: object, where: str) -> Profile:
    fields = Fields(entry, where)
    key = fields.text("id")
    fields.where = where = f'profile "{key}"'
    if not ID.fullmatch(key):
        raise fields.wrong('"id" may have small letters, digits and single hyphens')
    color, picture = fields.text("color"), fields.take("picture", str, None)
    if not re.fullmatch(r"#[0-9a-f]{6}", color):
        raise fields.wrong('"color" must look like "#17594a"')
    if picture is not None and not (ID.fullmatch(picture) and (PICTURES / f"{picture}.svg").is_file()):
        raise fields.wrong(f'"picture" must be one of {", ".join(sorted(p.stem for p in PICTURES.glob("*.svg")))}')
    only = fields.take("only", list, None)
    services = fields.take("block_services", list, [])
    if not all(isinstance(s, str) for s in services):
        raise fields.wrong('"block_services" must be a list of names')
    follow = {name: fields.take(name, bool, None) for name in ("lists", "services", "adult", "malware", "safe_search")}
    for name in ("lists", "services"):
        if follow[name] is True:
            raise fields.wrong(f'"{name}" can only be false; leave it out to follow AdGuard')
        follow[name] = follow[name] is None
    profile = Profile(
        id=key, name=fields.text("name", 24), says=fields.text("says", 120), color=color, picture=picture,
        only=None if only is None else tuple(parse_site(s, where) for s in only),
        block_sites=check_domains(fields.take("block_sites", list, []), f'{where}, "block_sites"'),
        block_services=tuple(services), **follow)
    fields.done()
    if profile.has_rules and not profile.lists:
        raise fields.wrong('"lists": false switches off every AdGuard rule for the device, so it cannot '
                           'go together with "only", "block_sites" or "block_services"')
    return profile
