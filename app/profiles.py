"""Profiles, and the services they are made of: what a device may open. The built-in
ones come from profiles.json and sites/, a person's own from the app's state. Both
are checked here and turned into AdGuard rules. docs/profiles.md describes them.

The only place that builds rules, for the app and for the lab.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILE = ROOT / "profiles.json"
SITES = ROOT / "sites"
PICTURES = Path(__file__).resolve().parent / "static" / "pictures"
DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9-]*[a-z0-9])?\.)+[a-z]([a-z0-9-]*[a-z0-9])")
ID = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
OWN = "own-"  # begins the id of what a person made in the app, and of nothing built in
# Under these endings, unrelated owners have their sites.
SHARED_ENDING = re.compile(r"(ac|co|com|edu|gob|gov|gouv|go|mil|ne|net|nom|or|org|sch)\.[a-z]{2}")


class ProfileError(Exception):
    """A mistake in a profile or a list of domains, in words for its author."""


def read_domains(path: Path) -> list[str]:
    """One domain per line; "#" starts a comment."""
    lines = (line.split("#", 1)[0].strip() for line in path.read_text().splitlines())
    return [line for line in lines if line]


def read_list(text: str) -> tuple[list[str], list[str]]:
    """The domains in what a person typed or uploaded, one per line, and what is wrong
    with the lines that are none."""
    domains, wrong = [], []
    for number, line in enumerate(text.splitlines(), 1):
        entry = line.split("#", 1)[0].strip().strip("\ufeff").rstrip(",;")
        if not entry:
            continue
        # As a browser or a block list writes it
        name = re.sub(r"^([a-z][a-z0-9+.-]*://|\|\|)", "", entry.lower()).removeprefix("*.")
        name, _, rest = name.removesuffix("^").partition("/")
        name = re.sub(r":\d+$", "", name).rstrip(".")
        shown = f"Line {number}, {entry[:60]}"
        if not DOMAIN.fullmatch(name):
            wrong.append(f"{shown}: not a domain such as example.com")
        elif SHARED_ENDING.fullmatch(name):
            wrong.append(f"{shown}: too many unrelated sites end in this")
        elif rest:
            wrong.append(f"{shown}: one page cannot be listed, only the whole site, {name}")
        else:
            domains.append(name)
    return list(dict.fromkeys(domains)), wrong


def covers(listed: Iterable[str], domain: str) -> str | None:
    """The entry in `listed` that includes `domain`, which may be itself."""
    labels = domain.split(".")
    return next((above for i in range(len(labels)) if (above := ".".join(labels[i:])) in listed), None)


def whitelist(domains: Iterable[str], devices: str, safe_search: bool = True) -> list[str]:
    """Block every name for `devices` except `domains` and their subdomains.

    `devices` is a rule modifier that selects them, such as ctag=user_child.

    A single $denyallow block rule, not @@ exceptions: exceptions would also
    switch off the ad blocklist, safe search and blocked services for the listed
    names. dnstype=~CNAME keeps the rule off CNAME targets in answers, so a
    listed name may point at any CDN; the other blocklists still see them.

    An entry includes its subdomains, so listing google.com would open every
    Google service. When www.google.com is listed, a second rule answers the
    bare name alone, with Google's safe search address unless that is off.

    $important keeps an allow rule in AdGuard, such as one for a site that its ad
    list breaks, from opening that site here. An allow rule with $important, which
    AdGuard's Unblock button writes, and AdGuard's allowlists still win.
    """
    listed = set(domains)
    names = "|".join(sorted(d for d in listed if not covers(listed, d.partition(".")[2])))
    rules = [f"*${devices},{f'denyallow={names},' if names else ''}dnstype=~CNAME,important"]
    if "www.google.com" in listed:
        rules.append(f"|google.com^${devices},dnsrewrite=NOERROR;CNAME;{'forcesafesearch' if safe_search else 'www'}.google.com")
    return rules


@dataclass(frozen=True)
class Service:
    """Domains under a name, for profiles to allow or to block."""
    id: str
    name: str
    domains: tuple[str, ...]

    @property
    def own(self) -> bool:
        return self.id.startswith(OWN)


@dataclass(frozen=True)
class Profile:
    """`only` is None when everything opens. `block_services` are AdGuard's, by their
    names there. `lists` and `services` follow AdGuard or are off. The last three are
    None to follow AdGuard."""
    id: str
    name: str
    says: str
    color: str
    picture: str | None
    only: tuple[Service, ...] | None
    blocks: tuple[Service, ...]
    block_services: tuple[str, ...]
    lists: bool
    services: bool
    adult: bool | None
    malware: bool | None
    safe_search: bool | None

    @property
    def has_rules(self) -> bool:
        return self.only is not None or bool(self.blocks or self.block_services)

    @property
    def filtering(self) -> bool:
        """AdGuard's switch for all its rules, ours among them."""
        return self.lists or self.has_rules

    @property
    def follows(self) -> bool:
        """True if AdGuard's global settings apply to it as they are."""
        return self.lists and self.adult is self.malware is self.safe_search is None

    def rules(self, tag: str, services: dict[str, list[str]]) -> list[str]:
        """Its AdGuard rules, for devices with `tag`. `services` has AdGuard's own
        rules for each service it knows. All have $important, see whitelist()."""
        devices = f"ctag={tag}"
        # Without AdGuard's lists: this wins over their rules, and $important over this.
        # AdGuard then looks no further, at services, adult sites or safe search.
        rules = [] if self.lists else [f"@@*${devices}"]
        if self.only is not None:
            rules += whitelist((d for s in self.only for d in s.domains), devices, self.safe_search is not False)
        rules += [f"||{domain}^${devices},important" for s in self.blocks for domain in s.domains]
        rules += [f"{rule}{',' if '$' in rule else '$'}{devices},important"
                  for service in self.block_services for rule in services.get(service, [])]
        return rules

    def look(self) -> dict:
        """What the pages need to show it."""
        return {"id": self.id, "name": self.name, "says": self.says, "color": self.color, "own": self.id.startswith(OWN),
                "picture": self.picture and f"/pictures/{self.picture}.svg"}


@dataclass(frozen=True)
class Profiles:
    """The profiles, with the services that they can allow or block."""
    default: str
    by_id: dict[str, Profile]
    allowed: dict[str, Service] = field(default_factory=dict)
    blocked: dict[str, Service] = field(default_factory=dict)
    start: tuple[str, ...] = ()  # what a new profile in which everything else is blocked allows at first

    @classmethod
    def load(cls, path: Path = FILE) -> Profiles:
        try:
            data = json.loads(path.read_text())
        except OSError as exc:
            raise ProfileError(f"cannot read {path}: {exc.strerror}") from exc
        except ValueError as exc:
            raise ProfileError(f"{path} is not JSON: {exc}") from exc
        sites = read_sites()
        try:
            return cls.parse(data, sites)
        except ProfileError as exc:
            raise ProfileError(f"{path}: {exc}") from exc

    @classmethod
    def parse(cls, data: object, sites: dict[str, Service]) -> Profiles:
        fields = Fields(data, "the file")
        default, entries, start = fields.text("default"), fields.take("profiles", list, None), fields.take("start", list, [])
        fields.done()
        if unknown := [s for s in start if s not in sites]:
            raise ProfileError(f'"start" has {unknown[0]!r}, which is no folder in sites/')
        if len(entries or []) < 2:
            raise ProfileError('"profiles" needs at least two profiles')
        profiles = [parse_profile(entry, f"profile {i}", sites) for i, entry in enumerate(entries, 1)]
        for what in ("id", "name"):
            values = [getattr(p, what).casefold() for p in profiles]
            if twice := {v for v in values if values.count(v) > 1}:
                raise ProfileError(f'two profiles have the {what} "{twice.pop()}"')
        by_id = {p.id: p for p in profiles}
        if default not in by_id:
            raise ProfileError(f'"default" is "{default}", which is no profile\'s id')
        return cls(default, by_id, sites | {s.id: s for p in profiles for s in p.only or ()},
                   {s.id: s for p in profiles for s in p.blocks}, tuple(start))

    def with_own(self, own: dict[str, list[dict]]) -> Profiles:
        """These, and what a person made in the app."""
        allowed, blocked = (built_in | {s["id"]: Service(s["id"], s["name"], tuple(s["domains"])) for s in own[kind]}
                            for kind, built_in in (("allowed", self.allowed), ("blocked", self.blocked)))
        profiles = [parse_own(p, allowed, blocked) for p in own["profiles"]]
        return Profiles(self.default, self.by_id | {p.id: p for p in profiles}, allowed, blocked, self.start)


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


def read_sites() -> dict[str, Service]:
    """The folders in sites/. The first line of a list is the site's name."""
    found = {}
    for path in sorted(SITES.glob("*/domains.txt")):
        key, where = path.parent.name, f"sites/{path.parent.name}/domains.txt"
        if not ID.fullmatch(key) or key.startswith(OWN):
            raise ProfileError(f"{where}: a folder's name may have small letters, digits and single hyphens, and not begin with {OWN}")
        if not (domains := read_domains(path)):
            raise ProfileError(f"{where}: no domains")
        name = path.read_text().split("\n", 1)[0].removeprefix("#").strip()
        found[key] = Service(key, name, check_domains(domains, where))
    return found


def parse_site(entry: object, where: str, profile: str, sites: dict[str, Service]) -> Service:
    """A folder in sites/, or a site written out in place."""
    if isinstance(entry, str):
        if entry not in sites:
            raise ProfileError(f'{where}: there is no site list "{entry}" in sites/, only {", ".join(sites)}')
        return sites[entry]
    fields = Fields(entry, f'{where}, in "only"')
    name, domains = fields.text("name"), fields.take("domains", list, [])
    fields.done()
    where = f'{where}, site "{name}"'
    if not domains:
        raise ProfileError(f"{where}: no domains")
    # Two hyphens: no folder has that
    return Service(f"{profile}--{hashlib.sha256(name.encode()).hexdigest()[:8]}", name, check_domains(domains, where))


def parse_profile(entry: object, where: str, sites: dict[str, Service]) -> Profile:
    fields = Fields(entry, where)
    key = fields.text("id")
    fields.where = where = f'profile "{key}"'
    if not ID.fullmatch(key) or key.startswith(OWN):
        raise fields.wrong(f'"id" may have small letters, digits and single hyphens, and not begin with {OWN}')
    color, picture = fields.text("color"), fields.take("picture", str, None)
    if not re.fullmatch(r"#[0-9a-f]{6}", color):
        raise fields.wrong('"color" must look like "#17594a"')
    if picture is not None and picture not in pictures():
        raise fields.wrong(f'"picture" must be one of {", ".join(pictures())}')
    name, only = fields.text("name", 24), fields.take("only", list, None)
    services = fields.take("block_services", list, [])
    if not all(isinstance(s, str) for s in services):
        raise fields.wrong('"block_services" must be a list of names')
    follow = {name: fields.take(name, bool, None) for name in ("lists", "services", "adult", "malware", "safe_search")}
    for part in ("lists", "services"):
        if follow[part] is True:
            raise fields.wrong(f'"{part}" can only be false; leave it out to follow AdGuard')
        follow[part] = follow[part] is None
    blocks = check_domains(fields.take("block_sites", list, []), f'{where}, "block_sites"')
    profile = Profile(
        id=key, name=name, says=fields.text("says", 120), color=color, picture=picture,
        only=None if only is None else tuple(parse_site(s, where, key, sites) for s in only),
        blocks=(Service(f"{key}--blocked", f"Sites blocked in {name}", blocks),) if blocks else (),
        block_services=tuple(services), **follow)
    fields.done()
    if not whole(profile):
        raise fields.wrong('with "lists": false and any of "only", "block_sites" or "block_services", '
                           '"services", "adult", "malware" and "safe_search" must be false too')
    return profile


def whole(p: Profile) -> bool:
    """False for what AdGuard cannot do: leave out its lists alone, beside rules of ours."""
    return p.lists or not p.has_rules or (p.services, p.adult, p.malware, p.safe_search) == (False,) * 4


def pictures() -> list[str]:
    return sorted(p.stem for p in PICTURES.glob("*.svg"))


def parse_own(data: dict, allowed: dict[str, Service], blocked: dict[str, Service]) -> Profile:
    """A profile made in the app, as server.py keeps it. A version may lack the picture
    that another had."""
    only = data["only"]
    profile = Profile(
        id=data["id"], name=data["name"], says=data["says"], color=data["color"],
        picture=data["picture"] if data["picture"] in pictures() else None,
        only=None if only is None else tuple(allowed[i] for i in only), blocks=tuple(blocked[i] for i in data["blocks"]),
        block_services=tuple(data["block_services"]),
        **{part: data["layer"][part] for part in ("lists", "services", "adult", "malware", "safe_search")})
    if profile.says:
        return profile
    if profile.only is not None:
        says = {0: "Nothing opens.", 1: f"Only {profile.only[0].name if profile.only else ''} opens."}.get(
            len(profile.only), f"Only {len(profile.only)} services open.")
    else:
        says = "Everything opens, except what is blocked." if profile.lists or profile.has_rules else "Everything opens."
    return replace(profile, says=says)
