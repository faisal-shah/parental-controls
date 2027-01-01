"""Profiles, and the services they are made of: what a device may open. The built-in
ones come from profiles.json and sites/, a person's own from the app's state. Both
are checked here and turned into AdGuard rules. docs/profiles.md describes them.

The only place that builds rules, for the app and for the lab.
"""

from __future__ import annotations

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
OWN = "own-"  # begins the id of what a person made in the app, and of nothing built in
# The parts of AdGuard that a profile can leave out, as they are when it follows AdGuard
FOLLOWS = {"lists": True, "services": True, "adult": None, "malware": None, "safe_search": None}
FIELDS = {"id", "name", "says", "color", "picture", "only", "blocks", "block_services", "layer"}
# Under these endings, unrelated owners have their sites.
SHARED_ENDING = re.compile(r"(ac|co|com|edu|gob|gov|gouv|go|mil|ne|net|nom|or|org|sch)\.[a-z]{2}")


class ProfileError(Exception):
    """A mistake in a profile or a list of domains, in words for its author."""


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
        """Those that come with the app. A mistake in them stops an update before it begins."""
        try:
            data, sites = json.loads(path.read_text()), read_sites()
            if unknown := [x for p in data["profiles"] for x in (*p.keys() - FIELDS, *p.get("layer", {}).keys() - FOLLOWS.keys())]:
                raise ProfileError(f'{path}: unknown setting "{unknown[0]}"')
            by_id = {entry["id"]: parse(entry, sites, {}) for entry in data["profiles"]}
            return cls(by_id[data["default"]].id, by_id, sites, start=tuple(sites[i].id for i in data["start"]))
        except OSError as exc:
            raise ProfileError(f"cannot read {exc.filename}: {exc.strerror}") from exc
        except KeyError as exc:
            raise ProfileError(f"{path}: there is no {exc}") from exc
        except ValueError as exc:
            raise ProfileError(f"{path}: {exc}") from exc

    def with_own(self, own: dict[str, list[dict]]) -> Profiles:
        """These, and what a person made in the app."""
        allowed, blocked = (built_in | {s["id"]: Service(s["id"], s["name"], tuple(s["domains"])) for s in own[kind]}
                            for kind, built_in in (("allowed", self.allowed), ("blocked", self.blocked)))
        return Profiles(self.default, self.by_id | {p["id"]: parse(p, allowed, blocked) for p in own["profiles"]}, allowed, blocked, self.start)


def read_sites() -> dict[str, Service]:
    """The folders in sites/. The first line of a list is the site's name."""
    found = {}
    for path in sorted(SITES.glob("*/domains.txt")):
        domains, wrong = read_list(path.read_text())
        if wrong or not domains:
            raise ValueError(f"{path}: {wrong[0] if wrong else 'no domains'}")
        name = path.read_text().split("\n", 1)[0].removeprefix("#").strip()
        found[path.parent.name] = Service(path.parent.name, name, tuple(domains))
    return found


def pictures() -> list[str]:
    return sorted(p.stem for p in PICTURES.glob("*.svg"))


def parse(data: dict, allowed: dict[str, Service], blocked: dict[str, Service]) -> Profile:
    """A profile as profiles.json has it, or as the app keeps one that a person made. What
    is left out follows AdGuard. A version may lack the picture that another had."""
    only, layer = data.get("only"), FOLLOWS | data.get("layer", {})
    if not layer["lists"]:  # AdGuard cannot leave out its lists alone, beside rules of ours
        layer = dict.fromkeys(FOLLOWS, False)
    profile = Profile(
        id=data["id"], name=data["name"], says=data["says"], color=data["color"],
        picture=data["picture"] if data.get("picture") in pictures() else None,
        only=None if only is None else tuple(allowed[i] for i in only), blocks=tuple(blocked[i] for i in data.get("blocks", ())),
        block_services=tuple(data.get("block_services", ())), **layer)
    if profile.says:
        return profile
    if profile.only is not None:
        says = {0: "Nothing opens.", 1: f"Only {profile.only[0].name if profile.only else ''} opens."}.get(
            len(profile.only), f"Only {len(profile.only)} services open.")
    else:
        says = "Everything opens, except what is blocked." if profile.lists or profile.has_rules else "Everything opens."
    return replace(profile, says=says)
