"""What a person makes in the app: profiles, and services to allow or to block.

They are kept in the app's state, in the form of EMPTY. Everything here works on such
a dictionary and on the profiles that come with the app; server.py saves the result
and gives it to AdGuard. Whatever a page or a file sends is checked here.
"""

from __future__ import annotations

import copy
import re
import secrets

import profiles
from profiles import OWN, Profile, ProfileError, Profiles

EMPTY = {"profiles": [], "allowed": [], "blocked": []}
KINDS = ("allowed", "blocked")
WORDS = {"profiles": "profile", "allowed": "allowed service", "blocked": "blocked service"}
LAYER = ("lists", "services", "adult", "malware", "safe_search")  # the parts of AdGuard that a profile follows or not
MOST = 100  # of each kind
MOST_DOMAINS = 10_000  # together: AdGuard reads them all at each change
FORMAT = 1  # of the file with all of them


def new_id() -> str:
    return OWN + secrets.token_hex(4)


def clean(value: object, longest: int, what: str) -> str:
    text = " ".join(str(value or "").split())
    if not 1 <= len(text) <= longest:
        raise ProfileError(f"Give the {what} a name of 1 to {longest} letters")
    return text


def place(items: list[dict], item: dict, kind: str) -> None:
    """Put it where the one with its id is, or at the end."""
    at = next((i for i, other in enumerate(items) if other["id"] == item["id"]), None)
    if at is not None:
        items[at] = item
    elif len(items) >= MOST:
        raise ProfileError(f"There is room for {MOST} of these. Delete a {WORDS[kind]} that you do not need.")
    else:
        items.append(item)


def taken(name: str, others: object, kind: str, key: str | None) -> None:
    if any(o.name.casefold() == name.casefold() and o.id != key for o in others):
        raise ProfileError(f"There is already a {WORDS[kind]} called {name}")


def known(own: dict, kind: str, key: object) -> str | None:
    """The id of one to change, or None for a new one."""
    if key is None or any(item["id"] == key for item in own[kind]):
        return key
    raise ProfileError(f"That {WORDS[kind]} is no longer there. It may have been deleted on another phone.")


def service(data: dict, key: str) -> dict:
    name = clean(data.get("name"), 40, "service")
    domains, wrong = profiles.read_list("\n".join(map(str, data["domains"])))
    if wrong:
        raise ProfileError(wrong[0])
    if not domains:
        raise ProfileError("Add at least one domain")
    return {"id": key, "name": name, "domains": domains}


def put_service(own: dict, there: Profiles, kind: str, data: dict) -> None:
    key = known(own, kind, data.get("id"))
    item = service(data, key or new_id())
    taken(item["name"], getattr(there, kind).values(), kind, key)
    place(own[kind], item, kind)
    enough(own)


def enough(own: dict) -> None:
    if sum(len(s["domains"]) for kind in KINDS for s in own[kind]) > MOST_DOMAINS:
        raise ProfileError(f"All your services together can have {MOST_DOMAINS:,} domains, and this is more")


def draft(data: dict, there: Profiles, adguard: set[str] | None) -> dict:
    """What a profile does, checked: all of it but its name. `adguard` has the services
    that AdGuard knows, or is None to take any. One that it no longer knows can stay."""
    only, blocks, services, layer = (data[k] for k in ("only", "blocks", "block_services", "layer"))
    before = there.by_id.get(data.get("id"))
    if not all(type(x) is list and all(type(i) is str for i in x) for x in (only or [], blocks, services)):
        raise ProfileError("The services must be lists of names")
    if set(only or ()) - there.allowed.keys() or set(blocks) - there.blocked.keys():
        raise ProfileError("A service that this profile uses is no longer there. Open the profile again.")
    if adguard is not None and (gone := set(services) - adguard - set(before.block_services if before else ())):
        raise ProfileError(f"AdGuard knows no service called {', '.join(sorted(gone))}")
    lists = layer["lists"] is True
    parts = {"lists": lists, "services": lists and layer["services"] is True,
             **{k: layer[k] if lists and layer[k] in (None, True) else False for k in LAYER[2:]}}
    return {"only": None if only is None else list(dict.fromkeys(only)), "blocks": list(dict.fromkeys(blocks)),
            "block_services": sorted(set(services)), "layer": parts}


def profile(data: dict, key: str, there: Profiles, adguard: set[str] | None) -> dict:
    name, says = clean(data.get("name"), 24, "profile"), " ".join(str(data.get("says") or "").split())
    if len(says) > 120:
        raise ProfileError("The description can have at most 120 letters")
    if not re.fullmatch(r"#[0-9a-f]{6}", str(data["color"])) or data["picture"] not in (None, *profiles.pictures()):
        raise ProfileError("Choose a colour and a picture")
    return {"id": key, "name": name, "says": says, "color": data["color"], "picture": data["picture"], **draft(data, there, adguard)}


def put_profile(own: dict, there: Profiles, data: dict, adguard: set[str]) -> None:
    key = known(own, "profiles", data.get("id"))
    item = profile(data, key or new_id(), there, adguard)
    taken(item["name"], there.by_id.values(), "profiles", key)
    place(own["profiles"], item, "profiles")


def users(there: Profiles, kind: str, key: str) -> list[str]:
    """The profiles that use a service."""
    return [p.name for p in there.by_id.values() if any(s.id == key for s in ((p.only or ()) if kind == "allowed" else p.blocks))]


def remove(own: dict, there: Profiles, kind: str, key: object) -> None:
    if not known(own, kind, key):
        raise ProfileError("nothing to delete")
    if kind in KINDS and (names := users(there, kind, key)):
        raise ProfileError(f"{' and '.join(names)} {'use' if len(names) > 1 else 'uses'} this. Take it out there first.")
    own[kind] = [item for item in own[kind] if item["id"] != key]


# A service that comes with the app may be gone in another version. A copy of each that
# a person's profile uses is kept, to go on with as their own.

def references(own: dict) -> dict[str, set[str]]:
    return {"allowed": {i for p in own["profiles"] for i in p["only"] or ()}, "blocked": {i for p in own["profiles"] for i in p["blocks"]}}


def keep(own: dict, there: Profiles) -> dict[str, list[dict]]:
    return {kind: [{"id": i, "name": getattr(there, kind)[i].name, "domains": list(getattr(there, kind)[i].domains)}
                   for i in sorted(ids) if not i.startswith(OWN)] for kind, ids in references(own).items()}


def adopt(own: dict, kept: dict[str, list[dict]], built_in: Profiles) -> list[str]:
    """Make those a person's own that are used and that this version lacks. Returns their names."""
    names = []
    for kind, ids in references(own).items():
        copies = {s["id"]: s for s in kept[kind]}
        for old in sorted(ids - getattr(built_in, kind).keys() - {s["id"] for s in own[kind]}):
            new, was = new_id(), copies[old]
            own[kind].append({**was, "id": new, "name": free_name(was["name"], own[kind], getattr(built_in, kind).values())})
            names.append(was["name"])
            for p in own["profiles"]:
                field = "only" if kind == "allowed" else "blocks"
                if p[field]:
                    p[field] = [new if i == old else i for i in p[field]]
    return names


def free_name(name: str, own: list[dict], built_in: object, longest: int = 40) -> str:
    used = {s["name"].casefold() for s in own} | {s.name.casefold() for s in built_in}
    wanted, n = name, 1
    while wanted.casefold() in used:
        n += 1
        wanted = f"{name[:longest - 4]} {n}"
    return wanted


# All of them in one file, to keep elsewhere

def save_all(own: dict, kept: dict) -> dict:
    return {"adguard-profiles": FORMAT, **own, "built_in": kept}


def restore_all(own: dict, built_in: Profiles, data: object) -> None:
    """Add what the file has. One that is here too becomes as it is in the file."""
    if not isinstance(data, dict) or data.get("adguard-profiles") != FORMAT:
        raise ProfileError("This is not a file that this app has saved")

    def put(kind: str, item: dict) -> None:
        there = built_in.by_id if kind == "profiles" else getattr(built_in, kind)
        others = [i for i in own[kind] if i["id"] != item["id"]]
        item["name"] = free_name(item["name"], others, there.values(), 24 if kind == "profiles" else 40)
        place(own[kind], item, kind)

    try:
        if any(not re.fullmatch(OWN + "[0-9a-f]+", item["id"]) for kind in EMPTY for item in data[kind]):
            raise ProfileError("This file is damaged")
        for kind in KINDS:
            for item in data[kind]:
                put(kind, service(item, item["id"]))
        incoming = {**own, "profiles": copy.deepcopy(data["profiles"])}
        adopt(incoming, data["built_in"], built_in)
        there = built_in.with_own({**own, "profiles": []})
        for item in incoming["profiles"]:
            put("profiles", profile(item, item["id"], there, None))
        enough(own)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ProfileError("This file is damaged") from exc


def clashes(p: Profile, services: dict[str, dict], house: list[str]) -> list[dict]:
    """What the profile allows and something it blocks still keeps shut. `services` are
    AdGuard's, `house` those that it blocks for every device."""
    blockers = [(s.name, s.domains) for s in p.blocks]
    for i in dict.fromkeys([*p.block_services, *(house if p.services else [])]):
        rules = services.get(i, {"name": i, "rules": []})
        blockers.append((rules["name"], [m[1] for r in rules["rules"] if (m := re.match(r"\|\|([a-z0-9.-]+)\^", r))]))
    found = []
    for name, shut in blockers:
        shut = set(shut)
        for s in p.only or ():
            if hit := [d for d in s.domains if profiles.covers(shut, d)]:
                found.append({"service": s.name, "by": name, "domains": hit, "all": len(hit) == len(s.domains)})
    return found
