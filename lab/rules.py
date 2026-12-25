"""The one place that turns a domain list into AdGuard rules."""

from __future__ import annotations

from pathlib import Path

# Which devices a rule is for. The test browser's lookups come from 127.0.0.1;
# in real use a device in study mode carries AdGuard's user_child tag.
TEST_DEVICE = "client=127.0.0.1"
STUDY_MODE = "ctag=user_child"


def read_domains(path: Path) -> list[str]:
    """One domain per line; "#" starts a comment."""
    lines = (line.split("#", 1)[0].strip() for line in path.read_text().splitlines())
    return [line for line in lines if line]


def whitelist(domains: list[str], devices: str) -> str:
    """Block every name for `devices` except `domains` and their subdomains.

    A single $denyallow block rule, not @@ exceptions: exceptions would also
    switch off the ad blocklist, safe search and blocked services for the listed
    names. dnstype=~CNAME keeps the rule off CNAME targets in answers, so a
    listed name may point at any CDN; the other blocklists still see them.

    An entry includes its subdomains, so listing google.com would open every
    Google service. When www.google.com is listed, a second rule answers the
    bare name alone with Google's safe search address.
    """
    if not domains:
        raise ValueError("an empty domain list would not be a whitelist")
    rules = f"*${devices},denyallow={'|'.join(sorted(domains))},dnstype=~CNAME\n"
    if "www.google.com" in domains:
        rules += (f"|google.com^${devices},"
                  "dnsrewrite=NOERROR;CNAME;forcesafesearch.google.com\n")
    return rules
