"""Publish plain-domain exports of the configured AdGuard registry feeds."""

from pathlib import Path
import re
from tempfile import TemporaryDirectory
import time
from urllib.error import HTTPError, URLError
from urllib.request import urlopen


REGISTRY = "https://adguardteam.github.io/HostlistsRegistry/assets"
RAW_BLOCKLISTS = "https://raw.githubusercontent.com/Hoffi-Flex/IPLists/main/blocklists"
LISTS = {
    "adguard-dns-filter": (1, "AdGuard DNS filter"),
    "phishing-army": (18, "Phishing Army"),
    "oisd-small": (5, "OISD Blocklist Small"),
    "shadowwhisperer-malware": (42, "ShadowWhisperer's Malware List"),
    "phishing-url-blocklist": (30, "Phishing URL Blocklist (PhishTank and OpenPhish)"),
    "hacked-malware-websites": (9, "The Big List of Hacked Malware Web Sites"),
    "dandelion-sprout-anti-malware": (12, "Dandelion Sprout's Anti-Malware List"),
    "ublock-badware-risks": (50, "uBlock₀ filters – Badware risks"),
    "urlhaus": (11, "Malicious URL Blocklist (URLHaus)"),
    "stalkerware-indicators": (31, "Stalkerware Indicators List"),
}
PART_SIZE = 100_000
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def download(filter_id):
    url = f"{REGISTRY}/filter_{filter_id}.txt"
    for attempt in range(3):
        try:
            with urlopen(url, timeout=30) as response:
                return response.read().decode("utf-8-sig")
        except (URLError, TimeoutError) as error:
            if attempt == 2 or (
                isinstance(error, HTTPError)
                and error.code not in {408, 429, 500, 502, 503, 504}
            ):
                raise RuntimeError(f"Could not fetch {url}: {error}") from error
            time.sleep(2 ** attempt)


def domain(rule):
    if rule.startswith("||") and rule.endswith("^"):
        rule = rule[2:-1]
    if rule.endswith("."):
        rule = rule[:-1]
    if rule.isascii():
        name = rule.lower()
    else:
        try:
            name = rule.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(label) for label in labels):
        return None
    if labels[-1].isdigit():
        return None
    return name


def suffixes(name):
    yield name
    while "." in name:
        name = name.split(".", 1)[1]
        yield name


def convert(contents):
    candidates = set()
    exceptions = set()
    disabled_rules = set()
    for line in contents.splitlines():
        rule = line.strip()
        if not rule or rule.startswith(("!", "#", "[")):
            continue
        if rule.startswith("@@"):
            name = domain(rule[2:])
            if name:
                exceptions.add(name)
            continue
        base, _, modifiers = rule.partition("$")
        if "badfilter" in modifiers.split(","):
            remaining = [modifier for modifier in modifiers.split(",") if modifier != "badfilter"]
            if not remaining:
                disabled_rules.add(base.lower())
            continue
        if modifiers:
            continue
        fields = rule.split("#", 1)[0].split()
        if len(fields) >= 2 and fields[0] in {"0.0.0.0", "127.0.0.1", "::"}:
            candidates.update((field.lower(), name) for field in fields[1:] if (name := domain(field)))
        elif (name := domain(rule)):
            candidates.add((rule.lower(), name))

    exception_parents = {parent for name in exceptions for parent in suffixes(name)}
    return sorted({
        name for rule, name in candidates
        if rule not in disabled_rules
        and name not in exception_parents
        and exceptions.isdisjoint(suffixes(name))
    })


README_INTRO = """# Ad blocklists

These plain-text lists refresh daily at 05:17 UTC. Each file contains one
domain per line. The exports omit complex AdGuard exceptions and conditional
rules. UniFi determines how the entries match subdomains.

In UniFi Network, create a Network List with type **Domain** and source
**Dynamic**. Copy a link address from the **UniFi import** column into UniFi, then select
**Import Now**. Use the resulting list as the destination of a block policy
for the clients you want to filter. For oversized lists, create a separate
Dynamic Network List for each numbered part and use all parts in your
block policies. Each part contains at most 100,000 domains. Check the
imported counts on your gateway.
"""


def render_readme(part_counts):
    rows = [
        "| List | Complete file | UniFi import | Upstream |",
        "| --- | --- | --- | --- |",
    ]
    for slug, (filter_id, name) in LISTS.items():
        complete = f"{RAW_BLOCKLISTS}/{slug}.txt"
        links = ", ".join(
            f"[Part {part}]({RAW_BLOCKLISTS}/{slug}-part-{part:02}.txt)"
            for part in range(1, part_counts[slug] + 1)
        ) or f"[Import]({complete})"
        source = f"[Filter {filter_id}]({REGISTRY}/filter_{filter_id}.txt)"
        rows.append(f"| {name} | [Complete]({complete}) | {links} | {source} |")
    return README_INTRO + "\n" + "\n".join(rows) + "\n"


def refresh(folder):
    with TemporaryDirectory(dir=folder.parent) as temp:
        staging = Path(temp)
        part_counts = {}
        for slug, (filter_id, _) in LISTS.items():
            domains = convert(download(filter_id))
            if not domains:
                raise ValueError(f"{slug}: feed returned no exportable domains")
            (staging / f"{slug}.txt").write_text("\n".join(domains) + "\n", encoding="ascii")
            part_counts[slug] = 0
            if len(domains) > PART_SIZE:
                for part, start in enumerate(range(0, len(domains), PART_SIZE), start=1):
                    part_counts[slug] = part
                    content = "\n".join(domains[start:start + PART_SIZE]) + "\n"
                    (staging / f"{slug}-part-{part:02}.txt").write_text(content, encoding="ascii")
            print(f"{slug}: {len(domains)} domains")

        (staging / "README.md").write_text(render_readme(part_counts), encoding="utf-8")

        folder.mkdir(exist_ok=True)
        generated = {path.name for path in staging.iterdir()}
        for name in sorted(generated):
            (staging / name).replace(folder / name)
        for slug in LISTS:
            for path in folder.glob(f"{slug}-part-*.txt"):
                if re.fullmatch(r"[0-9]{2,}", path.stem.removeprefix(f"{slug}-part-")) and path.name not in generated:
                    path.unlink()


if __name__ == "__main__":
    refresh(Path(__file__).resolve().parents[1] / "blocklists")
