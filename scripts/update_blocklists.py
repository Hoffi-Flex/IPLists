"""Publish plain-domain exports of the configured blocklist feeds."""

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
    "adaway-default": (2, "AdAway Default Blocklist"),
    "durablenapkin-scam": (10, "Scam Blocklist by DurableNapkin"),
    "nocoin": (8, "NoCoin Filter List"),
    "dandelion-sprout-game-console": (6, "Dandelion Sprout's Game Console Adblock List"),
    "perflyst-smart-tv": (7, "Perflyst and Dandelion Sprout's Smart-TV Blocklist"),
    "windowsspyblocker-spy": (23, "WindowsSpyBlocker – Hosts spy rules"),
    "hagezi-anti-piracy": (
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/anti.piracy.txt",
        "Piracy Block",
    ),
    "celenity-lg-tv": ("https://badblock.celenity.dev/abp/lg.txt", "LG TV"),
    "hagezi-samsung-tracker": (61, "HaGeZi's Samsung Tracker Blocklist"),
}
PART_SIZE = 100_000
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def source_url(source):
    return f"{REGISTRY}/filter_{source}.txt" if isinstance(source, int) else source


def download(url):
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


def render_readme(domain_counts):
    rows = [
        "| List | Domains | Complete file | UniFi import | Upstream |",
        "| --- | --- | --- | --- | --- |",
    ]
    for slug, (source, name) in LISTS.items():
        count = domain_counts[slug]
        part_count = (count + PART_SIZE - 1) // PART_SIZE if count > PART_SIZE else 0
        complete = f"{RAW_BLOCKLISTS}/{slug}.txt"
        links = ", ".join(
            f"[Part {part}]({RAW_BLOCKLISTS}/{slug}-part-{part:02}.txt)"
            for part in range(1, part_count + 1)
        ) or f"[Import]({complete})"
        source_label = f"Filter {source}" if isinstance(source, int) else "Source"
        upstream = f"[{source_label}]({source_url(source)})"
        rows.append(f"| {name} | {count:,} | [Complete]({complete}) | {links} | {upstream} |")
    return README_INTRO + "\n" + "\n".join(rows) + "\n"


def refresh(folder):
    with TemporaryDirectory(dir=folder.parent) as temp:
        staging = Path(temp)
        domain_counts = {}
        for slug, (source, _) in LISTS.items():
            domains = convert(download(source_url(source)))
            if not domains:
                raise ValueError(f"{slug}: feed returned no exportable domains")
            (staging / f"{slug}.txt").write_text("\n".join(domains) + "\n", encoding="ascii")
            domain_counts[slug] = len(domains)
            if len(domains) > PART_SIZE:
                for part, start in enumerate(range(0, len(domains), PART_SIZE), start=1):
                    content = "\n".join(domains[start:start + PART_SIZE]) + "\n"
                    (staging / f"{slug}-part-{part:02}.txt").write_text(content, encoding="ascii")
            print(f"{slug}: {len(domains)} domains")

        (staging / "README.md").write_text(render_readme(domain_counts), encoding="utf-8")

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
