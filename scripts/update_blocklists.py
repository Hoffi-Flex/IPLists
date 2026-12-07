"""Publish plain-domain exports of the configured AdGuard registry feeds."""

from pathlib import Path
import re
from tempfile import TemporaryDirectory
import time
from urllib.error import HTTPError, URLError
from urllib.request import urlopen


REGISTRY = "https://adguardteam.github.io/HostlistsRegistry/assets"
LISTS = {
    "adguard-dns-filter": 1,
    "phishing-army": 18,
    "oisd-small": 5,
    "shadowwhisperer-malware": 42,
    "phishing-url-blocklist": 30,
    "hacked-malware-websites": 9,
    "dandelion-sprout-anti-malware": 12,
    "ublock-badware-risks": 50,
    "urlhaus": 11,
    "stalkerware-indicators": 31,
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


def refresh(folder):
    with TemporaryDirectory(dir=folder.parent) as temp:
        staging = Path(temp)
        for slug, filter_id in LISTS.items():
            domains = convert(download(filter_id))
            if not domains:
                raise ValueError(f"{slug}: feed returned no exportable domains")
            (staging / f"{slug}.txt").write_text("\n".join(domains) + "\n", encoding="ascii")
            if len(domains) > PART_SIZE:
                for part, start in enumerate(range(0, len(domains), PART_SIZE), start=1):
                    content = "\n".join(domains[start:start + PART_SIZE]) + "\n"
                    (staging / f"{slug}-part-{part:02}.txt").write_text(content, encoding="ascii")
            print(f"{slug}: {len(domains)} domains")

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
