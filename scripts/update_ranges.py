"""Refresh the checked-in IPv4 and IPv6 lists."""
import ipaddress
import json
from pathlib import Path
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import urlopen


def fetch_json(url, **params):
    if params:
        url = f"{url}?{urlencode(params)}"
    for attempt in range(3):
        try:
            with urlopen(url, timeout=30) as response:
                return json.load(response)
        except (URLError, TimeoutError) as error:
            if attempt == 2 or (
                isinstance(error, HTTPError)
                and error.code not in {408, 429, 500, 502, 503, 504}
            ):
                raise RuntimeError(f"Could not fetch {url}: {error}") from error
            time.sleep(2 ** attempt)


def cloudflare():
    response = fetch_json("https://api.cloudflare.com/client/v4/ips")
    if response["success"] is not True:
        raise ValueError("Cloudflare reported an API error")
    return {version: response["result"][f"ipv{version}_cidrs"] for version in (4, 6)}


def hetzner():
    organisation = "ORG-HOA1-RIPE"
    registry = fetch_json(
        "https://rest.db.ripe.net/search.json",
        **{
            "query-string": organisation,
            "inverse-attribute": "org",
            "type-filter": "aut-num",
            "flags": "no-referenced",
        },
    )
    asns = set()
    for obj in registry["objects"]["object"]:
        attributes = obj["attributes"]["attribute"]
        if not any(a["name"] == "org" and a["value"] == organisation for a in attributes):
            raise ValueError("Unexpected organisation in Hetzner ASN lookup")
        asns.add(next(a["value"] for a in attributes if a["name"] == "aut-num"))
    if not asns:
        raise ValueError("Hetzner ASN lookup returned no results")

    families = {4: [], 6: []}
    for asn in sorted(asns):
        response = fetch_json(
            "https://stat.ripe.net/data/announced-prefixes/data.json",
            resource=asn,
            min_peers_seeing=1,
        )
        if response["status"] != "ok" or str(response["data"]["resource"]) != asn[2:]:
            raise ValueError(f"Unexpected RIPEstat response for {asn}")
        data = response["data"]
        for entry in data["prefixes"]:
            if any(window["endtime"] == data["query_endtime"] for window in entry["timelines"]):
                prefix = entry["prefix"]
                families[parse_cidr(prefix).version].append(prefix)
    return families


PROVIDERS = {"cloudflare": cloudflare, "hetzner": hetzner}


def parse_cidr(value):
    prefix_length = value.partition("/")[2] if isinstance(value, str) else ""
    if not prefix_length.isascii() or not prefix_length.isdecimal():
        raise ValueError(f"Expected CIDR with a numeric prefix length: {value!r}")
    return ipaddress.ip_network(value)


def refresh(root):
    outputs = {}
    for provider, fetch in PROVIDERS.items():
        families = fetch()
        for version in (4, 6):
            prefixes = families[version]
            if not isinstance(prefixes, list) or not prefixes:
                raise ValueError(f"{provider}: expected a nonempty IPv{version} list")
            networks = {parse_cidr(prefix) for prefix in prefixes}
            if any(network.version != version for network in networks):
                raise ValueError(f"{provider}: unexpected address family in IPv{version} list")
            sorted_networks = sorted(networks)
            outputs[root / provider / f"ipv{version}.txt"] = "".join(
                f"{network}\n" for network in sorted_networks
            )
            if version == 6:
                outputs[root / provider / "ipv6-expanded.txt"] = "".join(
                    f"{network.network_address.exploded}/{network.prefixlen}\n"
                    for network in sorted_networks
                )

    with tempfile.TemporaryDirectory(dir=root) as staging:
        for index, content in enumerate(outputs.values()):
            (Path(staging) / str(index)).write_text(content, encoding="ascii")
        for index, path in enumerate(outputs):
            path.parent.mkdir(exist_ok=True)
            (Path(staging) / str(index)).replace(path)
            print(f"{path.relative_to(root)}: {len(outputs[path].splitlines())} prefixes")


if __name__ == "__main__":
    refresh(Path(__file__).resolve().parents[1])
