# Ad blocklists

These plain-text lists refresh daily at 05:17 UTC. Each file contains one
domain per line. The exports omit complex AdGuard exceptions and conditional
rules. UniFi determines how the entries match subdomains.

In UniFi Network, create a Network List with type **Domain** and source
**Dynamic**. Open a file below, copy its **Raw** URL into UniFi, then select
**Import Now**. Use the resulting list as the destination of a block policy
for the clients you want to filter. For oversized lists, create a separate
Dynamic Network List for each numbered part and use all parts in your
block policies. Each part contains at most 100,000 domains. Check the
imported counts on your gateway.

| List | Complete file | UniFi import | Upstream |
| --- | --- | --- | --- |
| AdGuard DNS filter | [Complete](adguard-dns-filter.txt) | [Part 1](adguard-dns-filter-part-01.txt), [Part 2](adguard-dns-filter-part-02.txt) | [Filter 1](https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt) |
| Phishing Army | [Complete](phishing-army.txt) | [Part 1](phishing-army-part-01.txt), [Part 2](phishing-army-part-02.txt) | [Filter 18](https://adguardteam.github.io/HostlistsRegistry/assets/filter_18.txt) |
| OISD Blocklist Small | [Complete](oisd-small.txt) | [Import](oisd-small.txt) | [Filter 5](https://adguardteam.github.io/HostlistsRegistry/assets/filter_5.txt) |
| ShadowWhisperer's Malware List | [Complete](shadowwhisperer-malware.txt) | [Import](shadowwhisperer-malware.txt) | [Filter 42](https://adguardteam.github.io/HostlistsRegistry/assets/filter_42.txt) |
| Phishing URL Blocklist (PhishTank and OpenPhish) | [Complete](phishing-url-blocklist.txt) | [Import](phishing-url-blocklist.txt) | [Filter 30](https://adguardteam.github.io/HostlistsRegistry/assets/filter_30.txt) |
| The Big List of Hacked Malware Web Sites | [Complete](hacked-malware-websites.txt) | [Import](hacked-malware-websites.txt) | [Filter 9](https://adguardteam.github.io/HostlistsRegistry/assets/filter_9.txt) |
| Dandelion Sprout's Anti-Malware List | [Complete](dandelion-sprout-anti-malware.txt) | [Import](dandelion-sprout-anti-malware.txt) | [Filter 12](https://adguardteam.github.io/HostlistsRegistry/assets/filter_12.txt) |
| uBlock₀ filters – Badware risks | [Complete](ublock-badware-risks.txt) | [Import](ublock-badware-risks.txt) | [Filter 50](https://adguardteam.github.io/HostlistsRegistry/assets/filter_50.txt) |
| Malicious URL Blocklist (URLHaus) | [Complete](urlhaus.txt) | [Import](urlhaus.txt) | [Filter 11](https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt) |
| Stalkerware Indicators List | [Complete](stalkerware-indicators.txt) | [Import](stalkerware-indicators.txt) | [Filter 31](https://adguardteam.github.io/HostlistsRegistry/assets/filter_31.txt) |
