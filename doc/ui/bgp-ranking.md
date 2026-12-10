# BGP Ranking

Links to a [BGP Ranking](https://github.com/D4-project/BGP-Ranking) instance: how much
malicious activity is seen in the networks of an AS. Module **BGPRanking**
(`lookyloo/modules/bgpranking.py`), **disabled by default**:

```json
"BGPRanking": {"enabled": true, "url": "https://bgpranking.circl.lu/"}
```

Nothing is queried by Lookyloo: the web interface only links to the instance (new
tab, `rel="noopener noreferrer"`). When the module is not enabled, **no BGP Ranking
button is shown anywhere** (the helpers below give None).

- **An IP**: its IP lookup, `<url>ipasn?ip=<ip>` (its AS and prefix over time, each AS
  linked to its ranking). `ip_url()`, `bgpranking_ip_url()` in the templates,
  `bgp_ip_button()` in `macros/node.html`. It works for any IP, even when its AS is
  unknown to Lookyloo.
- **An AS**: its ranking, `<url>asn?asn=<number>` (`asn_url()`, `bgpranking_url()`,
  `bgp_button()`); none for AS0 (no AS).

Where:

- details of a node: *Server IP* of each URL, next to More info and Whois;
- details of a node, IPs & DNS tab: under each IP (its IP lookup) and under its AS
  (its ranking);
- Analysis › IP addresses of the capture page: next to *View all captures* and
  *Whois* (`bgp` in the rows of `analysis_rows('ips')`);
- the page of an IP (`/ips/<ip>`, `investigate/ip.html`): in the actions of its header.
