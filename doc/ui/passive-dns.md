# Passive DNS

What a Passive DNS saw for a hostname or an IP over time: every answer (A, AAAA, CNAME,
NS, MX…), when it was first and last seen, how many times. Module **CIRCLPDNS**
(`lookyloo/modules/circlpdns.py`, `pypdns`), off until it has credentials:

```json
"CIRCLPDNS": {"url": "https://www.circl.lu/pdns/query", "user": "…", "password": "…"}
```

`url` is required, CIRCL Passive DNS (https://www.circl.lu/services/passive-dns/) in
`config/modules.json.sample`: any server speaking the Passive DNS Common Output Format
(https://datatracker.ietf.org/doc/html/draft-dulaunoy-dnsop-passive-dns-cof) and its HTTP
API can be used, a self-hosted one for instance.

## The tables

A vitrine table, `pdns_table(query, live)` of
`macros/pdns.html`, filled by `js/components/pdns.js` (loaded by `layouts/main.html`; it
loads vitrine only when such a table is on the page, also in panels opened later) from
`/pdns_records/<query>?live=1` (`pdns_records` in `website/web/__init__.py`): the records
as JSON, newest first, with the links each value can have on this instance. A live
query comes one page at a time (`CIRCLPDNS.get_passivedns_page`, 100 records, 10 s at
most, `page_size` / `page_timeout` of the module): the server cannot filter by date, all
the records of a busy IP or domain would outlast the timeout of the web worker. The JSON
gives `next`, the cursor of the next page (none: the last one); *Load more records* under
the table asks it (`&cursor=`), the label says `(100+)` while there are more. Each page
is kept for the day (`circl_pypdns/pdns_pages/`, the older days removed): the same page
again is not asked to the server. `get_passivedns` (the API, the Historical lookups) is
unchanged.

| Column | Shown |
|---|---|
| Type | a coloured chip (A, AAAA, CNAME, NS, MX, PTR…) |
| Name, Value | the value (copy), then *Other captures* (its page in the side panel); for an IP only, *Whois* (UniversalWhois) and *BGP Ranking* (BGPRanking) when this instance has them |
| First seen, Last seen | 2026-11-28 and "3 days ago", the full date in the tooltip |
| Seen | the count of the server |

Where: the **DNS** tab of the details of a node (last, after the chain of CNAMEs
and the queries of Lookyloo), the page of a hostname and of an IP, and Capture › Historical
lookups (`live=False`: the last lookup kept by the module for each hostname of the
redirects).
On the pages of a hostname and of an IP the section is folded
(`pivot_section(..., folded=True)` of `macros/investigate.html`, a `<details>`): a busy
value has hundreds of records, the captures with it would be far below. Its title opens
it; the table is filled on load all the same.

The former DataTables table (`CIRCL_pdns_table`, `POST /tables/CIRCL_pdns_table/<q>`) is
no longer used by these pages. In it, the hostname of an A / AAAA record was the link to
the page of an IP; the IP (rdata) is now.
