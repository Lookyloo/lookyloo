# Actions next to a value

One look, on every panel of the capture page (details of a node, Analysis, Capture,
pivot pages), for the actions next to a value:

| Action | Look | Icon |
|---|---|---|
| **Other captures** (it was *More info*), **View all captures** (the other captures with the value) | outlined, blue (primary) | search (magnifier) |
| **Whois** (module UniversalWhois, [whois.md](whois.md)) | outlined, grey | globe2 |
| **BGP Ranking** (module BGPRanking, [bgp-ranking.md](bgp-ranking.md)) | outlined, grey, new tab | bar-chart-line |
| Download, Open | outlined, grey | download / box-arrow-in-down-right |
| **Pandora** (module Pandora, shown when it answers: submit the file, its analysis in a new tab) | outlined, grey | shield-check |
| **Copy** | an icon alone after the value; once clicked, a green check for 1.5 s (red if it failed) | clipboard → check-lg |

Outlined buttons: 1 px border, 6 px radius, 0.8 rem, icon 13 px and a word; filled
with their colour on hover and keyboard focus.

Defined once, used everywhere:

- **Our markup** (Jinja): `macros/actions.html` (`action`, `more_info_action`,
  `whois_action`, `bgp_ip_action`, `bgp_asn_action`, `copy_action`), the classes
  `.lk-action`, `.lk-action.is-primary`, `.lk-copy-action` of
  `css/components/actions.css`. `macros/node.html` keeps `more_info_button`,
  `whois_button`, `bgp_button`, `bgp_ip_button` as aliases.
- **The vitrine tables** (shadow DOM, the page styles do not apply):
  `window.lkActions` of `js/components/actions.js` (`button`, `more`, `viewAll`,
  `whois`, `bgp`, `copy`, `icon`), styled inline with the same values and the
  `--lk-*` tokens. `js/capture_panels.js` (`copyButton`, `tableButton`,
  `viewCapturesButton`) and `js/node_panel.js` (`copyButton`, `button`) use it.

Keep `actions.css` and `actions.js` in sync. Both are loaded by `layouts/main.html`.

A More info / View all captures opens its page as a tab of the side panel when the
capture page has the matching panel (`data-lk-panel`, `data-lk-panel-remote`); a new
tab otherwise. The headers hash has its panel (`#hhhDetailsModal`, it opened a new
page); the IP of each URL, the cookie names and *View all captures* of the hostname
of a node too.

Pandora: `pandora_submit()` of `macros/macros.html` (the body of each URL in the Content
tab, the file downloaded by the capture, the page of a resource) and the Resources table
of a node (`pandora` in its rows); the same place as the "Submit to Pandora" of the
former pop-up of a node, after the downloads of the response.
