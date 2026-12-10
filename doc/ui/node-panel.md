# Details of a node

A click (or Enter) on a node of the tree opens its details: the hostname and the
URLs loaded from it. They open in a tab of the side panel (see
[side-panel.md](side-panel.md)), or in their own window when the tab is
detached. The page is built with the [vitrine](vitrine.md) components and only
shows data the capture holds: nothing is guessed in the browser.

Files: `templates/tree/hostname_popup.html`, `templates/macros/node.html`,
`static/js/node_panel.js`, `static/css/components/node-panel.css`; routes and
helpers in `website/web/__init__.py` (`hostnode_popup`, `hostnode_summary`,
`hostnode_dns_records`, `har_hostnode`, `urlnode_exchange`) and
`Lookyloo.get_har_entries()` in `lookyloo/lookyloo.py`.

## Layout

- **Header** (`panel_header`, macros/panel.html): the hostname (Unicode, the
  punycode under it), *Locate in tree* (also from a URL opened in a window or a tab of its own: the opener's capture page, or the capture pages of the browser through a `BroadcastChannel`, `lk-locate`), *Other captures* (pivot page of the
  hostname) and a *Download* menu: the URLs, the hashes, the requests of the
  node as a HAR file, the whois of the hostname. Some space above it (`padding-top`
  of `.lk-node.lk-panel`), so it does not stick to the tabs of the side panel.
- No figures (URLs, bodies, IPs, cookies...): the tabs give the same counts.
- No flags row under the header (removed: confusing). The final page and the
  iFrames are marks of their URL; the tabs and the cards say the rest.
- Six tabs: **URLs**, **Resources**, **Cookies**, **Network**, **IPs**, **DNS**. Each tab in a frame (folder tabs, the active one with an accent line on top), the same for the tabs of a URL: easy to see. The content of the tab is a frame joined to the tabs, with no space between them, so the tab opens on it: one frame for all the tabs (`.tab-content`, like the tabs of a URL), it stays when the tab changes, the panes and the tabs change at once (no fade, no transition), so no line comes and goes. No blue *more columns* bar down the right of the tables (`::part(more-indicator)` hidden; a horizontal scroll).
  A tab with nothing in it is not shown: Resources when every response is empty,
  IPs without any address, DNS without DNS answer, CNAME and Passive DNS, Cookies
  when the node has none.

## URLs

A filter field above the cards (`#lk-node-url-filter`, when the node has more
than one URL) keeps the cards whose URL, method, status or type contain every
word typed (`data-lk-filter`, `setupUrlFilter()`), with the count shown.

One card per URL (`<details class="lk-node-url">`). Its summary: HTTPS or not,
method, status (coloured by class, the meaning in its title), path, marks (final
page, iFrame, redirect, POST, cookies, download, WebSocket; the iFrame is a mark
of the URL, not a flag of the node, like the final page), type, size, load time, and a
button that copies the URL. Once the card is open, its summary is its title: the
path bolder and larger, a rule under it. A node with one URL opens it directly; a link to the
page ending in `#<URL node UUID>` opens that URL.

The components of a card are filled **the first time it opens**
(`setupUrl()` in `js/node_panel.js`), so a node with hundreds of URLs stays light:

| Tab | Content |
|-----|---------|
| Request | What the browser sent, each piece of information once (none of the summary of the card: type, size, time). Two cards (`renderExchange()` in `js/node_panel.js`, from the HAR entry), their parts folded by a click on their title (`details.lk-node-section`): **Connection**: server IP (pivot page, whois, BGP Ranking), HTTP headers hash (pivot page), then folded at first (*Port, HTTP version, TLS*): port, HTTP version, TLS, certificate (subject, issuer, validity). **Request**: the method next to the title, the URL (`urlView()`: origin muted, path, each query parameter with its name in the accent colour, fragment muted; copy) cut to 3 lines (*Whole URL* shows the rest), then *URL as a tree* (folded, the count of its query parameters shown; `js/components/url_tree.js`, in the spirit of unfurl: scheme, host and its labels, port, path and its segments, each query parameter decoded, the fragment; a value explained when it is a URL, JSON, Base64 of readable text, a Unix time or a UUID), *Headers* (folded, their count shown), *Posted data* (info, download, its source under *Show the posted data*: a `<vt-json>` tree when it is JSON, whatever its mimetype says), *Cookies sent* (from the index of the capture: the node that set each one; download of the cookies of the request). The parts rendered in the page are tagged `data-lk-to="request"` and moved into the card once the exchange is loaded. |
| Response | What came back. The **Response** card (status, *Headers* folded; the final page with a `<vt-diff>` when the address bar shows another URL, *Redirect* with Locate, *Downloaded file*: tagged `data-lk-to="response"`), then a card for each thing the response brought: **Body** (resource link, SHA-512, other captures, known content, the image itself, Pandora, context form; its source with colours under *Show the body*, a JSON body as a `<vt-json>` tree, never rendered, *Download* next to it; why the source is not shown when it is too large or binary; the embedded resources), **Rendered page** (its source under *Show the rendered HTML*, fetched and coloured the first time it is opened, `setupRemoteSources()`; download of the rendered HTML and of the URLs in it), **iFrames** (folded, their count shown: one line per iFrame with its size, its source shown on demand like the rendered page, a Download), **Cookies received** (third-party, sent later, never sent, from the index of the capture; download of the cookies of the response). In the headers tables, `Cookie` / `Set-Cookie` send to the cookies section of the same tab. No code to replay the request: it would miss the cookies of the capture. The timings are in the Network tab. |
| WebSocket | `<vt-log>`: the messages of the session, with their direction. Only when there are some. |

### Data

- Without a request (`#lk-node-data`, JSON written by `hostnode_summary()`): the
  flags, and per URL its `Set-Cookie` headers and
  WebSocket messages; the DNS records.
- `GET /tree/<capture>/url/<node>/exchange` (`urlnode_exchange`): the HAR entry
  of the URL from the HAR file of the capture (the tree does not keep the
  timings nor all the TLS details), with the bodies kept in the tree when they
  are text or an image of at most 1 MiB (`EXCHANGE_BODY_MAX`). `lookyloo` in the
  answer says why a body is missing (`empty`, `too_large`, `binary`); the panel
  says it under the exchange. While it loads, the eyes of Lookyloo and at least 20 lines in the shape of what comes
  (`lkSkeleton`, see [loader.md](loader.md)) are shown where it will be; the same for
  the Network tab (HAR entries) and the Passive DNS tables.
  The exchange is shown as soon as it arrives (headers only); the body is
  coloured only the first time *Show the body* is opened
  (`deferBody()`), with the eyes (*Colouring the body*) while it is done.
- The HAR file(s) of a capture are read once per worker and kept in memory without
  the bodies (`_read_har_files()` in `lookyloo/lookyloo.py`, LRU of 16 captures, read
  again when a file changes): the Network tab and each exchange then answer in a few
  ms instead of about 0.6 s for a HAR of 50 MB. The first call of a worker also
  loads the tree of the capture (several seconds for a large capture), like every
  page of the capture.
- `GET /tree/<capture>/host/<node>/har` (`har_hostnode`): the HAR entries of all
  the URLs of the node, without bodies.

Both read the HAR file(s) of the capture through `Lookyloo.get_har_entries()`:
a URL node is the entry with the same request URL and start time. Private
captures: the `seed` of the page is passed to both routes, and checked like for
every `/tree/` route.

## Resources

Everything the node loaded in one list (`summary.resources`, built by
`hostnode_summary()`): the body of each URL, then the resources embedded in it.

- Buttons to show one type only (`html`, `js`, `css`, `image`, `json`…), with
  their counts (`setupResources()`); `image` also opens the images.
- **Images** in a `<vt-gallery>`: a grid of small square thumbnails (56px
  minimum, `::part(grid)`, captions hidden in the grid), never blurred since
  they are mostly icons, logos and emojis; inside a `<details>`, hidden at first
  whatever their number: closed, it says how many (*5 images hidden*) with a
  **Show images** button; open, a **Hide** button folds them again
  (`.lk-node-gallery-toggle`, `css/components/node-panel.css`); a viewer on top of the page when one is pressed; served by the route
  `get_ressource_preview` (by hash), `images="same-origin"`.
- A **`<vt-table>`** (same set-up as the tables of the capture panels: sort,
  search with `type:image` / `size:>1000` filters, column chooser, CSV export,
  pagination by 25), rows from `#lk-node-resources-data`, cells built in
  `RESOURCE_COLUMNS` (`js/node_panel.js`) as DOM nodes, values as text: type
  (badge; an image: the image itself next to the mouse while the type is hovered or
  focused, `imagePreview()`, `row.preview` = `get_ressource_preview`, loaded only
  then), name (the full URL in its title) and mimetype, *Known* / *Known
  malicious*, size, number of other captures (opens the resource page), SHA-512
  in full (wrapped on several lines, never cut) with a copy button, and the actions **More info** (resource page in a tab of
  the side panel), **Open** (the URLs tab, the card of the URL that loaded it, on
  its Exchange tab, at the content) and **Download** (a GET for a body, a POST of the hash for an
  embedded resource, route `get_ressource`). The type buttons filter the table
  (`table.data`) and the gallery.

The page takes the whole width of the panel or the window (no centred
`.container`).

## Cookies

Only when the node has cookies (no tab otherwise). Every cookie of the node in one `<vt-table>` (`#lk-node-cookies`, rows built in the
template from the index of the capture, `setupNodeCookies()`): one row per cookie,
URL and direction (sent; received: third party, sent later, never sent), the other
nodes (where it was set, or where it was sent later) gathered in one cell, one
button per hostname: several nodes of the same hostname (other branches of the tree)
share it, with their count (`static.example.com (6 nodes)`), a click showing the
current one in the tree, `‹` `›` the previous / next one (`1/6`, `2/6`…), *Details*
opening the details of the current one in the side panel (`lkTree.openNode` of js/tree.js);
a single node: its button and *Details*; the name with *Other captures*, the whole value
with its copy button, the URL cut in the middle like the URLs of the analysis tables (`shortUrl()`, `js/components/short_url.js`: over 120 characters, scheme and host kept, the start and the last 30 characters of the rest; whole in its title and its copy), with its copy button and an *Open* button next to it (its card). The same data as the
Cookies tab of each URL, all at once.

## Network

`<vt-waterfall>` on the HAR entries of the node (loaded the first time the tab
is shown): each request with its phases (DNS, connection, TLS, waiting,
download) against DOMContentLoaded and load, filters by type, a Domains tab, CSV
export.

## IPs

- `<vt-dns>`: the answers of the standalone queries Lookyloo made when it built
  the tree (CNAME chain, A / AAAA, SOA, MX, NS; `hostnode_dns_records()`), the
  SOA and MX explained. No TTL: they are not kept.
- IP addresses: the ones from DNS and the ones the browser connected to (HAR),
  with their AS, Cloudflare, a link to the other captures and whois.
- CIRCL Passive DNS, when the module is on (`#CIRCL_pdns_table`, filled by
  `js/render_tables.js`).

## Search

Only the JSON viewers (`<vt-json>`) and the sources (`<vt-code>`) keep their
magnifier: a click opens their search (see *Headers of the vitrine components*); the
waterfall keeps its own filters (type, text, third party).

## Images blurred at first

Like the screenshot ([screenshot-blur.md](screenshot-blur.md)), the images of a
node can be shocking: they are **blurred when the panel opens**
(`.lk-node.is-images-blurred`): the image of a body in the Exchange tab. No
button in the header: a click on one image shows that one only.
Nothing is remembered.

## More information about a resource

Every body, embedded resource and row of the Resources tab has **Show more
information about this resource** (`more_info()`, macros/node.html): the
resource page (`investigate/body_hash.html`: the file, and the other captures
that loaded it, in the list of the captures). It opens as a **tab of the side
panel** of the capture page (`#bodyHashDetailsModal`, through
`window.lkSidePanel.openRemote()`, js/side_panel.js, same-origin URLs only),
next to the node; in a window of its own, the page opens in a new tab.

`body_hash_details` shows the page even when the sample capture given by the
index cannot be loaded (not in the cache: it used to redirect to the landing
page), and the side panel never puts a redirected answer (a whole page) in a tab.

## Copy buttons

Every value an analyst may paste elsewhere has a copy button: hostname, URLs,
IPs, headers hash, AS, file names, cookie names and values, SHA-512. In the
template, an element `data-lk-copy="<value>"` (optional
`data-lk-copy-label`) gets a button (`setupCopyButtons()`), which turns green
when copied. The vitrine components have their own copy buttons (`variant="full"`).

## Resource content

The icon of the body of a URL (JSON / text, link of `hash_icon`) opens *Show the
body* in the Response tab, the folded source already there, so the body is seen one
way only (`show.bs.modal` cancelled in `setupContentModal()`). The other JSON / text
resources (embedded ones, or a body whose source cannot be shown) open
`#JsonRenderModal`: the content in a `<vt-json>`, or a `<vt-code>` when it is not
JSON, with a link to download it.

## Security

Every value is given to the components as text or JSON (`textContent`,
`content`, `data`), never as HTML: bodies are shown as source, the vitrine
components never render them. Header values are put on one line before they go
to `<vt-cookies>` (a line break would start a new header).

## Titles, More info, back to the top

Every button and link of the node page has a `title` (what it does or opens).
The values that have a pivot page get a **More info** button next to them
(`more_info_button()` in `macros/node.html`): the server IP and the IPs of
*IPs* (`#ipDetailsModal`), the cookie names (`#cookieNameModal`), the HTTP
headers hash (its page in a new tab: the capture page has no panel for it), the
resources (`more_info()`, `#bodyHashDetailsModal`). They open as a tab of the side
panel of the capture page when it has that panel, else in a new tab.

A long node page has the site's **back to the top** button
(`js/components/back_to_top.js`, `css/components/back-to-top.css`), shown after
scrolling down a bit. The header keeps room for the hostname: the buttons go
under it when the panel is narrow.

## Sources shown after being filled hidden

A `<vt-code>` filled while its tab or its folded section was hidden (the body of a
URL, filled when the exchange arrives) stayed blank once shown: vitrine puts the
lines in chunks with `content-visibility: auto`, and Chrome does not paint them
again when the part shows. `repaintVitrine()` in `js/node_panel.js`, called when a
tab is shown (`shown.bs.tab`) or a `<details>` opens, scrolls the scroll areas of
the vitrine components inside by one pixel and back, which makes Chrome check again.

## Whois (module UniversalWhois)

When uwhoisd answers (`uwhois_available`), a **Whois** button (`whois_button()`,
`macros/node.html`) is next to the IP of each URL, each IP and each AS of the
IPs tab, each CNAME of the chain, and *Whois of the hostname* is in the Download menu of the node.
A click shows the text in a dialog (`setupWhois()`, `js/node_panel.js`): a
`<vt-code>` with search, wrap, copy and download (`whois.<value>.txt`), the eyes
while the whois servers answer. Ctrl / ⌘ / Shift + click, or no JavaScript: the
link downloads the text (route `whois`, now served as `text/plain`, it said
`test/plain`).

## Chain of CNAMEs (DNS tab)

When the hostname has CNAMEs (`hostnode.cname`): the hostname, then each CNAME in
order under an arrow (`.lk-node-cnames`), each with copy, *More info* (the other
captures with this hostname, `hostnameDetailsModal`) and *Whois*. It was in the
former pop-up of the node and had been left out of the new details. First in
the DNS tab, before the DNS queries of Lookyloo and Passive DNS.

## IP addresses (IPs tab)

First in the tab, before the standalone DNS queries and the chain of CNAMEs: a
`<vt-table>` (`setupIps()`, rows in `#lk-node-ips-data`), with search and sort.
Per IP: copy, then under it *More info* (other captures with it, side panel) and
*Whois*; where it was seen (DNS, Browser, Cloudflare). Per AS
(module IPASNHistory): copy, its name, then under it *Whois* and **BGP Ranking**, the page of the AS on a
BGP Ranking instance (new tab, `rel="noopener noreferrer"`): how much malicious
activity is seen in its networks. Shown only when the module **BGPRanking** is
enabled (`config/modules.json`: `"BGPRanking": {"enabled": true, "url":
"https://bgpranking.circl.lu/"}`, disabled by default, `lookyloo/modules/bgpranking.py`,
`bgpranking_url()` in the templates). Nothing is queried by Lookyloo: it is a link.

## Cookies of a URL

Each group (*Sent in the request*, *Received: third-party cookies*, *Received: sent
later in the capture*, *Received: never sent*) is a folded section with its count
(`cookie_origins()`, `macros/node.html`): open only the one that matters. In it, a
`<vt-table>` (`setupCookieTables()`, `js/node_panel.js`): the name (copy, More info:
the other captures with a cookie of this name), the **whole value** (wrapped, never
cut, its copy button after it), where it comes from or goes (a button that shows the
node in the tree). Values: empty, `null` / `true` / `false` / `none` and numbers
styled like in the JSON viewers; JSON (as it is or URL-encoded) shown as JSON, a
`<vt-json>` tree that folds, the copy giving the value as it was sent.

Nothing is masked: the header tables of the exchange and `<vt-cookies mask-values="false">`
(vitrine masks credentials and cookie values by default, `••••••••0286`, also in its
copies and downloads); an analyst needs the real values.

## IPs and DNS tabs

Two tabs (they were one, *IPs & DNS*): **IPs** (the count on the tab): the vitrine table of
the IP addresses; **DNS**: the chain of CNAMEs first, then the standalone DNS queries of Lookyloo,
and Passive DNS last ([passive-dns.md](passive-dns.md)). Each section has its title:
*Chain of CNAMEs*, *DNS records* (queried by Lookyloo), *Passive DNS*.

## Cards

Each tab (URLs, Resources, Network, IPs, DNS) is one white card, close under the tabs;
the parts of the DNS tab (Passive DNS, DNS queries, Chain of CNAMEs,
`.lk-node-section-card`) share its card, spaced. The vitrine tables keep their own title. The flags (`<vt-tags>`,
Redirects…) keep their white card.

## Headers of the vitrine components

Every vitrine component of the node page keeps only its **Download** button, on the
left (`setupCleanHeaders()` in `js/node_panel.js`, also for the components created
later: exchange, bodies, JSON cells, whois dialog; CSS in `node-panel.css`):

- no full screen, blue dot, title or badge; no search and no copy except on `<vt-json>`
  and `<vt-code>` (`KEEP_SEARCH`: magnifier, Copy, and their Format button, [vitrine.md](vitrine.md)) (`search`, `fullscreen`, `copy`, `dot`, `badge` set to `false`;
  the title hidden with `::part(title)`, the toolbar first with `::part(toolbar)`);
- the source of a body (`<vt-code>`) keeps its wrap toggle next to Download:
  wrapped at first, or one line per line of the source with a horizontal scroll;
- the tables (`<vt-table>`: resources, IPs, cookies, Passive DNS): the `simple`
  preset with the header and Download back on, without the `filters` attribute
  (vitrine shows the funnel as soon as it is there, even as `"false"`), no column
  menus, chooser, density or shortcuts;
- the exchange and the Set-Cookie checks keep their copy buttons at the end of the
  rows (`copy` stays on), their other copy buttons hidden by the CSS;
- nothing left in the header (`<vt-dns>`, `<vt-cookies>`: no Download): no header.

## A URL alone (page or window)

At the top of each URL card, **Open in a page** (new tab) and **Open in a window** (a
browser window of its own, `setupUrlWindows()` in `js/node_panel.js`) show that URL
alone: the same route as the node with `?url=<uuid of the URL node>`
(`hostnode_popup()`), its card open, the URL as title (*Of the node …*), without the
flags and the tabs of the node (`.lk-node.is-single-url`). *Locate in
tree* still works from the window (through `window.opener`). A URL not in the node: 404.
