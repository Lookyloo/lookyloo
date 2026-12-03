# Panels of the Capture menu

The entries of the **Capture** menu of the capture page open panels in the side
panel ([side-panel.md](side-panel.md)). They share one look: the pivot cards of
the site ([pivot-pages.md](pivot-pages.md)) in a compact version, and
[vitrine](vitrine.md) components for the data.

Files: `templates/macros/panel.html` (macros), `static/css/components/capture-panels.css`,
`static/js/capture_panels.js` (vitrine, set-up of the panels),
`templates/partials/capture_panels_assets.html` (CSS and script for the
standalone pages).

## Building blocks (`macros/panel.html`)

- `panel_header(kind, title, description, icon_name, share_url, from_popup, capture_url)`:
  header card (icon, kind, title, one sentence, actions passed with `{% call %}`).
  In the side panel it has **Open as a page** (`share_url`: the panel alone, in
  a new tab, a link to share); in that standalone page it has **Open the
  capture** instead.
- `panel_section(title, icon_name, count)`: a card with a title and a count.
- `panel_empty(title, text, icon_name)`: nothing to show.
- `.lk-panel-facts`: key / value grid. When the panel is narrow (container
  query, 640 px), the actions of the header go under its text.

## The panels

| Entry | Template | What it shows | Kept features |
|-------|----------|---------------|---------------|
| Details & statistics | `tree/tree.html` `#detailsModal` | Page (URL with copy, title, time, referer, seed expiry), **In numbers** (the statistics: `tree/modals/statistics.html?embedded=1`, loaded the first time the panel is shown, `data-lk-remote-part` / `setupRemoteParts()`; in a card like Page and Browser, the tiles without the frame of `<vt-stats>`, `::part(container)`), Browser (user agent, meta, proxy), Categories as tags | `#start_time`, `#seed_expire_at` filled by the page script; a category links to the captures in it |
| (Statistics) | `tree/modals/statistics.html` | No menu entry any more: a section of Details & statistics. The panel itself still exists (`#statsModal`, tabs kept in a URL). |
| | | `<vt-stats>` tiles: hostnames, URLs, nodes, depth, cookies received / sent, sum of load times (written "1 min 1 s", `_readable_duration()`), total size (bytes) | the same 8 figures; a `<noscript>` list. `stats()` reads the load time and writes it for people |
| Storage state | `tree/modals/storage.html` | Tabs Cookies / Storage / WebAuthn credentials with counts. Cookies, local storage, OPFS and credentials in `<vt-table>`: every value in full (`wrap`: long text goes to the next line, never cut; `layout="table"`: no cards in a narrow panel), sort, only the query bar above them (`header="false"`, `search="false"`, `filters="false"`: conditions with column suggestions; "Filter" in a header menu fills it), a menu in each header (group by, sort, filter, fit); no title, toolbar or row numbers; the buttons for the groups on the line of the chips. Headers always whole and aligned, number columns narrow, a sticky horizontal scrollbar, and in the side panel only, an indicator when columns are hidden on the right: a click widens the side panel (`vt-table-fit` in `js/side_panel.js`), or fits the columns when the panel is at its widest. A value that is JSON (object or array) is shown pretty-printed in a small `<vt-json>` (`jsonOrText` in `js/capture_panels.js`); Storage tab like Lookyloo before: the origins listed on the left (with their counts), what the chosen one stored on the right in tabs Local storage / IndexedDB / OPFS (`.lk-origins`, one above the other when the panel is narrow); IndexedDB stores in `<vt-json>` | download of the full storage state; a cookie name opens the other captures with that name (`#cookieNameModal`, was missing on the page); number of captures per cookie; CHIPS partition key and its details; expiry as date, time and time zone of that day (`2027-05-15 11:14:05 CEST`, `dateTimeCell()`: CEST in summer, CET in winter; under it, smaller, the zone name with its offset and the same moment in UTC; Session when none); OPFS files downloaded as `<capture uuid>_<name>` |
| Console messages | `tree/modals/console_messages.html` | `<vt-log>`: one entry per message, the level from the console type, URL / line / column / type as fields, buttons per level with counts, search, copy, download; no fullscreen | time of each message; nothing lost from the former table |
| Downloads | `tree/modals/downloads.html` | One card per file: index, name, Download, Submit to Pandora | `downloadsTable` id kept on the list |
| Video | `tree/modals/video.html` | One card per video: name, Download, player | |
| Page screenshot | `tree/tree.html` `#screenshotModal` | Header with Download, blur controls (level in %, presets, Reveal slowly, Spotlight), the image in a frame | blurred at first (`#blurScreenshot`, `#screenshot`, doc/ui/screenshot-blur.md); warning and cropped image when it is over 10 MB |
| MISP export | `tree/tree.html` `#mispExportModal` (new) | The eyes of the logo (`macros/loader.html`) while the export is generated, then the export in `<vt-json>` (tree / raw, search; no path bar), its size; Copy, Download, Export again | was a raw JSON link; loaded the first time the panel is shown, not with the page. Over 50 MiB: download only |

Rows of the tables and lines of the log are prepared by the views
(`storage_state()`: `cookie_rows`; `console_messages()`: `log_lines`) and put in
a `<script type="application/json">` right after the component;
`setupCapturePanels(root)` (`js/capture_panels.js`) gives them to the component
with the column definitions (`TABLES`). It runs on the page, and on each panel
loaded in the side panel (`setupContent()` in `js/side_panel.js`).

Links drawn inside a component (cookie names) carry `data-bs-toggle="modal"`:
`js/side_panel.js` finds them through `event.composedPath()` (the click target
seen from the page is the component itself).

## Standalone pages

`?from_popup=True` on the storage state, console messages, downloads and video
URLs renders the panel as a page of the site (`layouts/page.html`), with the
panel CSS and the vitrine module (`partials/capture_panels_assets.html`).

## Fixed on the way

- `#cookieNameModal` did not exist on the capture page: the cookie names of the
  storage state did nothing.
- The WebAuthn credentials table was never set up (`render_tables.js` set up the
  cookies table twice). The DataTables of these panels are gone.
- With no download / no video, the views passed `uuid=` instead of `tree_uuid=`.
- Duplicate `#statsModal` in `tree/tree.html`; `| safe` removed with the old
  storage template.

## Loading

While a panel is fetched, the side panel shows the eyes of the logo
(`macros/loader.html`, a `<template>` in `tree/side_panel.html` cloned by
`loading()` in `js/side_panel.js`); `css/components/loader.css` is loaded by the
capture page. Like everywhere on the site, the eyes appear after a short delay,
so a fast panel does not flicker.

## Copy buttons

In every panel of the side panel (and in a detached window, and the "Open as a
page" versions), the values have a small **copy button** next to them (Bootstrap
Icons "copy", `copyButton()` in `js/capture_panels.js`); a green "Copied" bubble
shows over it ("Copy failed" in red). The mouse cursor stays the normal one.

- In the vitrine tables, the columns with a value to copy (URLs, hostnames,
  IPs, hashes, identifiers, cookie names / values / domains, storage names /
  values, OPFS paths, WebAuthn keys, the URLs of the nodes) use `withCopy()` /
  `copyText()` in `TABLES`. The button is styled inline as well, as the cells
  are in the shadow DOM of the component.
- In our markup, `setupCopyButtons()` adds one to the facts (`.lk-panel-facts dd`),
  file names, report values and any `[data-lk-copy]` (its value, or its text),
  except the ones with a control inside.
- The JSON viewers and the console log have their own copy buttons (vitrine).

## true / false / null in the tables

In every `<vt-table>` of the panels, a value that is `true`, `false`, `null` or
`None` (a boolean, or a text that says it, any case) is styled like in the JSON
viewer: vitrine's keyword colour (`--_syntax-keyword`, light and dark) in
monospace (`literal()` in `js/capture_panels.js`). The boolean columns (HTTP
only, Secure) show `true` / `false` and keep their Yes / No filter. In the
CHIPS column, the values of the `key: True` pairs are styled the same way.
