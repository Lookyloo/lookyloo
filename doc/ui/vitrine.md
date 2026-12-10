# Vitrine web components

[Vitrine](https://github.com/ecrou-exact/vitrine) is a library of web
components (JSON viewer, tables, stats, logs…). The website uses it in the
panels of the capture page (see [capture-panels.md](capture-panels.md)).

## Installation

Like every third-party file, it is **not in the repository**: `tools/3rdparty.py`
downloads the archive of a release tag of vitrine (`VITRINE_VERSION`), checks its
SHA-256 (`VITRINE_SHA256`) and copies the built files the tag holds: neither Node
nor npm is needed. Only what the website uses is copied to `static/vendor/vitrine/`:
the modules it imports (`VITRINE_MODULES`) with the chunks they import, and the
highlighting languages vitrine does not have built in that web content needs
(`VITRINE_LANGUAGES`), with a `VERSION` file. When a page imports another component
of vitrine, add it to `VITRINE_MODULES`. To update: change the version and its
SHA-256, run the script, regenerate the SRI hashes (`tools/generate_sri.py`).

## Loading

A page that uses vitrine loads a module (SRI on the `<script type="module">`
tag; the chunks it imports come from the same origin, allowed by the CSP with
`strict-dynamic`). The module first imports `js/components/vitrine.js`, which
tells vitrine where its files are and follows the theme of the site (`theme` is
set from `data-bs-theme` on `<html>` and updated when it changes,
`js/theme_toggle.js`), then the components it uses:

- `js/capture_panels.js`: panels of the capture page (`vt-json`, `vt-table`,
  `vt-stats`, `vt-log`, `vt-tags`, `vt-terminal`); it raises the size limit for
  the MISP exports.
- `js/node_panel.js`: details of a node, see [node-panel.md](node-panel.md)
  (`vt-tags`, `vt-cookies`,
  `vt-log`, `vt-waterfall`, `vt-dns`, `vt-diff`, `vt-json`, `vt-code`).

## Syntax highlighting

`js/components/vitrine.js` raises `highlightLimit` to 1 MiB (vitrine stops colouring
at 300 000 characters by default): the bodies of the node details, sent with an
exchange, are at most that size (`EXCHANGE_BODY_MAX`), so a large HTML page is still
coloured. Colouring a body of that size can take a second or two.

vitrine also colours nothing when a single line is longer than 10 000 characters
(a guard for the browser): a page with a minified script on one line stayed plain.
For the display only, `splitLongLines()` in `js/node_panel.js` cuts those lines at
safe places (after `>` in HTML / XML, after `;` `}` `,` in JS / CSS), 8 000
characters at most, and a note under the source says so: the copy and the download
of that view have these line breaks, the Download of the resource gives the body as
it is.

## Theme

Add the class `lk-vitrine` to a `<vt-*>` element (`css/components/vitrine.css`):
its `--vt-*` design tokens are mapped to the `--lk-*` tokens of the site (they
cross the shadow DOM), so the components follow light and dark mode.

## Security

Vitrine inserts every value as text (never HTML). Data is given to the
components as JSON: in the element (`<vt-json>…</vt-json>`, `<vt-stats>`) or
in a `<script type="application/json">` next to it (`<vt-table>`, `<vt-log>`),
always through Jinja's `tojson`, which escapes `<`, `>` and `&`.

## Strings

`js/components/vitrine.js` replaces the placeholder of the search of the tables
(vitrine's demo `team:Core, score:>50…`) with an example on Lookyloo columns
(`registerLocale('en', { tableQueryPlaceholder })`), once `vt-table` is loaded:
vitrine only keeps the keys it knows, and the strings of the table exist then.

## More columns indicator

Every `<vt-table>` shows a blue line on its right (`::part(more-indicator)`) when
columns are hidden because there is not enough room. A click:

- in the side panel of the capture page, widens the panel by what the table misses
  (`vt-table-fit`, `widen()` in `js/side_panel.js`); the details of a node, in a
  frame of the panel, ask the same through `window.parent.lkSidePanel.widen`
  (`setupTableFit()` in `js/node_panel.js`);
- when the panel is at its widest, or on any other page, fits the columns to the
  room there is (vitrine's own behaviour, the event not cancelled).


## JSON values

A JSON value shown small in a table (the value of a cookie in the details of a node,
`cookieValue()` in `js/node_panel.js`; a value of the storage state, `jsonOrText()` in
`js/capture_panels.js`) has a **View larger** button under it
(`js/components/json_view.js`): the value in a `<vt-json>` of its own (tree, search,
copy, download), in a new tab of the side panel (`lkSidePanel.openView()` in
`js/side_panel.js`; a view tab is not kept in the URL and is not detached). From the
details of a node, in the frame of the panel or in a window of its own, the tab opens
in the side panel of the capture page. Without a side panel (a page alone), the small
viewer unfolds in place.

Every `<vt-json>` of the site is made with `path="false"`: no *Copy path* bar under it.

## Format (JSON, HTML, CSS, JavaScript)

A small braces button in the toolbar of a JSON source, next to Download and Copy
(`setupJsonFormat()` in `js/components/json_view.js`, put in the shadow DOM of the
viewer, again after each of its renders; every viewer of the page, also the ones
created later), pressed when what is shown is formatted:

- `<vt-json>`, in its **Raw** view only: formatted (indented, the default) or as it came,
  on one line (`indent="0"`);
- `<vt-code>` whose text may be JSON (a body whose mimetype is not JSON or that did not
  parse, posted data, the content of a resource): a click reads the text as JSON, then
  without an anti-XSSI prefix (`)]}'`, `for(;;);`) or a JSONP call around it, and shows
  it indented (coloured as JSON); again: back to the text as it came. Not valid JSON:
  the button is turned off, the error in its title.
- `<vt-code>` of HTML (or XML) or CSS (a body, the rendered page, an iFrame): indented
  by hand, no library (`formatHtml()`: a tag or comment per line, the content one level
  in, an element with only a short text on one line, the content of script / style /
  pre / textarea kept as it is; `formatCss()`: a declaration per line, the rules
  indented, strings and comments kept); again: back to the text as it came.
- `<vt-code>` of JavaScript: `formatJs()`, a statement per line, the blocks indented
  (new lines after `{`, `;` outside parentheses, before `}`; `{}` kept together; a `}`
  followed by `)`, `,`, `;`, `else`, `catch`... stays on its line); strings, template
  literals (with their `${}`), regular expressions and comments kept as they are. Only
  white space is added: checked on the 86 scripts and 56 style sheets of a capture of
  laposte.fr, the code is the same once the white space is taken out.

Not offered above 2 MiB (`FORMAT_JSON_MAX`): parsing and drawing more would freeze the page.

In the tree of a `<vt-json>`, each opened object or array is closed by a `}` or `]` line
under its content, at its level (`addClosers()`, same file: vitrine shows only the
opening one). The Format button decides once per text whether it is offered: reading
every long source at each render (a resize of the panel re-renders them all) made the
page lag.
