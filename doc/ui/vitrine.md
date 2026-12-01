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

`static/js/capture_panels.js` is a module (SRI on the `<script type="module">`
tag; the chunks it imports come from the same origin, allowed by the CSP with
`strict-dynamic`). It imports `api.js` and the components it uses
(`vt-json`, `vt-table`, `vt-stats`, `vt-log`), tells vitrine where its files are
and follows the theme of the site: `theme` is set from `data-bs-theme` on
`<html>` and updated when it changes (`js/theme_toggle.js`).

## Theme

Add the class `lk-vitrine` to a `<vt-*>` element (`css/components/vitrine.css`):
its `--vt-*` design tokens are mapped to the `--lk-*` tokens of the site (they
cross the shadow DOM), so the components follow light and dark mode.

## Security

Vitrine inserts every value as text (never HTML). Data is given to the
components as JSON: in the element (`<vt-json>…</vt-json>`, `<vt-stats>`) or
in a `<script type="application/json">` next to it (`<vt-table>`, `<vt-log>`),
always through Jinja's `tojson`, which escapes `<`, `>` and `&`.
