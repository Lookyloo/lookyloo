# Favicons: backdrop when they cannot be seen

A favicon that is (almost) all white disappears on the light page, a black one
on the dark page. `js/components/favicon_contrast.js` (loaded on every page by
`layouts/main.html`) reads the pixels of each favicon on a 32 × 32 canvas once
it is loaded, and adds a class to the image:

- `lk-favicon-light`: at least 90 % of the visible pixels (alpha ≥ 64) have a
  luminance ≥ 0.85;
- `lk-favicon-dark`: at least 90 % of them have a luminance ≤ 0.15.

`css/components/favicon.css` then puts a rounded backdrop behind it, with the
colour tokens of `css/components/site.css`:

| Token | Light theme | Dark theme |
|---|---|---|
| `--lk-favicon-light-backdrop` | dark grey | none (a light favicon is seen) |
| `--lk-favicon-dark-backdrop` | none (a dark favicon is seen) | light |

Which images: the `img[data-lk-favicon]` of the page (capture bar, pivot
headers of `macros/investigate.html`, the favicons explorer), checked at load
and when they are added later (side panel, MutationObserver), and the favicons
table of the capture (`TABLES.favicons` in `js/capture_panels.js`). That table
renders its cells in its shadow DOM, where `favicon.css` does not apply and
where a class added after the image has loaded is lost: `setupTables` first
gets the tone of each favicon (`window.lkFaviconTone(src)`, a promise), then
fills the table, and the cell gets the backdrop inline (the `--lk-favicon-*`
tokens go through the shadow DOM).

The favicon of a favicon page (`investigate/favicon_details.html`, also the
result of the search by favicon) is in its header card (`data-lk-favicon`); shown
in large (`js/components/pivot.js`), the image keeps its backdrop class.

In the favicons panel of the capture, the last column (Actions) has **View all
captures** (the details of the favicon, `#faviconDetailsModal`, in the side
panel: every capture whose page used it) next to **Download**.

Only `data:image/...` URIs are read: the favicons are embedded by Lookyloo, so
there is no request and the canvas is never tainted. An image that cannot be
decoded is left as it is.
