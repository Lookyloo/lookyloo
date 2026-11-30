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
table of the capture (`TABLES.favicons` in `js/capture_panels.js`, in the
shadow DOM of the table: it calls `window.lkFaviconContrast(img)` itself).

Only `data:image/...` URIs are read: the favicons are embedded by Lookyloo, so
there is no request and the canvas is never tainted. An image that cannot be
decoded is left as it is.
