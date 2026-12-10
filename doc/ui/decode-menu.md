# Right click on a selection: search and decode

On every page (loaded by `layouts/main.html`, so in the side panel and the node
details too), select a text and right click it: a small menu replaces the one of the
browser.

- **Search on Lookyloo…**: a second menu with every pivot section: IP, Hostname, URL,
  Resource (body SHA-512), Favicon (SHA-512), HTTP headers hash, Cookie name. The ones
  the selection looks like come first, marked *detected*: an IPv4 / IPv6, a URL (and its
  hostname or IP), a hostname (an IDN in punycode, the last dot removed), `hhh:…`, a
  SHA-512 (resource and favicon), else a short token (cookie name). Every other section
  stays a choice, under *Other sections*; Resource and Favicon only for a SHA-512. On the
  tree page (and from the node details in its side panel), the section opens in the side
  panel (`lkSidePanel.openRemote`); elsewhere in a new tab. The pages come from
  `url_for` (`#lk-search-routes` in `layouts/main.html`), the URL page with the URL in
  URL-safe Base64, like the search page.
- **Decode Base64**: standard and URL-safe (`-` `_`), spaces and line breaks ignored,
  missing `=` padding accepted.
- **Decode URL (%XX)**: `decodeURIComponent`, a `+` read as a space.
- **Decode hexadecimal**: pairs of `0-9a-f`, with or without `0x`, `\x`, spaces, `:`
  or `-` between them.
- **Copy the selection**.

The result opens in a pop-over next to the click: the decoded text (plain text, never
HTML, never run) with its length and a **Copy** button; when the bytes are not UTF-8
text, a hex dump of the first 512 bytes and a **Download** button (`decoded.bin`). A
text that cannot be decoded says why. `Esc`, a click elsewhere, a scroll or the `×`
close it.

No selection: the menu of the browser, as usual. **Shift + right click**: always the
menu of the browser.

The selection is read from the page, from an `<input>` / `<textarea>`, and from the
shadow DOM of the vitrine components (`ShadowRoot.getSelection()`, or
`Selection.getComposedRanges()`).

Files: `website/web/static/js/components/decode_menu.js`,
`website/web/static/css/components/decode-menu.css` (Bootstrap colours, so light and
dark themes).
