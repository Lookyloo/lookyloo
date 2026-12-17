# Capture page: header and menus

The capture page (`tree/tree.html`) has the site header and a capture bar on
top, instead of the old floating boxes (logo + "New capture" on the left,
menus on the right). Both stay at the top while the tree scrolls.

## Capture bar (`tree/capture_bar.html`)

Included in the `site_header` block of `tree/tree.html`. The top block (site
header + capture bar) is `position: fixed`, not sticky: a zoomed tree is wider
than the window and the page scrolls sideways, a sticky bar would scroll away
to the left. `js/capture_page.js` keeps `--lk-capture-top-height` equal to its
height; the page starts under it.

- **What was captured**: the screenshot thumbnail (click: screenshot modal),
  the favicon and the title of the page, the URL with a copy button, the time,
  the number of redirects, the visibility (Public in green / Unlisted / Private in amber, the
  colours of Actions > Visibility and sharing; click:
  visibility modal) and the categories (MISP tags, [misp-tags.md](misp-tags.md)).
- **Menus**, with an icon per entry:
  - **Capture**: details, statistics, storage state, console messages,
    downloads, video, screenshot, MISP export.
  - **Analysis**: index capture (when needed), third parties (reports, MISP
    lookup, historical lookups, Hashlookup), in this capture (resources, IPs,
    hostnames, URLs, favicons, hashes types, identifiers, Cloudflare name servers).
  - **Actions**: re-capture, subsequent captures, monitoring; Organize
    (categories, unbookmark, mark as known: the former Extras menu); Share &
    export (visibility, MISP push, push to another Lookyloo).
  - **Download**: full capture (zip), screenshot, HAR, forensic acquisition (which also
    gives the tree as a PNG: `lkTree.exportPNG` in `js/tree.js` copies the SVG with its
    computed styles, sprite icons and images inlined, on the page background, so the
    picture matches the theme and the folded branches).
  - **Admin** (logged in): rebuild, Ollama report, remove capture.
  - **Report suspicious capture** (when mail notification is on) and the
    manual (`?`).
- **Fold button** (top right): the bar shrinks to one line, the menus show
  their icons only. Remembered in `localStorage` (`js/capture_page.js`).
- Phones: the menus show their icons only.

No new modal and no new route: every entry opens the same modal (same IDs and
`data-remote`) or link as before. `js/tree.js` still reads `#menu_vertical`
(the bar), `#menu_horizontal` and `#menu_horizontal_content` (the menus).

## Styles

`css/components/capture-bar.css`, with the `--lk-*` tokens of `site.css`
(light and dark). `css/tree.css` lost the rules of the old floating menus
(including a global `.dropdown-menu` width of 180px).

## Legend & filter (`tree/legend.html`)

A panel at the bottom right (left of the side panel when it is open; it folds itself when the side panel opens or changes width, so it does not hide the tree) (a `<details>`) replaces the old static legend.
It is hidden while the tree loads; once the tree is drawn, `setupLegendFilter()`
opens it and adds `.is-ready`: it fades in and slides up (300 ms, none with
reduced motion). Each entry is a button carrying the data key of the node icon
it explains (`data-key`: the keys of `icon_list()` in `js/tree.js`).

- When the tree is loaded, `setupLegendFilter()` counts the nodes having each
  icon. The icons of this capture stay at the top, most frequent first, with
  their count; the others go to the folded "Not in this capture" list.
- A click on an entry selects it (several can be selected: a node matches if
  it has **any** of them). The matching nodes are outlined, the others dimmed;
  the summary shows the number of matching nodes. "Clear the filter" resets it.
- The filter is applied again after a node is expanded or collapsed.
- Nodes are only dimmed, never removed: the tree keeps its shape.
- The signals show the icon and colour of their chip on the nodes
  (`.lk-legend-signal`, the fifth item of each entry of `tree/legend.html`); the
  kinds of content keep their image. "Only known content" (`legitimate`) has an entry.

## Zoom and drag

- **Zoom** (`js/tree.js`, `setupZoom`): a pill `−  100 %  +` at the top
  right, just under the capture bar (`#tree-zoom`, `.lk-zoom-pill`), followed
  by the Center and Background buttons (`.lk-tree-chip`, icons only, the name
  in the tooltip), or Ctrl + wheel
  over the tree. Limited to 25 %–200 % (below, the cards are unreadable; above,
  one card no longer fits the window); `−` / `+` are disabled at the limits.
  The point under the mouse (or the centre of the window for the buttons) stays
  in place; `100 %` resets. The SVG keeps the coordinates of the layout in its
  `viewBox` and is drawn at its size times the zoom, so nodes, links, tooltips
  and the legend filter are not affected.
- **Free room**: half the window of empty space on the right and below the tree
  (`#tree_svg` padding `0 50vw 50vh 0`, `css/tree.css`), so the tree can be
  moved far past its edges. None on the left and above: the page does not
  scroll past the start of the tree.
- **Opening in a background tab** ("open in a new tab"): the first placement
  waits until the tab is shown (`visibilitychange`), it is done instantly
  then; a hidden tab has no layout to scroll to, and the page stayed at the top
  left until a reload.
- **Center** (`#tree-center`, `centerOnRoot`): brings the node of the URL
  rendered in the browser (`center_node`, the node with
  `contains_rendered_urlnode`) to the middle of the window, under the capture
  bar. When that node is unknown (it happens) or hidden in a collapsed branch,
  the first node of the tree (the root, the node without parent) instead. It measures the card of the node, not its group (Firefox
  gives the `<g>` a box that also covers its hidden parts). The page opens with the first node near the left edge instead (vertically
  centred, the tree going right), unless the link points to a node: then that
  node is shown. Both glide smoothly to the node (instant when the system
  asks for reduced motion).
- **Background** (`#tree-background`, `setBackground`): a button next to
  Center opens the list:
  columns (default, one stripe per depth), dots or plain. Remembered in
  `localStorage` (`lk-tree-background`). Both are CSS backgrounds of the
  `body` (`lk-bg-columns`, `lk-bg-dots`), so they fill the whole page, not
  only the tree, however far it is dragged. The columns are aligned on the
  depths of the tree by `updateColumns` (CSS variables
  `--lk-tree-column-width` and `--lk-tree-column-left`, updated on zoom,
  layout and window resize).
- **Drag** (`js/capture_page.js`): press anywhere on the tree and move to move
  around it (the page scrolls). A press without movement is still a normal
  click; after a drag the click is swallowed. Links, buttons and the legend are
  not draggable. Pointer events with pointer capture (the drag goes on and
  ends even outside the window); the press prevents the text selection and the
  native drag of the images, and stops a smooth glide still running (opening,
  Center), which used to pull the page away from the mouse. The texts of the
  tree are not selectable (`user-select: none` on the SVG). The scroll is `instant`: Bootstrap makes the page scroll
  smooth, which would lag behind the mouse. Dragged past the limit of the free
  room, that side of the window glows blue (`.lk-tree-edge`, `css/tree.css`)
  until the mouse is released.

## Nodes

Each host node is a card drawn by `drawNode()` (`js/tree.js`), styled in
`css/tree.css` with the `--lk-*` tokens only: the same code for light and dark
mode, no colour set by JavaScript.

- **Card** (`.node_data > rect.lk-node-card`, rounded, a light shadow): a round
  host mark (`.lk-node-mark`: a lock when every request is HTTPS, a globe in the
  warning colour when some are plain HTTP, with a tooltip), the hostname (Unicode;
  the punycode under it, in small), the number of URLs in a pill, then one row of
  chips. The card is a button: a click or Enter opens the details of the node
  ([node-panel.md](node-panel.md)); on hover and keyboard focus it rises (a deeper
  shadow) with an accent edge.
- **Chips** (`drawChip()`, `.lk-node-icon`): first the **signals**, what is worth
  a look, the most serious first (`nodeSignals()`): known malicious
  (`#malicious_image`), executable, downloaded file, POST, unknown content, lost
  redirect, WebSocket (`NODE_SIGNAL_KEYS`), unencrypted requests
  (`#insecure_image`), only known content (`#known_image`). Each has a Bootstrap
  icon, a word, its count and its colour (`.is-danger` filled red, `.is-warning`,
  `.is-info`, `.is-success`). Then the **kinds of content** (`NODE_ICONS`, the
  keys of the legend), neutral, with their image and count (`#icons_<key>`).
- **Bookmark** (instance setting `enable_bookmark`): a flag button; a
  bookmarked card is tinted with the accent colour (`g.node.is-bookmarked`,
  `setBookmark()`; `NodeHighlight()`, `UnbookmarkHostNode()`,
  `UnbookmarkAllNodes()` are kept).
- **Final page** (the node holding the page shown at the end of the capture):
  accent border, and a small panel attached under the card by a short line
  (`.lk-node-final-panel`): the thumbnail of the screenshot (`#screenshot_thumbnail`,
  rounded, blurred like the screenshot, a click opens it), the favicon on a tile
  (`.lk-node-favicon`, with the backdrop of `favicon_contrast.js` when it is too
  light or too dark) and "Final page". A click on the favicon opens it in large
  (`showFavicon()`, `.lk-favicon-dialog`) with Other captures with it
  (`favicon_sha512` from the `tree` route), All the favicons of the page, and Download.
- **Dark mode**: the background of the capture page is deeper than the cards and
  the cards a step lighter, so the nodes stand out (tokens `--lk-tree-*-dark` in
  `css/components/site.css`).
- **Fold button** on the right edge (`.lk-node-toggle`): `−` when the children
  are shown; filled, with `+<number of children>`, when they are folded.
  Keyboard: Tab then Enter.
- **Tooltip** (`.lk-tree-tooltip`, `withTooltip()`): one element for the
  whole tree, follows the mouse, kept inside the window.
- **Locate in tree** (`LocateNode()`, `js/tree_modals.js`): the node is
  scrolled into view and its card pulses three times (`g.node.is-located`;
  a thicker border only with reduced motion). It used to draw a blinking arrow.
- Links between the nodes (`path.link`: thin, rounded ends) and the box *triggered from a previous
  capture* (`.lk-tree-parent`) are themed too.

The IDs and classes other code relies on are kept: `#node_<uuid>`, `g.node`,
`.node_data > rect` (legend filter, selection of the node of the side panel),
`#screenshot_thumbnail`, `#icons_<key>`.

