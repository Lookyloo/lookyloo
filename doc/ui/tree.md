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
  - **Download**: full capture (zip), screenshot, HAR, forensic acquisition.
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

- **The same icons as the nodes**: the signals (Unencrypted requests, Known malicious,
  POST, Redirect to nowhere, Executable, Unknown content, Downloaded file, Websocket,
  Only known content) have the Bootstrap icon and colour of their chip on the cards
  (`.lk-legend-signal`, the 5th element of each entry of `tree/legend.html`); the kinds
  of content keep their image.
- **Any / all** (`#legend-mode`, `legend_mode`, shown from 2 icons chosen): the nodes
  with at least one of the icons (or, the default) or with every one of them (and).
  *Select all matches* follows the same choice.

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
- **Background** (`#tree-background`, `setBackground`): in the Display menu
  next to Center:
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

- **Card** (`.node_data > rect.lk-node-card`): rounded, a light shadow that
  deepens on hover and keyboard focus (the card rises). A round mark before
  the hostname (`.lk-node-mark`): a lock when every request is HTTPS, an
  orange globe when HTTP is used. Then the hostname (Unicode; the
  punycode under it, in small), the number of URLs in a pill, then one row of
  chips (`drawChip()`, `.lk-node-icon`).
  The card is a button: a click or Enter opens the details of the node
  ([node-panel.md](node-panel.md)); it is outlined on hover and on keyboard focus.
- **Chips**: first the **signals** (`nodeSignals()`, `.is-signal`), what is worth
  a look, all in one style, an icon (Bootstrap icons of the sprite of
  `render_icon`), a word and a count, the colour by kind, the most serious
  first: *Malicious* (`#malicious_image`), *EXE*, *Download* (red, filled);
  *POST*, *Unknown* (type), *Lost redirect*, *HTTP* (`#insecure_image`)
  (orange); *WebSocket* (blue); *Known*, only known content (`#known_image`,
  green). Then the kinds of content, neutral: their icon and count
  (`NODE_ICONS`, the keys of the legend, `#icons_<key>`; those that are signals,
  `NODE_SIGNAL_KEYS`, only once). The former badge *only empty responses* is gone
  (the *Empty* chip says it).
- **View from here** (`.lk-node-view`, on a node with children that is not the
  first one of the view): opens the tree seen from this node, see below.
- **Bookmark** (instance setting `enable_bookmark`): a flag button; a
  bookmarked card is tinted with the accent colour (`g.node.is-bookmarked`,
  `setBookmark()`; `NodeHighlight()`, `UnbookmarkHostNode()`,
  `UnbookmarkAllNodes()` are kept).
- **Final page** (the node holding the page shown at the end of the capture):
  its card keeps the size of the others; under it, a small panel joined to it by
  a short accent line (`.lk-node-attach`, `.lk-node-final-panel`): the
  thumbnail of the screenshot (`#screenshot_thumbnail`, blurred like the
  screenshot, rounded, a click opens it), the favicon on a small tile
  (`.lk-node-favicon`: a dark one behind an (almost) white favicon, a light one
  behind a black favicon in dark mode, `window.lkFaviconTone`,
  [favicons.md](favicons.md)) and *Final page*. A click or Enter on the favicon
  opens it in large (`showFavicon()`, the `.lk-zoom-dialog` of the pivot pages,
  on its checkerboard) with buttons to the side panel: *Other captures with it*
  (`faviconDetailsModal`, by its SHA-512 computed by the route `tree`,
  `favicon_sha512`), *All the favicons of the page* (`faviconsModal`) and
  *Download*.
- **Fold button** on the right edge (`.lk-node-toggle`): `−` when the children
  are shown; filled, with `+<number of children>`, when they are folded.
  Keyboard: Tab then Enter.
- **Tooltip** (`.lk-tree-tooltip`, `withTooltip()`): one element for the
  whole tree, follows the mouse, kept inside the window.
- **Locate in tree** (`LocateNode()`, `js/tree_modals.js`, also the nodes of the
  cookies of a URL): its folded branch is unfolded and the node is centred in the room
  left of the side panel, whatever its width (`lkTree.reveal()`, `scrollToNode`; above
  the panel on a phone); it used `scrollIntoView`, which could leave it under the panel.
  The node is scrolled into view and its card pulses three times (`g.node.is-located`;
  a thicker border only with reduced motion). It used to draw a blinking arrow.
- **Keyboard shortcuts** (`#tree-shortcuts`, bottom left, folded like the legend; not
  on a phone): the tree (select, unselect, details, Tab, buttons of a node, zoom, drag),
  find a node, the side panel (close a tab, open a link in a new tab, move and close the
  tabs, resize) and the rest (Esc for fullscreen and dialogs, the Whois download). Only
  shortcuts that exist: update it with the code. The toasts of that corner sit above it,
  hidden while it is open.
- **Fullscreen** (`#tree-fullscreen`, `js/capture_page.js`): only the capture bar, the
  tree and the panels; the site header and the footers hidden (`body.lk-focus-mode`),
  the browser in fullscreen when it allows it. Esc or a second click leaves.
- **Path to a node** (`tracePath()`, `clearPath()`), **off by default**: when
  *Show the path to the node* is on in the Display menu (`#tree-path-hover`,
  `setPathHover()`, remembered in this browser, `lk-tree-path-hover`), on hover
  or keyboard focus of a node, the nodes and links from the first page to it
  are in the accent colour, the rest of the tree dimmed (`.is-tracing`, `.is-path`).
- Links between the nodes (`path.link`, thin, round ends) and the box *triggered from a previous
  capture* (`.lk-tree-parent`) are themed too.

The IDs and classes other code relies on are kept: `#node_<uuid>`, `g.node`,
`.node_data > rect` (legend filter, selection of the node of the side panel),
`#screenshot_thumbnail`, `#icons_<key>`.



## Exploring the tree

Everything uses the data of the tree dump only (`GenericAPI_tree_dump`), nothing
guessed. Code at the end of `js/tree.js`, styles at the end of `css/tree.css`.

The controls at the top right are few: *Find a node*, the zoom, *Center*, and one
**Display** menu (`#tree-background`, stays open while used) grouping the levels
shown, the path on hover and the background.

- **View from a node**: `/tree/<capture>/node/<node>` (route `tree`,
  `view_uuid`; a URL node is shown from its host node, an unknown one shows
  the whole tree with a warning). The page is the usual capture page; the tree
  starts at this node (`data-view` on `#tree_js`, `findPath()`). Crumbs top
  left (`#tree-crumbs`): *Whole tree* › the host nodes on the way › the node
  shown, each one a link to the view from it, so the browser Back button goes
  up the levels. Opened from the button on a card or from the selection.
- **Levels** (`#tree-depth` in the Display menu, `setDepth()`): 1, 2, 3 or All levels shown (on a phone, below 768 px, the tree opens with 2 levels, unless the page asks for a node, and the legend folded), the
  deeper nodes folded with their count on their fold button.
- **Find a node** (`#tree-search`, `runSearch()`): hostname (or punycode), IP
  or name server, as typed. The matching nodes are outlined, the others
  dimmed; their folded branches are unfolded. Enter / ↓ goes to the next match,
  Shift + Enter / ↑ to the previous one, ✓✓ selects every match, the cross (or Escape) clears the search.
- **Selection** (`selected_nodes`, `.is-multi-selected`): Ctrl, ⌘ or Shift +
  click on a card adds or removes it (a plain click still opens its details).
  The bar at the bottom (`#tree-selection`) says how many and offers: *View
  from here* (one node), *Details* and *Other captures* (side panel tabs, at
  most 8, `PANEL_MAX`), *Copy hostnames* (one per line), *Export* (JSON, the
  data of each node without its children, `<capture>_nodes.json`) and *Clear*
  (or Escape).
- The search, the selection and the legend filter stay on the nodes that are
  folded and unfolded again (`applyMarks()` after each `update()`).
- **Picture of this tree** (Download menu, `#download-tree-png`, `exportTreePNG()`):
  the tree as it is shown (folded branches stay folded, current theme) as a PNG,
  `<capture>_tree.png`, twice the size of the layout (at most 16 000 px wide or
  high). Drawn in the browser, no request to the server: the SVG is copied with
  the styles the page gives it (`EXPORT_STYLES`), the icons of the sprite and the
  images inlined, cropped to the tree, on the background of the page.
- **Select all matches** of the legend filter (`#legend-select`, shown while a
  filter is on): every node having one of the icons chosen, folded ones
  included (their branches are unfolded), is added to the selection.
