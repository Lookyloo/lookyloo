# Tutorial

A guided tour of the page, for beginners: the explained element is highlighted
(a hole in a dark veil) and a card explains it, with Previous / Next / Stop.
Every page extending `layouts/page.html` can have one. **The capture page** (it does
not use `layouts/page.html`) loads `js/components/tour.js` and `tour.css` itself and
has its tour at the end of `tree/tree.html`, written for a demo: the page, what was
captured, the screenshot, the Capture / Analysis / Actions / Download menus, Hide menu,
find a node, zoom and move, fullscreen, center, Display, legend & filter (any / all,
select all matches), a node and its chips, the final page and its favicon, view from
here, fold, selecting several nodes; then the tour opens the details of the node of the
final page (else the first node) in the side panel, its first URL open, and explains
them: the node and its buttons, the flags, the sections (URLs, Resources, Cookies,
Network, IPs, DNS), a URL, open it alone, Request / Response; then the right click on a
selected text (search on Lookyloo, decode, [decode-menu.md](decode-menu.md)), the
keyboard shortcuts, and a last step. When the tour stops, the details it opened are
closed (not the ones that were already open). Keep it in step with the page: a new
feature of the tree gets its step. It is not part of the full tour.

The "Tutorial" button of the site header (`#lk-tour-menu-btn`) offers:

- **Start the tour of this page** (disabled when the page has no tour);
- **Full tour of Lookyloo**: the pages of `#lk-tour-full-pages`, one after the
  other. That list is a hidden `<nav>` of links built with `url_for` in
  `partials/header.html`: the script clicks the next link, it never reads a URL
  from the page. Leaving the full tour for another page stops it.
  The list follows the rules of the menu: the Explore pages are only in it for
  logged-in users, and a disabled page (`page_enabled()`,
  [disabled_pages.md](disabled_pages.md)) never is, so the tour never goes to
  a page the visitor cannot see.

## Adding a tour to a page

```jinja
{% from 'macros/tour.html' import tour %}
{% block tour %}{{ tour([
  (None, "Title", "A step without element: a centred card."),
  ("#some-element", "Title", "Explains this element."),
  ("#menu-entry", "Title", "An entry of a menu, shown open.", "#menu-toggle"),
]) }}{% endblock %}
```

Steps whose element is missing or hidden are skipped (optional features,
logged-in only parts). The steps are a JSON data block, never executed.

A step can also be a dict, for two more keys:

- `frame: 'side-panel'`: the selector is in the page shown in the side panel (the
  details of a node, `lkSidePanel.currentFrame()`); the element is put in the middle
  of the frame. Missing when it comes (this node does not have it, the panel was
  closed): the next step in the same direction.
- `prepare: 'name'`: the tour awaits `window.lkTourPrepare.name()` before the step
  (again when coming back to it), the card saying *Opening…*, its buttons disabled.
  `js/tree.js` has `final-node` (opens the details of the node of the final page and
  waits until they are drawn) and closes them on `lk-tour:stop`.

The steps of a tour are chosen when it starts; the ones in the side panel or prepared
are checked when they come.

Files: `static/js/components/tour.js`, `static/css/components/tour.css`,
`templates/macros/tour.html`.
