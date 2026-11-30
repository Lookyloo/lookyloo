# Tables (DataTables)

On the pages extending `layouts/page.html`, every DataTable gets the same
controls, the capture tree keeps the default DataTables look.

- `static/js/components/datatables.js`: `DataTable.defaults.language`, loaded
  after the library and before the tables are created (`renderTables()` in
  `js/generic.js`, on `DOMContentLoaded`). The eyes loader as the processing
  indicator, "Filter" field without label, "10 per page", "1–10 of 45", arrows
  for the pagination. A table can still set its own texts in
  `js/render_tables.js` (`#IndexTable`: "Filter by title or URL").
- `static/css/components/datatables.css`: rows per page and filter field as
  pills, pagination buttons (current page in the accent colour, first / last
  hidden on phones), info text, ordering arrows.

Only the look changes: `paging`, `ordering` and `searching` stay as set per
table in `js/render_tables.js`. The ordering arrows are only shown on the
columns that could already be ordered.

The eyes loader itself: [loader.md](loader.md).

## Back to the top of a vitrine table

In the panels (`js/capture_panels.js`, `addTableTop()`), each vitrine table is
wrapped (`.lk-table-wrap`) with a small round ↑ button (`.lk-table-top`, style in
`css/components/capture-panels.css`). It sticks to the bottom right of the view
while the table is scrolled (the page or the side panel), above the footer of the
table, and shows once the top of the table is out of view (an IntersectionObserver
on a sentinel at the top of the table, another on the table). The table can also
scroll inside itself (the sticky header of `variant="full"`: its body has its own
scroll bar, in its shadow DOM): its scroll events are caught in the capture phase
on the shadow root, and the button shows once that body is scrolled. A click
scrolls both back to the top of the table.

## No "All" per page above 500 rows

vt-table always offers **All** in its Per page menu. Drawing thousands of rows
at once takes far too long, so above 500 rows (`ALL_MAX`, `limitAll()` in
`js/capture_panels.js`) that option is removed from the shadow DOM of the table,
again after each render (MutationObserver), the pager being drawn again each time.
