# Capture list

The recent captures tables (`#IndexTable`): home page (`home/home.html`) and
recent / hidden / per category captures (`home/index.html`).

One row per capture: preview, title (link to the capture), initial URL with a
copy button, then either "No redirect" or the hostname trail
(`google.be › www.google.be › www.google.com`, an "Unencrypted hop" warning if
one URL is `http://`), and a folded redirect chain with a copy button per step
and the link to download the redirects. The time column shows "2 hours ago"
over the date and time, in the browser time zone, and a **View capture** button
at the bottom right of the row.

On phones the table becomes a list of blocks: the time goes on its own line
under the capture, and the button moves under the preview, on the left
(`.lk-capture-view-side`), so it never covers the text.

The title, the URL and the redirect URLs are shown in full and wrap on several
lines when they are long; only on phones (576 px and less) are they cut on one
line with an ellipsis (the full value stays in the copy buttons).
The time column only takes the width of its content; the capture column gets
the rest of the row.

## Data

The rows are rendered on the server: `post_table()` (`website/web/__init__.py`)
builds the JSON of `POST /tables/indexTable/` (`page.display`: title, URLs, capture
time, redirects, links, as values), then `_capture_rows()` renders the two cells of
each row with `templates/macros/capture_row.html` (`capture_cell()`, `time_cell()`)
and adds them as `html.capture` and `html.time`. The answer is cached 60 s for the
anonymous users, rendered cells included. `js/components/capture_list.js` only
inserts them, and fills the "2 hours ago" and the local date of the `<time>` from
its `datetime` (the time zone of the browser).

Search and paging stay server-side; the render function gives DataTables the
`filter` value of the JSON for the search.

## Files

| File | Role |
|------|------|
| `templates/macros/capture_row.html` | The cells of a row: `capture_cell()`, `time_cell()`, `preview()`, `route()` |
| `website/web/__init__.py` | `_capture_rows()`, `_split_url()`, `_hop_trail()`, `identicon()` |
| `static/js/components/capture_list.js` | `lkIndexColumns()`, `lkPivotColumns()`: the DataTables columns, the local time |
| `static/css/components/capture-list.css` | Table and row look |
| `static/js/components/capture_preview.js` | The click on the blurred screenshot, the identicon when it does not load |
| `static/css/components/capture-preview.css` | Its look |

The table needs `class="table lk-capture-table"` and
`data-lk-icons="{{ url_for('bootstrap.static', filename='icons/bootstrap-icons.svg') }}"`
(Bootstrap Icons sprite used by the row icons). `js/render_tables.js` uses
`lkIndexColumns()` when it is loaded (pages extending `layouts/page.html`),
the previous three columns otherwise.

## Preview: blurred screenshot

Each row shows the screenshot of the capture (its thumbnail, `thumbnail` route,
256 px wide, loaded lazily), **always blurred first**: a captured page can show
anything. A click never shows it in the clear: it goes from strongly blurred
(`.is-blurred`) to slightly blurred (`.is-peek`, enough to see the layout and
the colours, not the details of an image: some pages are a single shocking
picture); another click blurs it strongly again (`aria-pressed`). The clear
screenshot is only in the capture itself. So that the light blur does not look
broken, the labels drawn on the thumbnail (CSS) say what to do: "Click to
preview" when strongly blurred, "Open to see all" (open the capture) after the click
("Preview" / "Open to see" on phones); the tooltip explains why.

When a capture has no screenshot (the thumbnail does not load), an identicon
takes its place: a 5×5 symmetric pattern and a hue computed from the hostname
of the final page, like the GitHub avatars. Same site, same icon. It is rendered
with the row (`identicon()`, hidden) and shown by `js/components/capture_preview.js`
when the image fails.

## Home page: compact list

On the home page the same table has `data-lk-compact`: `js/render_tables.js`
removes every DataTables control (`layout` with all positions set to `null`):
the 10 latest captures, no paging, no "per page", no search. A "See all
captures" button under the list (and the link next to the title) opens the
full list (route `index`).

## Categories (logged in users)

For the logged in users (admins), for now, each row shows the categories of the
capture under its title, as MISP tags with the colour of their type
(`misp_tag()` of `macros/misp.html`, [misp-tags.md](misp-tags.md)); a click lists the captures of
that category. `post_table` (`indexTable`) reads them from the index for the rows
of the page only, in one round trip (`get_captures_categories()` in
`lookyloo/indexing.py`: a pipeline of `SMEMBERS capture_indexes|<uuid>|categories`),
never from the files of the captures; the anonymous answer (cached 60 s) has none.
Only the indexed captures have them, like the category filter.

## While it loads

`static/js/components/table_skeleton.js` (a module loaded by `layouts/page.html`):
while a list of captures loads (any `.lk-capture-table`: the home, Recent captures,
Hidden, the captures of the pivot pages), the rows of the page are replaced by
placeholders in their shape, vitrine `<vt-skeleton>` (preview, title, URL, facts,
time, button), the whole width of the table, one per row of the page (3 to 10).
The eyes of the logo (the processing indicator of DataTables) stay over them.
Shown at once (before the first answer), then before each request of DataTables
(`preXhr.dt`) until its rows are drawn (`draw.dt`), events bound on the table itself.

Also loaded by `tree/tree.html` (with `loader.js`, `datatables.js` and
`datatables.css`): the lists of captures of the pivot pages opened in the side
panel of the capture page (IP, hostname, URL…) get the same placeholders and the
eyes. A table that is already a DataTable when the script sees it (created as
soon as the panel is inserted) gets them only while its request runs
(`settings.jqXHR`), so a table already drawn never keeps them.

Every other DataTables table that loads its rows (`ajax`) gets placeholders too:
one bar per column (`genericRow`). And a panel of the side panel that loads shows,
under the eyes, the shape of a panel: a header card and a few rows
(`window.lkPanelSkeleton()`, called by `loading()` in `js/side_panel.js`).

## Visibility (logged in users only)

For the logged in users (admins), each row of the captures index and of the
recent captures of the home page shows the visibility of the capture under its
time: **Public**, **Unlisted** or **Private**, with the icons and colours of the
capture bar (`.lk-row-visibility` in `css/components/capture-list.css`, set by
`time_cell()` of `macros/capture_row.html`). `get_index()` gives it with each
capture; it is not in the JSON for the visitors.
