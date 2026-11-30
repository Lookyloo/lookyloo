// While a table loads, placeholders in the shape of its rows. A list of captures
// (.lk-capture-table: #IndexTable of the home and Recent captures / Hidden, the
// captures of the pivot pages, also in the side panel of the capture page): vitrine <vt-skeleton> (vendor/vitrine/, tools/3rdparty.py) for the
// preview, the title, the URL, the facts, the time and the button, the whole width of
// the table, one per row of the page (at most 10). The eyes of the logo stay over them
// (the processing indicator of DataTables, js/components/datatables.js). Loaded as a
// module by layouts/page.html and tree/tree.html. Any other DataTables table: one bar
// per column. window.lkPanelSkeleton(): a header card and a few rows, for a panel
// that loads (js/side_panel.js). Doc: doc/ui/capture-list.md
import '../../vendor/vitrine/esm/vt-skeleton.js';

const bone = (shape, attrs = {}) => {
    const node = document.createElement('vt-skeleton');
    node.setAttribute('shape', shape);
    node.setAttribute('active', '');
    Object.entries(attrs).forEach(([key, value]) => node.setAttribute(key, value));
    // The colours of the site (light / dark)
    node.style.setProperty('--vt-skeleton-color', 'var(--lk-color-surface-2)');
    node.style.setProperty('--vt-skeleton-highlight', 'var(--lk-color-surface)');
    return node;
};

const row = (columns) => {
    const tr = document.createElement('tr');
    tr.className = 'lk-skeleton-row';
    tr.setAttribute('aria-hidden', 'true');
    const td = document.createElement('td');
    td.colSpan = columns;
    const line = document.createElement('div');
    line.className = 'lk-skeleton-capture';
    const text = document.createElement('div');
    text.className = 'lk-skeleton-text';
    text.append(bone('heading', {width: '55%'}), bone('text', {lines: '1', width: '40%'}), bone('text', {lines: '1', width: '30%'}));
    const side = document.createElement('div');
    side.className = 'lk-skeleton-side';
    side.append(bone('block', {width: '90px', height: '12px'}), bone('block', {width: '110px', height: '10px'}), bone('button', {width: '120px'}));
    line.append(bone('block', {width: '128px', height: '80px', radius: '8px'}), text, side);
    td.appendChild(line);
    tr.appendChild(td);
    return tr;
};

// Any other table: one bar per column, of decreasing width
const genericRow = (columns) => {
    const tr = document.createElement('tr');
    tr.className = 'lk-skeleton-row';
    tr.setAttribute('aria-hidden', 'true');
    for (let i = 0; i < columns; i++) {
        const td = document.createElement('td');
        td.appendChild(bone('text', {lines: '1', width: `${Math.max(35, 85 - i * 12)}%`}));
        tr.appendChild(td);
    }
    return tr;
};

const show = (table, on) => {
    const body = table.tBodies[0] || table.appendChild(document.createElement('tbody'));
    body.querySelectorAll('.lk-skeleton-row').forEach(tr => tr.remove());
    body.classList.toggle('lk-skeleton-loading', on);
    if (!on) return;
    const api = window.DataTable?.isDataTable?.(table) ? new window.DataTable(table) : null;
    const count = Math.max(3, Math.min(10, api ? api.page.len() : 10));
    const columns = table.tHead?.rows[0]?.cells.length || 2;
    const make = table.classList.contains('lk-capture-table') ? row : genericRow;
    for (let i = 0; i < count; i++) body.appendChild(make(columns));
};

// Each list of captures: placeholders at once (before its first answer), then before each
// request (preXhr) until its rows are drawn (draw). The events are bound on the table
// itself (with DataTables 2 they do not reach the document).
const follow = (table) => {
    if (table.dataset.lkSkeleton !== undefined || !window.jQuery) return;
    table.dataset.lkSkeleton = '';
    const settings = window.DataTable?.isDataTable?.(table) ? new window.DataTable(table).settings()[0] : null;
    if (settings) {
        // Already a DataTable (created before this script saw it, in a panel): only
        // while its request runs, the next draw removes them
        if (settings.jqXHR && settings.jqXHR.readyState !== 4) show(table, true);
    } else if (!table.querySelector('tbody tr:not(.lk-skeleton-row)')) {
        show(table, true);
    }
    window.jQuery(table)
        .on('preXhr.dt', () => show(table, true))
        .on('draw.dt xhr.dt', () => show(table, false));
};
// The lists of captures, and every DataTables table that loads its rows (ajax)
const scan = () => document.querySelectorAll('table.lk-capture-table, table.dataTable').forEach(table => {
    if (table.classList.contains('lk-capture-table')) return follow(table);
    const settings = window.DataTable?.isDataTable?.(table) ? new window.DataTable(table).settings()[0] : null;
    if (settings?.ajax) follow(table);
});

// A panel that loads (js/side_panel.js): a header card and a few rows of a table
window.lkPanelSkeleton = () => {
    const wrap = document.createElement('div');
    wrap.className = 'lk-panel-skeleton';
    wrap.setAttribute('aria-hidden', 'true');
    const head = document.createElement('div');
    head.className = 'lk-panel-skeleton-head';
    const text = document.createElement('div');
    text.className = 'lk-skeleton-text';
    text.append(bone('text', {lines: '1', width: '20%'}), bone('heading', {width: '45%'}), bone('text', {lines: '1', width: '70%'}));
    head.append(bone('block', {width: '40px', height: '40px', radius: '10px'}), text);
    const rows = document.createElement('div');
    rows.className = 'lk-panel-skeleton-rows';
    for (let i = 0; i < 6; i++) rows.appendChild(bone('text', {lines: '1', width: `${95 - (i % 3) * 15}%`}));
    wrap.append(head, rows);
    return wrap;
};
scan();
new MutationObserver(scan).observe(document.body, {childList: true, subtree: true});
