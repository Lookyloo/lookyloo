// Panels of the Capture menu (tree/tree.html, tree/modals/*), restyled with the
// vitrine web components (vendor/vitrine/, tools/3rdparty.py):
// <vt-json> (MISP export, IndexedDB), <vt-table> (cookies, local storage, OPFS,
// WebAuthn credentials), <vt-stats> (statistics), <vt-log> (console messages).
// Loaded as a module by the capture page and by the "Open as a page" versions of
// the panels. The content of a panel is set up by setupCapturePanels(root), called
// when it is shown (js/side_panel.js) or when the page loads. Doc: doc/ui/capture-panels.md
// Paths of vitrine and theme of the site (js/components/vitrine.js)
import { configure } from './components/vitrine.js';
import { jsonViewButton, setupJsonFormat } from './components/json_view.js';
import '../vendor/vitrine/esm/vt-json.js';
import '../vendor/vitrine/esm/vt-table.js';
import '../vendor/vitrine/esm/vt-stats.js';
import '../vendor/vitrine/esm/vt-log.js';
import '../vendor/vitrine/esm/vt-tags.js';
import '../vendor/vitrine/esm/vt-terminal.js';

// MISP exports embed the resources of the capture: vitrine's maximum (50 MiB)
const MAX_JSON = 52428800;
configure({ maxSize: MAX_JSON });

// ---- Helpers ----

const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
};

// Same date as the tables of the site (render_datetime_with_tz, js/generic.js)
const datetime = (value) => (typeof render_datetime_with_tz === 'function' ? render_datetime_with_tz(value) : new Date(value).toString());

// A date in a table cell: date, time and time zone of the reader, each styled (inline
// styles on the --lk-* tokens: the cell is inside the shadow DOM of <vt-table>);
// under them, smaller, the zone name and UTC. Its zone is the one of that day
// (summer time: CEST, winter time: CET).
const dateTimeCell = (value) => {
    const date = new Date(typeof value === 'number' || /^\d+$/.test(String(value)) ? Number(value) : value);
    if (isNaN(date)) return document.createTextNode(String(value));
    const pad = (n) => String(n).padStart(2, '0');
    const zone = (style) => new Intl.DateTimeFormat('en-GB', {timeZoneName: style}).formatToParts(date)
        .find(part => part.type === 'timeZoneName')?.value || '';
    const wrap = document.createElement('time');
    wrap.dateTime = date.toISOString();
    wrap.title = `${date.toString()}\nUTC: ${date.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC')}`;
    Object.assign(wrap.style, {display: 'inline-flex', flexWrap: 'wrap', alignItems: 'baseline', columnGap: '6px',
                               fontVariantNumeric: 'tabular-nums', whiteSpace: 'nowrap'});
    const day = el('span', null, `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`);
    day.style.fontWeight = '600';
    const time = el('span', null, `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`);
    const tz = el('span', null, zone('short'));
    tz.title = zone('long');
    Object.assign(tz.style, {padding: '0 5px', border: '1px solid var(--lk-color-rule)', borderRadius: '4px',
                             color: 'var(--lk-color-muted)', fontSize: '0.72rem', lineHeight: '1.4'});
    // Under it, smaller: the name of the zone and the same moment in UTC
    const offset = zone('shortOffset').replace('GMT', 'UTC') || 'UTC';
    const small = (text) => {
        const line = el('span', null, text);
        Object.assign(line.style, {flexBasis: '100%', color: 'var(--lk-color-muted)', fontSize: '0.72rem'});
        return line;
    };
    const utc = `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())} UTC`;
    wrap.append(day, time, tz, small(`${zone('long')} (${offset})`), small(utc));
    return wrap;
};

// Copy to the clipboard, and say it on the button for 2 seconds
function copyWithFeedback(button, text) {
    const label = button.querySelector('span') || button;
    const before = label.textContent;
    const show = (message, ok) => {
        label.textContent = message;
        button.classList.toggle('is-copied', ok);
        button.classList.toggle('is-copy-failed', !ok);
        clearTimeout(button.lkCopyTimer);
        button.lkCopyTimer = setTimeout(() => {
            label.textContent = before;
            button.classList.remove('is-copied', 'is-copy-failed');
        }, 2000);
    };
    if (!navigator.clipboard) {
        show('Copy failed', false);
        return;
    }
    navigator.clipboard.writeText(text).then(() => show('Copied', true), () => show('Copy failed', false));
}

const downloadText = (text, filename, type = 'application/json') => {
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([text], { type }));
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
};

// ---- Tables (<vt-table data-lk-table="kind">, rows in the next <script type="application/json">) ----

// true / false / null / None (a boolean, or a text that says it): styled like in
// the JSON viewer (vitrine's keyword colour, monospace), in every table
const LITERAL = /^(true|false|null|none|undefined)$/i;
const literal = (value) => {
    const text = typeof value === 'boolean' ? String(value)
        : (value === null ? 'null' : (typeof value === 'string' && LITERAL.test(value.trim()) ? value.trim() : null));
    if (text === null) return null;
    const span = document.createElement('span');
    span.className = 'lk-literal';
    span.textContent = text;
    // Inside the shadow DOM of the table: CSSOM, with vitrine's own variable
    span.style.color = 'var(--_syntax-keyword, var(--vt-syntax-keyword, #7a3ec8))';
    span.style.fontFamily = 'var(--vt-font-mono, ui-monospace, monospace)';
    return span;
};
const literalOr = (value) => literal(value) ?? value;

// A text with "key: True" pairs (the details of a partitioned cookie): the values styled
const literalsInText = (value) => {
    if (typeof value !== 'string' || !/:\s*(true|false|none|null)\b/i.test(value)) return value || '—';
    const wrap = document.createElement('span');
    let last = 0;
    for (const match of value.matchAll(/(:\s*)(true|false|none|null)\b/gi)) {
        const start = match.index + match[1].length;
        wrap.append(value.slice(last, start), literal(match[2]));
        last = start + match[2].length;
    }
    wrap.append(value.slice(last));
    return wrap;
};

// Booleans: filtered with Yes / No, shown as true / false
const yesNo = { type: 'boolean', align: 'center', width: 100, render: (value) => literalOr(Boolean(value)) };

// A value that is JSON (an object or an array, often in the storage): pretty, in a
// small <vt-json>; any other value as text
const jsonOrText = (value) => {
    const word = literal(value);
    if (word) return word;
    if (typeof value !== 'string') return value;
    const text = value.trim();
    if (!(text.startsWith('{') && text.endsWith('}')) && !(text.startsWith('[') && text.endsWith(']'))) return value;
    let data;
    try {
        data = JSON.parse(text);
    } catch (e) {
        return value;
    }
    const viewer = document.createElement('vt-json');
    viewer.setAttribute('path', 'false'); // no Copy path bar
    viewer.className = 'lk-vitrine';
    viewer.setAttribute('view', 'raw');
    viewer.setAttribute('max-height', '320px');
    viewer.content = text;
    // Under it, "View larger": the value in a tab of its own (js/components/json_view.js)
    const wrap = el('div', 'lk-json-cell');
    wrap.append(viewer, jsonViewButton(data, 'JSON value', viewer));
    return wrap;
};

// A link that opens a panel (js/side_panel.js reads the click through the shadow DOM)
const panelLink = (text, target, remote) => {
    const link = el('a', 'lk-table-link', text);
    link.href = `#${target}`;
    link.setAttribute('role', 'button');
    link.dataset.bsToggle = 'modal';
    link.dataset.bsTarget = `#${target}`;
    link.dataset.remote = remote;
    return link;
};

// ---- Copy buttons next to the values (every panel of the side panel) ----


const cleanValue = (value) => String(value ?? '').replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '').trim();

// A small copy button (Bootstrap Icons "copy"). Styled inline as well: inside the
// vitrine tables it is in a shadow DOM that our stylesheets do not reach.
// The copy button of every value: js/components/actions.js (one look on every panel:
// an icon, a green check once clicked). value: a string or a function giving it
function copyButton(value, doc = document) {   // eslint-disable-line no-unused-vars
    return window.lkActions.copy(() => cleanValue(typeof value === 'function' ? value() : value));
}
window.copyButton = copyButton;

// A cell content (text or node) followed by its copy button
const withCopy = (content, value) => {
    if (value === null || value === undefined || value === '') return content;
    // A JSON value is shown in a <vt-json>: no copy button under it
    if (content instanceof Element && (content.localName === 'vt-json' || content.classList.contains('lk-json-cell'))) return content;
    const wrap = el('span');
    wrap.append(content, copyButton(value));
    return wrap;
};
// Column helper: the value as it is (true / false / null styled), with a copy button
const copyText = (value) => withCopy(literalOr(value), typeof value === 'string' ? value : JSON.stringify(value));

// Our own markup: the facts, file names, origins and report values get a copy
// button (not the ones with a control or a copy button already)
const setupCopyButtons = (root) => {
    root.querySelectorAll('.lk-panel-facts dd, .lk-file-name, .lk-report-value, [data-lk-copy]').forEach(node => {
        if (node.dataset.lkCopyReady !== undefined) return;
        node.dataset.lkCopyReady = '';
        if (node.querySelector('button, input, select, textarea, form, vt-table, vt-json, vt-log, .lk-panel-tags, [data-lk-copy]')) return;
        const value = cleanValue(node.dataset.lkCopy ?? node.textContent);
        if (!value) return;
        const button = copyButton(value, node.ownerDocument);
        if (node.matches('a')) node.after(button); else node.appendChild(button);
    });
};

// A small button in a table cell, in the look of the site buttons (.btn-sm
// outline): styled inline, the cells are in the shadow DOM of the component;
// the --lk-* tokens cross it, so it follows the light / dark theme
// Bootstrap Icons list-ul
const LIST_ICON = 'M5 11.5a.5.5 0 0 1 .5-.5h9a.5.5 0 0 1 0 1h-9a.5.5 0 0 1-.5-.5m0-4a.5.5 0 0 1 .5-.5h9a.5.5 0 0 1 0 1h-9a.5.5 0 0 1-.5-.5m0-4a.5.5 0 0 1 .5-.5h9a.5.5 0 0 1 0 1h-9a.5.5 0 0 1-.5-.5m-3 1a1 1 0 1 0 0-2 1 1 0 0 0 0 2m0 4a1 1 0 1 0 0-2 1 1 0 0 0 0 2m0 4a1 1 0 1 0 0-2 1 1 0 0 0 0 2';
const DOWNLOAD_ICON = 'M.5 9.9a.5.5 0 0 1 .5.5v2.5a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-2.5a.5.5 0 0 1 1 0v2.5a2 2 0 0 1-2 2H2a2 2 0 0 1-2-2v-2.5a.5.5 0 0 1 .5-.5M7.646 11.854a.5.5 0 0 0 .708 0l3-3a.5.5 0 0 0-.708-.708L8.5 10.293V1.5a.5.5 0 0 0-1 0v8.793L5.354 8.146a.5.5 0 1 0-.708.708z';
// A button in a table cell: js/components/actions.js (doc/ui/actions.md), grey with its icon
const ICON_OF = new Map([[LIST_ICON, 'list'], [DOWNLOAD_ICON, 'download']]);
const tableButton = (label, title, onClick, iconPath = DOWNLOAD_ICON) =>
    window.lkActions.button({ label, title, onClick, icon: ICON_OF.get(iconPath) || 'download' });

// "View all captures": the details panel of a value (every capture with it), a
// panel link drawn like the table buttons. Rows without a detail page: nothing.
const viewCapturesButton = (target, remote, title, value = null) => {
    if (!remote) return '';
    // Blue, like More info: the other captures with the value, as a panel
    const link = window.lkActions.viewAll(`#${target}`, title);
    link.setAttribute('role', 'button');
    link.dataset.bsToggle = 'modal';
    link.dataset.bsTarget = `#${target}`;
    link.dataset.remote = remote;
    // The value it is about: the title of the tab it opens (js/side_panel.js, titleOf)
    if (value) link.dataset.lkValue = value;
    return link;
};
// The same, as a small icon next to a value (the URLs of a cell, js nodesCell)
const viewCapturesIcon = (target, remote, title, value = null) => {
    const link = viewCapturesButton(target, remote, title, value);
    if (!link) return '';
    link.lastChild.remove();    // the label: the icon only
    link.setAttribute('aria-label', title);
    Object.assign(link.style, { padding: '0.05rem 0.35rem', fontSize: '0.75rem', verticalAlign: 'middle' });
    return link;
};
// The last column of the tables of the Analysis panels: that button
const viewCapturesColumn = (target, title) => ({
    key: 'detail', label: 'Actions', width: 190, sortable: false, filterable: false,
    format: () => '', render: (value) => viewCapturesButton(target, value, title),
});

// ---- MISP tags, drawn like MISP 3 (its events index): the tag split by
// misp_tag_view() / _misp_tag() of website/web/__init__.py ({name, namespace,
// value, lane, colour, clear}). Inline styles on the --lk-* tokens: the same in
// the light DOM and inside the vitrine tables (shadow DOM). The Jinja twin is
// macros/misp.html; the CSS twin .lk-misp-mk / .lk-misp-chip. ----
// The renderer is shared: js/components/misp_tag.js (lkMispTag)
const mispTag = (tag) => window.lkMispTag(tag);

// ---- A vitrine table whose selected rows are sent with its form
// (data-lk-form-select): each selected row gives a hidden field (row.field or the
// attribute value, row.value); the rows with "selected": true are selected at
// first; [data-lk-select-count] says how many. ----
const setupSelectForms = (root) => {
    root.querySelectorAll('vt-table[data-lk-form-select]:not([data-lk-select-ready])').forEach(table => {
        const form = table.closest('form');
        if (!form) return;
        table.dataset.lkSelectReady = '';
        const count = form.querySelector('[data-lk-select-count]');
        const submit = form.querySelector('button[type="submit"]');
        const extra = () => (form.querySelector('textarea[name="user_urls"]')?.value || '').split('\n').filter(line => line.trim()).length;
        // [data-lk-select-chips]: the chosen rows above the table, as tags with a remove
        // button (row.chip: a MISP tag; else the text of the row)
        const chips = form.querySelector('[data-lk-select-chips]');
        const keyOf = (row) => row[table.getAttribute('row-key')];
        const drawChips = () => {
            if (!chips) return;
            const rows = table.selection || [];
            chips.replaceChildren();
            if (!rows.length) {
                chips.appendChild(el('span', 'lk-pivot-description', chips.dataset.lkEmpty || 'Nothing chosen.'));
                return;
            }
            rows.forEach(row => {
                const item = el('span', 'lk-chosen');
                item.appendChild(row.chip ? mispTag(row.chip) : el('span', null, row.url || keyOf(row)));
                const remove = el('button', 'lk-chosen-remove');
                remove.type = 'button';
                remove.title = 'Remove';
                remove.setAttribute('aria-label', `Remove ${row.tag || row.url || keyOf(row)}`);
                remove.textContent = '×';
                remove.addEventListener('click', () => {
                    table.select((table.selectedKeys || []).filter(key => key !== keyOf(row)));
                    table.dispatchEvent(new CustomEvent('vt-select'));
                });
                item.appendChild(remove);
                chips.appendChild(item);
            });
        };
        const update = () => {
            drawChips();
            const n = (table.selection || []).length;
            const total = n + extra();
            const noun = table.dataset.lkSelectNoun || 'row';
            const plural = noun.endsWith('y') ? `${noun.slice(0, -1)}ies` : `${noun}s`;
            if (count) count.textContent = `${n} ${n === 1 ? noun : plural} chosen`;
            if (submit && table.dataset.lkSelectRequired !== undefined) submit.disabled = total === 0;
        };
        table.addEventListener('vt-select', update);
        form.addEventListener('input', update);
        // data-lk-no-select-all: each row is chosen one by one. vt-table has no option
        // for it: its "select all" boxes (header, groups) and its selection menu are
        // hidden in its shadow DOM, and Ctrl/⌘+A is stopped (not in its search field)
        if (table.dataset.lkNoSelectAll !== undefined) {
            customElements.whenDefined('vt-table').then(() => {
                if (!table.shadowRoot) return;
                const style = document.createElement('style');
                style.textContent = 'thead .tb-check, .tb-group-inner .tb-check, .tb-select-more { display: none !important; }';
                table.shadowRoot.appendChild(style);
            });
            table.addEventListener('keydown', (event) => {
                const inField = event.composedPath()[0]?.matches?.('input, textarea');
                if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'a' && !inField) {
                    event.stopPropagation();
                    event.preventDefault();
                }
            }, true);
        }
        customElements.whenDefined('vt-table').then(() => {
            // After setupTables gave the data
            requestAnimationFrame(() => {
                const keys = (table.data || []).filter(row => row.selected).map(row => row[table.getAttribute('row-key')]);
                if (keys.length) table.select(keys);
                update();
            });
        });
        form.addEventListener('submit', () => {
            form.querySelectorAll('input[data-lk-from-table]').forEach(input => input.remove());
            (table.selection || []).forEach(row => {
                const input = document.createElement('input');
                input.type = 'hidden';
                input.name = row.field || table.dataset.lkFormSelect;
                // The value of the row, or its key (the categories: the machinetag)
                input.value = row.value ?? row[table.getAttribute('row-key')];
                input.dataset.lkFromTable = '';
                form.appendChild(input);
            });
        });
    });
};

// ---- Analysis > In this capture (tree/modals/tree_*.html) ----

// Shows the node in the tree (js/tree_modals.js, LocateNode), from the side panel
// or a detached window
const locateNode = (hostnode) => {
    const page = typeof capturePage === 'function' ? capturePage() : window;
    (page?.LocateNode || window.LocateNode)?.(hostnode);
};

// The URLs of the capture with the value, each one shows its node in the tree;
// folded when there are more than 3
// A long URL cut in the middle, for display (the full URL in the title and the copy
// button): scheme and host kept whole, then the start and the end of the rest (the
// end often says the most: /login.php, ?id=). A host too long is cut in its middle.
const SHORT_URL_MAX = 120, SHORT_URL_TAIL = 30;
const shortUrl = (url) => {
    if (typeof url !== 'string' || url.length <= SHORT_URL_MAX) return url;
    const match = /^([a-z][a-z0-9+.-]*:\/\/)?([^/]*)(.*)$/i.exec(url);
    const head = match[1] || '', host = match[2], path = match[3];
    if (head.length + host.length > SHORT_URL_MAX - SHORT_URL_TAIL - 2) {
        const keep = SHORT_URL_MAX - head.length - 1;
        return `${head}${host.slice(0, keep - Math.floor(keep / 2))}…${host.slice(-Math.floor(keep / 2))}`;
    }
    const room = SHORT_URL_MAX - head.length - host.length - 1;
    return `${head}${host}${path.slice(0, room - SHORT_URL_TAIL)}…${path.slice(-SHORT_URL_TAIL)}`;
};

const nodesCell = (nodes) => {
    if (!Array.isArray(nodes) || !nodes.length) return '';
    const list = el('ul', 'lk-node-list');
    nodes.forEach(node => {
        const item = el('li');
        const button = el('a', 'lk-table-link', shortUrl(node.url));
        button.href = '#';
        button.setAttribute('role', 'button');
        button.title = `${node.url}\nShow the node in the tree`;
        button.addEventListener('click', (event) => { event.preventDefault(); locateNode(node.hostnode); });
        item.append(button, copyButton(node.url));
        // Several URLs in one cell: each one its own "other captures" (#urlDetailsModal)
        if (node.detail) item.append(' ', viewCapturesIcon('urlDetailsModal', node.detail, 'Every capture with this URL'));
        if (node.embedded) item.append(' ', el('em', null, '(embedded)'));
        list.appendChild(item);
    });
    if (nodes.length <= 3) return list;
    const details = el('details');
    const summary = el('summary', null, `${nodes.length} URLs`);
    // Copy all the URLs at once (one per line)
    const all = copyButton(() => nodes.map(node => node.url).join('\n'));
    all.title = 'Copy all the URLs';
    all.setAttribute('aria-label', 'Copy all the URLs');
    summary.appendChild(all);
    details.append(summary, list);
    return details;
};
// Text of the nodes for the filter of the column
const nodesText = (nodes) => (Array.isArray(nodes) ? nodes.map(node => node.url).join(' ') : '');

const capturesColumn = { key: 'captures', label: 'Captures', type: 'number' };
// An IP with its flag and geolocation card (js/components/ip_geo.js), when enabled
const geoIp = (node, ip) => (window.lkIpGeo ? window.lkIpGeo.decorate(node, ip) : node);

// An image resource: the image itself next to the pointer while its type is hovered
// or focused (one box for the page, fixed, out of the table)
let imageHoverBox = null;
function imageOnHover(target, src, name) {
    const place = (x, y) => {
        const box = imageHoverBox.getBoundingClientRect();
        imageHoverBox.style.left = `${Math.max(8, x + 16 + box.width > innerWidth ? x - 16 - box.width : x + 16)}px`;
        imageHoverBox.style.top = `${Math.max(8, Math.min(y + 16, innerHeight - box.height - 8))}px`;
    };
    let x = 0, y = 0;
    const show = (event) => {
        if (!imageHoverBox) {
            imageHoverBox = el('div', 'lk-image-hover');
            document.body.append(imageHoverBox);
        }
        const rect = target.getBoundingClientRect();
        x = event.clientX ?? rect.right;
        y = event.clientY ?? rect.top;
        const img = el('img');
        img.alt = name || 'Preview of the image';
        img.src = src;
        img.addEventListener('load', () => imageHoverBox && place(x, y));
        img.addEventListener('error', () => imageHoverBox?.replaceChildren(el('span', 'lk-image-hover-none', 'No preview available')));
        imageHoverBox.replaceChildren(img);
        imageHoverBox.hidden = false;
        place(x, y);
    };
    const hide = () => { if (imageHoverBox) { imageHoverBox.hidden = true; imageHoverBox.replaceChildren(); } };
    target.addEventListener('mouseenter', show);
    target.addEventListener('mousemove', (event) => { x = event.clientX; y = event.clientY; if (!imageHoverBox?.hidden) place(x, y); });
    target.addEventListener('mouseleave', hide);
    target.addEventListener('focus', show);
    target.addEventListener('blur', hide);
}

const TABLES = {
    // Download > Forensic acquisition: the elements with a trusted timestamp
    forensic: [
        { key: 'element', label: 'Element', render: copyText },
        { key: 'download', label: 'File', width: 130, sortable: false,
          render: (value) => {
              // A link of this instance only (the value comes from the JSON of the page)
              const href = sameOrigin(value);
              if (!href) return el('span', 'lk-tt-none', '—');
              return tableButton('Download', 'Download the element', () => { window.location.assign(href); });
          } },
        { key: 'time', label: 'Trusted timestamp', width: 210,
          render: (value, row) => {
              if (!value) return el('span', 'lk-tt-none', 'None');
              const wrap = el('span');
              wrap.append(dateTimeCell(value), ' ');
              const tsr = el('a', 'lk-table-link', '.tsr');
              // Only a link of this instance (never a javascript: or foreign URL)
              const tsr_href = sameOrigin(row.tsr);
              if (tsr_href) tsr.href = tsr_href;
              tsr.title = 'Download the timestamp response (.tsr)';
              wrap.appendChild(tsr);
              return wrap;
          } },
        { key: 'status', label: 'Validation', width: 150,
          render: (value, row) => {
              const badge = el('span', null, row.valid === null ? '—' : value);
              const tone = row.valid === true ? 'success' : row.valid === false ? 'warning' : 'muted';
              Object.assign(badge.style, row.valid === null ? {color: 'var(--lk-color-muted)'} : {
                  display: 'inline-flex', padding: '1px 8px', borderRadius: '999px', fontSize: '0.8em', fontWeight: '600',
                  color: `var(--lk-color-${tone})`, background: `var(--lk-color-${tone}-soft, var(--lk-color-surface-2))`,
                  border: `1px solid var(--lk-color-${tone}-border, var(--lk-color-rule))`,
              });
              // Short, the message of the timestamps service as title
              if (row.valid !== null) {
                  badge.textContent = row.valid ? '✓ Valid' : '! Not validated';
                  badge.title = value;
              }
              return badge;
          } },
    ],
    // Actions > Subsequent captures
    subsequent: [
        { key: 'url', label: 'URL', render: copyText },
        { key: 'source', label: 'Found', width: 200 },
    ],
    // Actions > Manage categories: the machinetag as a MISP tag
    categories: [
        { key: 'tag', label: 'Category', width: 280, format: (value) => value, render: (value, row) => mispTag(row.chip) },
        { key: 'type', label: 'Type', hidden: true },
        { key: 'description', label: 'Meaning' },
    ],
    urls: [
        capturesColumn,
        { key: 'url', label: 'URL', render: (value, row) => withCopy(panelLink(value, 'urlDetailsModal', row.detail), value) },
        viewCapturesColumn('urlDetailsModal', 'Every capture with this URL'),
    ],
    hostnames: [
        capturesColumn,
        { key: 'hostname', label: 'Hostname', width: 220, render: (value, row) => withCopy(panelLink(value, 'hostnameDetailsModal', row.detail), value) },
        { key: 'ip', label: 'IP', width: 180, render: (value, row) => (row.ip_detail ? geoIp(withCopy(panelLink(value, 'ipDetailsModal', row.ip_detail), value), value) : value) },
        { key: 'nodes', label: 'URLs in the capture', width: 380, sortable: false, format: nodesText, render: nodesCell },
        viewCapturesColumn('hostnameDetailsModal', 'Every capture with this hostname'),
    ],
    ips: [
        capturesColumn,
        { key: 'ip', label: 'IP', width: 180, render: (value, row) => geoIp(withCopy(panelLink(value, 'ipDetailsModal', row.detail), value), value) },
        // The hostname, then the other captures with it (View all captures, like the IP)
        { key: 'hostname', label: 'Hostname', width: 240, render: (value, row) => {
            // On the same line as the value and its copy button when there is room, under it otherwise
            const cell = el('div');
            Object.assign(cell.style, { display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '0.35rem' });
            cell.append(withCopy(panelLink(value, 'hostnameDetailsModal', row.hostname_detail), value),
                        // The magnifier alone (the words in its tooltip)
                        viewCapturesIcon('hostnameDetailsModal', row.hostname_detail, `View all captures with the hostname ${value}`, value));
            return cell;
        } },
        { key: 'nodes', label: 'URLs with the IP in the capture', width: 380, sortable: false, format: nodesText, render: nodesCell },
        // View all captures, and its whois (js/components/whois.js) when uwhoisd is enabled
        { key: 'detail', label: 'Actions', width: 260, sortable: false, filterable: false, format: () => '',
          render: (value, row) => {
              const wrap = el('span');
              Object.assign(wrap.style, { display: 'inline-flex', flexWrap: 'wrap', gap: '0.35rem' });
              wrap.append(viewCapturesButton('ipDetailsModal', value, 'Every capture with this IP', row.ip));
              if (row.whois) wrap.append(window.lkActions.whois(row.ip, row.whois));
              // BGP Ranking of the IP (module BGPRanking): only when enabled (row.bgp is null otherwise)
              if (row.bgp) wrap.append(window.lkActions.bgp(row.bgp, `BGP Ranking of ${row.ip} (CIRCL): its AS and prefix over time, and their ranking`));
              return wrap;
          } },
    ],
    body_hashes: [
        capturesColumn,
        { key: 'mimetype', label: 'Type', width: 170,
          render: (value, row) => {
              const wrap = el('span');
              const link = el('a', 'lk-table-link', value || row.generic);
              const resource_href = sameOrigin(row.resource);
              if (resource_href) link.href = resource_href;
              link.title = 'Download the resource';
              const preview_src = sameOrigin(row.preview);
              if (preview_src) imageOnHover(link, preview_src, value);
              wrap.append(link, copyButton(value || row.generic));
              return wrap;
          } },
        { key: 'nodes', label: 'URLs in the capture', width: 380, sortable: false, format: nodesText, render: nodesCell },
        // Its first 16 characters (the whole hash in its title, its copy and the search)
        { key: 'sha512', label: 'SHA-512', width: 190, render: (value, row) => {
            const link = panelLink(value.length > 16 ? `${value.slice(0, 16)}…` : value, 'bodyHashDetailsModal', row.detail);
            link.title = value;
            return withCopy(link, value);
        } },
        viewCapturesColumn('bodyHashDetailsModal', 'Every capture with this resource'),
    ],
    favicons: [
        capturesColumn,
        { key: 'favicon', label: 'Favicon', width: 110, sortable: false, filterable: false,
          render: (value, row) => {
              const link = panelLink('', 'faviconDetailsModal', row.detail);
              link.title = 'Other captures with this favicon';
              const src = faviconSrc(row.mimetype, value);
              if (!src) return link;
              const img = el('img');
              img.src = src;
              img.alt = 'Favicon';
              img.width = 32;
              img.height = 32;
              // Tone found before the table is filled (setupTables): the cell
              // gets its backdrop class at once (js/components/favicon_contrast.js)
              // In the shadow DOM of the table, css/components/favicon.css does not
              // apply: the same backdrop inline (the tokens go through the shadow DOM)
              if (row.favicon_tone) {
                  img.classList.add(`lk-favicon-${row.favicon_tone}`);
                  Object.assign(img.style, {
                      backgroundColor: `var(--lk-favicon-${row.favicon_tone}-backdrop)`,
                      borderRadius: '4px', padding: '2px', boxSizing: 'content-box'});
              }
              link.appendChild(img);
              return link;
          } },
        { key: 'mmh3', label: 'Shodan MMH3', width: 160, render: (value) => withCopy(String(value), String(value)) },
        { key: 'sha512', label: 'SHA-512', render: (value, row) => withCopy(panelLink(value, 'faviconDetailsModal', row.detail), value) },
        { key: 'mimetype', label: 'Actions', width: 300, sortable: false, filterable: false,
          render: (value, row) => {
              const wrap = el('span');
              Object.assign(wrap.style, { display: 'inline-flex', gap: '0.4rem', flexWrap: 'wrap' });
              // Every capture with this favicon (#faviconDetailsModal), then its download
              wrap.append(viewCapturesButton('faviconDetailsModal', row.detail, 'Every capture whose page used this favicon'),
                          tableButton('Download', 'Download the favicon', () => downloadBase64File(value, row.favicon, 'favicon.ico')));
              return wrap;
          } },
    ],
    hashes_types: [
        capturesColumn,
        { key: 'type', label: 'Hash type', width: 160 },
        { key: 'hash', label: 'Hash', render: (value, row) => withCopy(panelLink(value, 'captureHashesTypesDetailsModal', row.detail), value) },
        viewCapturesColumn('captureHashesTypesDetailsModal', 'Every capture with this hash'),
    ],
    identifiers: [
        capturesColumn,
        { key: 'type', label: 'Type', width: 160 },
        { key: 'identifier', label: 'Identifier', render: (value, row) => withCopy(panelLink(value, 'identifierDetailsModal', row.detail), value) },
        viewCapturesColumn('identifierDetailsModal', 'Every capture with this identifier'),
    ],
    cloudflare_ns: [
        capturesColumn,
        { key: 'ns', label: 'Name servers', width: 240, render: (value, row) => withCopy(panelLink(value, 'cloudflareNSDetailsModal', row.detail), value) },
        { key: 'hostnames', label: 'Hostnames of the capture', sortable: false,
          format: (value) => (Array.isArray(value) ? value.join(' ') : ''),
          render: (value) => {
              const list = el('ul', 'lk-node-list');
              (value || []).forEach(hostname => { const item = el('li', null, hostname); item.appendChild(copyButton(hostname)); list.appendChild(item); });
              if ((value || []).length <= 3) return list;
              const details = el('details');
              const summary = el('summary', null, `${value.length} hostnames`);
              const all = copyButton(() => value.join('\n'));
              all.title = 'Copy all the hostnames';
              summary.appendChild(all);
              details.append(summary, list);
              return details;
          } },
        viewCapturesColumn('cloudflareNSDetailsModal', 'Every capture with these name servers'),
    ],
    cookies: [
        { key: 'frequency', label: 'Captures', type: 'number' },
        { key: 'name', label: 'Name', width: 180,
          render: (value, row) => withCopy(row.detail ? panelLink(value, 'cookieNameModal', row.detail) : value, value) },
        { key: 'value', label: 'Value', width: 280, render: (value) => withCopy(jsonOrText(value), value) },
        { key: 'domain', label: 'Domain', width: 160, render: copyText },
        { key: 'partition', label: 'CHIPS', width: 160, render: literalsInText },
        { key: 'expires', label: 'Expires', type: 'date', width: 250,
          format: (value) => (value > 0 ? datetime(value) : 'Session'),
          render: (value) => (value > 0 ? dateTimeCell(value) : 'Session') },
        { key: 'path', label: 'Path', width: 90 },
        { key: 'httpOnly', label: 'HTTP only', ...yesNo },
        { key: 'secure', label: 'Secure', ...yesNo },
        { key: 'sameSite', label: 'Same site', width: 100 },
        viewCapturesColumn('cookieNameModal', 'Every capture with a cookie of this name'),
    ],
    local_storage: [
        { key: 'name', label: 'Name', width: 220, render: copyText },
        { key: 'value', label: 'Value', render: (value) => withCopy(jsonOrText(value), value) },
    ],
    opfs: [
        { key: 'path', label: 'Path', width: 260, render: copyText },
        { key: 'type', label: 'Type', width: 90 },
        { key: 'mimetype', label: 'Mimetype', width: 160 },
        { key: 'filename', label: 'Download', sortable: false, filterable: false, width: 120,
          render: (value, row) => {
              if (!row.base64) return 'N/A';
              return tableButton('Download', 'Download the file', () => downloadBase64File(row.mimetype, row.base64, value));
          } },
    ],
    credentials: [
        { key: 'id', label: 'ID', width: 160, render: copyText },
        { key: 'rpId', label: 'Relying party (rpID)', width: 160, render: copyText },
        { key: 'userHandle', label: 'User handle', width: 140, render: copyText },
        { key: 'privateKey', label: 'Private key', width: 220, render: copyText },
        { key: 'publicKey', label: 'Public key', width: 220, render: copyText },
    ],
};

// A URL of this instance, as an absolute href; null for any other origin or scheme
const sameOrigin = (value) => {
    try {
        const url = new URL(value, location.origin);
        return url.origin === location.origin ? url.href : null;
    } catch (e) {
        return null;
    }
};

// data: URI of a favicon of the table, only for an image type and base64 data (the
// values come from the JSON of the page: never text/html or anything else)
const faviconSrc = (mimetype, data) => (
    typeof mimetype === 'string' && /^image\/[a-z0-9.+-]+$/i.test(mimetype)
    && typeof data === 'string' && /^[A-Za-z0-9+/]+={0,2}$/.test(data)
        ? `data:${mimetype};base64,${data}` : null);

const readData = (element) => {
    const script = element.nextElementSibling;
    if (!script || script.type !== 'application/json') return null;
    try {
        return JSON.parse(script.textContent);
    } catch (e) {
        return null;
    }
};

// A small "top of the table" button in each vitrine table: it sticks to the bottom
// of the view while the table is scrolled, shown once the top of the table is out
// of view (css/components/capture-panels.css, .lk-table-top)
const ARROW_UP_ICON = 'M8 15a.5.5 0 0 0 .5-.5V2.707l3.146 3.147a.5.5 0 0 0 .708-.708l-4-4a.5.5 0 0 0-.708 0l-4 4a.5.5 0 1 0 .708.708L7.5 2.707V14.5a.5.5 0 0 0 .5.5';
const addTableTop = (table) => {
    if (table.parentElement?.classList.contains('lk-table-wrap')) return;
    const wrap = el('div', 'lk-table-wrap');
    const sentinel = el('div', 'lk-table-top-sentinel');
    const button = el('button', 'lk-table-top');
    button.type = 'button';
    button.title = 'Back to the top of the table';
    button.setAttribute('aria-label', 'Back to the top of the table');
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 16 16');
    svg.setAttribute('width', '14');
    svg.setAttribute('height', '14');
    svg.setAttribute('fill', 'currentColor');
    svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS(NS, 'path');
    path.setAttribute('d', ARROW_UP_ICON);
    svg.appendChild(path);
    button.appendChild(svg);
    table.before(wrap);
    wrap.append(sentinel, table, button);
    // The table can also scroll inside itself (sticky header of vitrine: its body has
    // its own scroll bar, in its shadow DOM): the element scrolled, seen on its scroll
    // events (they do not bubble, caught in the capture phase)
    let inner = null;
    const listenInner = () => {
        if (!table.shadowRoot || table.dataset.lkTopInner !== undefined) return;
        table.dataset.lkTopInner = '';
        table.shadowRoot.addEventListener('scroll', (event) => {
            if (event.target instanceof Element) inner = event.target;
            update();
        }, true);
    };
    customElements.whenDefined('vt-table').then(listenInner);
    button.addEventListener('click', () => {
        inner?.scrollTo({top: 0, behavior: 'smooth'});
        if (top_out) sentinel.scrollIntoView({behavior: 'smooth', block: 'start'});
    });
    // Shown while the top of the table is above the view (the page or the side panel
    // scrolled) or the table scrolled inside itself, and the table still in view
    let top_out = false, in_view = false;
    const update = () => button.classList.toggle('is-shown', in_view && (top_out || (inner?.scrollTop ?? 0) > 40));
    new IntersectionObserver(([entry]) => {
        // The sentinel is the top of the table: hidden while the table is still seen
        // means scrolled above (by the page or by the side panel that scrolls)
        top_out = !entry.isIntersecting;
        update();
    }).observe(sentinel);
    new IntersectionObserver(([entry]) => { in_view = entry.isIntersecting; update(); }).observe(wrap);
};

// "All" in the Per page menu of a vitrine table (option value 0, added by vt-table
// itself): removed above ALL_MAX rows, drawing them all at once takes far too long.
// The table draws its pager again at each render: removed each time.
const ALL_MAX = 500;
const limitAll = (table, count) => {
    if (count <= ALL_MAX || !table.shadowRoot) return;
    const prune = () => table.shadowRoot.querySelectorAll('select.tb-size option[value="0"]').forEach(option => option.remove());
    prune();
    new MutationObserver(prune).observe(table.shadowRoot, {childList: true, subtree: true});
};

// The columns fitted to the width of the panel: their widths scaled down (never under
// MIN_COLUMN) so every column is seen, no column off to the right behind the "more"
// button; again when the panel is resized
const MIN_COLUMN = 110;
const fitColumns = (table, columns) => {
    const available = table.getBoundingClientRect().width - 24;
    const total = columns.reduce((sum, column) => sum + (column.width || 150), 0);
    if (available <= 0 || total <= available) return columns;
    const ratio = available / total;
    return columns.map(column => ({ ...column, width: Math.max(MIN_COLUMN, Math.floor((column.width || 150) * ratio)) }));
};

const setupTables = (root) => {
    root.querySelectorAll('vt-table[data-lk-table]:not([data-lk-ready])').forEach(table => {
        const columns = TABLES[table.dataset.lkTable];
        const rows = readData(table);
        if (!columns || !rows) return;
        table.dataset.lkReady = '';
        addTableTop(table);
        // Favicons too light / too dark to be seen: their tone first (row.favicon_tone)
        const tones = table.dataset.lkTable === 'favicons' && window.lkFaviconTone
            ? Promise.all(rows.map(async row => {
                const src = faviconSrc(row.mimetype, row.favicon);
                row.favicon_tone = src ? await window.lkFaviconTone(src) : null;
            }))
            : Promise.resolve();
        Promise.all([customElements.whenDefined('vt-table'), tones]).then(() => {
            // Columns shown as they are: true / false / null styled (literal)
            const shown = columns.map(column => (column.render || column.format ? column : { ...column, render: literalOr }));
            table.columns = fitColumns(table, shown);
            table.data = rows;
            let width = table.getBoundingClientRect().width;
            let pending = null;
            new ResizeObserver(() => {
                const now = table.getBoundingClientRect().width;
                if (!now || Math.abs(now - width) < 16) return;
                width = now;
                clearTimeout(pending);
                pending = setTimeout(() => { table.columns = fitColumns(table, shown); }, 150);
            }).observe(table);
            limitAll(table, rows.length);
        });
    });
};

// ---- MISP export (#mispExportModal, tree/tree.html) ----

const setupMispExport = (root) => {
    const panel = root.querySelector('[data-lk-misp-export]:not([data-lk-ready])');
    if (!panel) return;
    panel.dataset.lkReady = '';
    const url = panel.dataset.lkMispExport;
    const viewer = panel.querySelector('vt-json');
    const status = panel.querySelector('.lk-misp-status');
    const copy = panel.querySelector('[data-lk-misp-copy]');
    const download = panel.querySelector('[data-lk-misp-download]');
    let text = null;
    const filename = `lookyloo-${panel.dataset.lkCapture}.misp.json`;
    const ready = (on) => { copy.disabled = !on; download.disabled = !on; };
    copy.addEventListener('click', () => text && copyWithFeedback(copy, text));
    download.addEventListener('click', () => text && downloadText(text, filename));

    const loading = panel.querySelector('[data-lk-misp-loading]');
    const size_line = panel.querySelector('[data-lk-misp-size-line]');
    const say = (message) => { status.textContent = message; status.hidden = false; };
    const load = async () => {
        ready(false);
        viewer.hidden = true;
        status.hidden = true;
        size_line.hidden = true;
        // The eyes while the export is generated (it can take a while on a big capture)
        loading.hidden = false;
        try {
            const response = await fetch(url);
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            text = await response.text();
            ready(true);
            const size = `${(text.length / 1048576).toFixed(1)} MiB`;
            panel.querySelector('[data-lk-misp-size]').textContent = size;
            size_line.hidden = false;
            if (text.length > MAX_JSON) {
                say(`The export (${size}) is too big to be shown here: download it.`);
                return;
            }
            await customElements.whenDefined('vt-json');
            viewer.content = text;
            viewer.hidden = false;
        } catch (error) {
            say(`The MISP export failed (${error.message}).`);
        } finally {
            loading.hidden = true;
        }
    };
    panel.querySelector('[data-lk-misp-reload]')?.addEventListener('click', load);
    // Loaded the first time the panel is shown (the menu entry opens #mispExportModal,
    // js/side_panel.js sends show.bs.modal), not with the capture page
    const modal = panel.closest('.modal');
    if (modal) {
        modal.addEventListener('show.bs.modal', () => { if (text === null) load(); });
    } else {
        load();
    }
};

// ---- Console messages: the log lines are in the <script type="application/json"> after <vt-log> ----

const setupLogs = (root) => {
    root.querySelectorAll('vt-log[data-lk-log]:not([data-lk-ready])').forEach(log => {
        const lines = readData(log);
        if (!Array.isArray(lines)) return;
        log.dataset.lkReady = '';
        customElements.whenDefined('vt-log').then(() => {
            log.content = lines.map(line => JSON.stringify(line)).join('\n');
        });
    });
};

// ---- Parts of a panel loaded from another URL (the statistics in Capture details) ----

const setupRemoteParts = (root) => {
    root.querySelectorAll('[data-lk-remote-part]:not([data-lk-ready])').forEach(part => {
        part.dataset.lkReady = '';
        let loaded = false;
        const load = async () => {
            if (loaded) return;
            loaded = true;
            try {
                const response = await fetch(part.dataset.lkRemotePart);
                if (!response.ok) throw new Error(`HTTP ${response.status}`);
                // HTML rendered (and escaped) by Flask, like the panels themselves
                part.innerHTML = await response.text();
                setupCapturePanels(part);
            } catch (error) {
                part.textContent = `Could not be loaded (${error.message}).`;
                loaded = false;
            }
        };
        // In a panel written in the page: when it is shown (show.bs.modal, js/side_panel.js)
        const modal = part.closest('.modal');
        if (modal && !part.closest('.lk-side-panel-content')) {
            modal.addEventListener('show.bs.modal', load);
        } else {
            load();
        }
    });
};

// ---- Entry point ----

function setupCapturePanels(root = document) {
    setupRemoteParts(root);
    setupTables(root);
    setupLogs(root);
    setupMispExport(root);
    setupCopyButtons(root);
    setupSelectForms(root);
    // A vitrine <vt-tags> sent as one field per tag (data-lk-tags-field="<name>"): the
    // routes read a list (request.form.getlist), vt-tags submits one JSON value
    root.querySelectorAll('vt-tags[data-lk-tags-field]:not([data-lk-ready])').forEach(field => {
        field.dataset.lkReady = '';
        // The tags of the field, of the suggestions and of the browse panel drawn as MISP
        // tags (vitrine gives no part for the options, nor a way to split a label): a
        // stylesheet in the shadow DOM of the component, and an observer that rebuilds
        // each label as MISP shows it (namespace small and grey, value; TLP / PAP as
        // markings) with its full name as title. The tags come from the JSON of the field
        // (misp_tag_option: value, label, kind = lane).
        let byLabel = new Map();
        try {
            const data = JSON.parse(field.querySelector('script[type="application/json"]')?.textContent || '{}');
            byLabel = new Map((data.options || []).map(option => [option.label, option]));
        } catch (e) { /* no options: nothing to rebuild */ }
        const rebuild = (label) => {
            if (label.dataset.lkMisp !== undefined) return;
            const option = byLabel.get(label.textContent.trim());
            if (!option) return;
            label.dataset.lkMisp = '';
            label.title = option.value;
            const marking = (option.kind || '').startsWith('markings');
            label.classList.add(marking ? 'is-marking' : 'is-tag');
            if (option.kind === 'markings-clear') label.classList.add('is-clear');
            // namespace and predicate small, then the value (misp_tag_option())
            const parts = [option.namespace, option.predicate].filter(Boolean).map(part => {
                const small = document.createElement('small');
                small.textContent = part;
                return small;
            });
            if (!parts.length) return;
            const value = document.createElement(marking ? 'b' : 'span');
            value.textContent = option.shown;
            label.replaceChildren(...parts, value);
        };
        customElements.whenDefined('vt-tags').then(() => {
            const shadow = field.shadowRoot;
            if (!shadow || shadow.querySelector('style[data-lk-misp]')) return;
            const style = document.createElement('style');
            style.dataset.lkMisp = '';
            style.textContent = `
                .swatch, .tag.colored::before { display: none; }
                .option-label, .tag-label { display: inline-flex; align-items: baseline; gap: 4px; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
                .option-label {
                    align-self: flex-start; width: fit-content; max-width: 100%; height: 20px; align-items: center;
                    padding: 0 7px 0 6px; border: 1px solid var(--lk-color-rule); border-radius: 5px;
                    border-left: 3px solid var(--_tag-color, var(--lk-color-rule)); background: var(--lk-color-surface-2);
                    color: var(--lk-color-ink); font-size: 0.73rem;
                }
                .option-label small, .tag-label small { color: var(--lk-color-muted); font-size: 0.92em; font-weight: 600; }
                .option-label.is-marking {
                    height: 18px; padding: 0 5px; border: 1px solid var(--_tag-color, var(--lk-color-muted)); border-radius: 4px;
                    background: color-mix(in srgb, var(--_tag-color, var(--lk-color-muted)) 14%, var(--lk-color-surface)); font-size: 0.7rem;
                }
                .option-label.is-marking.is-clear { border-color: var(--lk-color-rule-strong); background: transparent; }
                .option-label b, .tag-label b { font-weight: 700; }
                .option-description { font-family: var(--lk-font-mono); font-size: 0.68rem; color: var(--lk-color-muted); }
                .browse-group { grid-template-columns: repeat(4, minmax(0, 1fr)); }
                .browse-option { align-items: center; gap: 8px; min-width: 0; }`;
            shadow.appendChild(style);
            const scan = () => shadow.querySelectorAll('.option-label, .tag-label').forEach(rebuild);
            scan();
            new MutationObserver(scan).observe(shadow, {childList: true, subtree: true});
        });
        // data-lk-browse-open: the "Browse all tags" panel open at first (no attribute
        // for it in vitrine: its button is pressed once the component is drawn)
        if (field.dataset.lkBrowseOpen !== undefined) {
            customElements.whenDefined('vt-tags').then(() => requestAnimationFrame(() => {
                const button = field.shadowRoot?.querySelector('[part~="browse-button"]');
                if (button && button.getAttribute('aria-pressed') !== 'true') button.click();
            }));
        }
        const form = field.closest('form');
        form?.addEventListener('submit', () => {
            form.querySelectorAll('input[data-lk-from-tags]').forEach(input => input.remove());
            [].concat(field.value || []).forEach(value => {
                const input = document.createElement('input');
                input.type = 'hidden';
                input.name = field.dataset.lkTagsField;
                input.value = typeof value === 'object' ? value.value : value;
                input.dataset.lkFromTags = '';
                form.appendChild(input);
            });
        });
    });
    // Forms that take a while on the server (pushes, captures): data-lk-busy="<text>" shows
    // the eyes of the logo with the text in the submit bar, and disables the button,
    // until the page answers (macros/loader.html, through the template of the side panel)
    root.querySelectorAll('form[data-lk-busy]:not([data-lk-busy-ready])').forEach(form => {
        form.dataset.lkBusyReady = '';
        form.addEventListener('submit', (event) => {
            if (event.defaultPrevented) return;
            const bar = form.querySelector('.lk-panel-submit') || form;
            form.querySelectorAll('button[type="submit"]').forEach(button => { button.disabled = true; });
            const busy = el('div', 'lk-panel-busy');
            const template = document.getElementById('lk-side-panel-loader');
            if (template) busy.appendChild(template.content.cloneNode(true));
            const label = busy.querySelector('.lk-loader-label');
            if (label) label.textContent = form.dataset.lkBusy;
            else busy.appendChild(el('span', 'lk-pivot-description', form.dataset.lkBusy));
            busy.setAttribute('role', 'status');
            bar.prepend(busy);
        });
    });
    // Actions > Push to MISP: "Push it anyway" enables the button when the capture is
    // already on the MISP
    root.querySelectorAll('form[data-lk-misp-push] [data-lk-force-push]:not([data-lk-ready])').forEach(box => {
        box.dataset.lkReady = '';
        const submit = box.form?.querySelector('button[type="submit"]');
        box.addEventListener('change', () => { if (submit) submit.disabled = !box.checked; });
    });
    // "+N" of a list of tags (MISP hits): shows / hides the others
    root.querySelectorAll('[data-lk-more]:not([data-lk-ready])').forEach(button => {
        button.dataset.lkReady = '';
        const rest = button.previousElementSibling;
        const count = button.textContent;
        button.addEventListener('click', () => {
            const open = rest.hidden;
            rest.hidden = !open;
            button.closest('.lk-misp-ctx')?.classList.toggle('is-open', open);
            button.setAttribute('aria-expanded', String(open));
            button.textContent = open ? 'Less' : count;
        });
    });
    // Links that show a node in the tree (data-lk-locate: its host node)
    root.querySelectorAll('[data-lk-locate]:not([data-lk-ready])').forEach(link => {
        link.dataset.lkReady = '';
        link.addEventListener('click', (event) => { event.preventDefault(); locateNode(link.dataset.lkLocate); });
    });
    // Copy buttons of the panels (data-lk-copy-text)
    root.querySelectorAll('[data-lk-copy-text]:not([data-lk-ready])').forEach(button => {
        button.dataset.lkReady = '';
        button.addEventListener('click', () => copyWithFeedback(button, button.dataset.lkCopyText));
    });
}
window.setupCapturePanels = setupCapturePanels;
window.copyWithFeedback = copyWithFeedback;

// The "Open as a page" versions of the panels, and the panels already in the page
setupCapturePanels(document);
// The Format button of the raw JSON / sources of the panels (js/components/json_view.js)
setupJsonFormat(document);
