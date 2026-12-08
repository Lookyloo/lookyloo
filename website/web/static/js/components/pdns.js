"use strict";
// Passive DNS tables (module CIRCLPDNS): every <vt-table data-lk-pdns="<hostname or IP>"> of
// the page (macros/pdns.html), also those added later (panels), is filled from
// /pdns_records/<query> (website/web/__init__.py). vitrine is loaded only when such a table
// is on the page. Columns: type (a coloured chip), name, value (copy, Other captures, Whois,
// BGP Ranking when this instance has them), first and last seen (a short date, how long ago,
// the full date in the tooltip), count. Doc: doc/ui/passive-dns.md
(() => {
    const base = new URL('.', document.currentScript?.src || location.href);
    let ready = null;
    const loadTable = () => {
        if (!ready) {
            ready = import(new URL('vitrine.js', base).href)
                .then(() => import(new URL('../../vendor/vitrine/esm/vt-table.js', base).href))
                .then(() => customElements.whenDefined('vt-table'));
        }
        return ready;
    };

    const el = (tag, text, css = {}) => {
        const node = document.createElement(tag);
        if (text !== undefined && text !== null) node.textContent = String(text);
        Object.assign(node.style, css);
        return node;
    };
    const MONO = { fontFamily: 'var(--vt-font-mono, ui-monospace, monospace)', wordBreak: 'break-all' };
    const MUTED = { color: 'var(--lk-color-muted, #6b7280)', fontSize: '0.8em' };

    // A colour per record type, the chip the same as the signals of the nodes
    const TYPE_COLOURS = {
        A: 'var(--lk-color-accent, #1d4ed8)', AAAA: '#4f46e5', CNAME: '#7c3aed', NS: '#0f766e',
        MX: 'var(--lk-color-warning, #b45309)', PTR: 'var(--lk-color-success, #15803d)', SOA: '#64748b', TXT: '#64748b',
    };
    const typeChip = (type) => {
        const colour = TYPE_COLOURS[type] || '#64748b';
        return el('span', type, {
            display: 'inline-block', minWidth: '3.2em', padding: '0 0.5em', borderRadius: '999px', textAlign: 'center',
            border: `1px solid color-mix(in srgb, ${colour} 70%, transparent)`, color: colour, fontWeight: '600',
            background: `color-mix(in srgb, ${colour} 12%, var(--lk-color-surface, #fff))`, fontSize: '0.8em',
            fontFamily: 'var(--vt-font-mono, ui-monospace, monospace)',
        });
    };

    // "Other captures" opens its panel: in the side panel of the capture page (this page,
    // or the page around the details of a node), else the page in a new tab
    const sidePanel = () => window.lkSidePanel || (typeof capturePage === 'function' ? capturePage() : null)?.lkSidePanel;
    const actions = (value, links) => {
        const buttons = [];
        if (!links || !window.lkActions) return buttons;
        if (links.more) {
            buttons.push(window.lkActions.more(links.more_page, `Other captures with the ${links.kind} ${value}`, (event) => {
                if (sidePanel()?.openRemote?.(links.panel, links.more, `${links.kind}: ${value}`)) event.preventDefault();
            }));
            buttons[0].target = '_blank';
            buttons[0].rel = 'noopener';
        }
        if (links.whois) buttons.push(window.lkActions.whois(value, links.whois));
        if (links.bgp) buttons.push(window.lkActions.bgp(links.bgp, `BGP Ranking of ${value} (CIRCL)`));
        return buttons;
    };
    // A value: its text and copy button, then its actions on the next line
    const valueCell = (value, links) => {
        const cell = el('div', null, { display: 'flex', flexDirection: 'column', gap: '4px' });
        const line = el('div', null, { display: 'flex', alignItems: 'flex-end', gap: '2px' });
        line.append(el('span', value, MONO));
        if (window.lkActions) line.append(window.lkActions.copy(value, 'Copy'));
        cell.append(line);
        const buttons = actions(value, links);
        if (buttons.length) {
            const row = el('div', null, { display: 'flex', flexWrap: 'wrap', gap: '4px' });
            row.append(...buttons);
            cell.append(row);
        }
        return cell;
    };

    // A date: 2026-11-28, "3 days ago" under it, the full date in the tooltip
    const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
    const ago = (date) => {
        const days = Math.round((date - Date.now()) / 86400000);
        if (Math.abs(days) < 1) return 'today';
        if (Math.abs(days) < 60) return relative.format(days, 'day');
        if (Math.abs(days) < 730) return relative.format(Math.round(days / 30), 'month');
        return relative.format(Math.round(days / 365), 'year');
    };
    const dateCell = (iso) => {
        const date = new Date(iso);
        if (Number.isNaN(date.getTime())) return el('span', iso || '—', MUTED);
        const cell = el('div');
        cell.title = date.toString();
        cell.append(el('div', iso.slice(0, 10), MONO), el('div', ago(date), MUTED));
        return cell;
    };

    const COLUMNS = [
        { key: 'rrtype', label: 'Type', width: 90, render: (value) => typeChip(value) },
        { key: 'rrname', label: 'Name', width: 260, render: (value, row) => valueCell(value, row.rrname_links) },
        { key: 'rdata', label: 'Value', width: 320, render: (value, row) => valueCell(value, row.rdata_links) },
        { key: 'time_first', label: 'First seen', width: 130, render: (value) => dateCell(value) },
        { key: 'time_last', label: 'Last seen', width: 130, render: (value) => dateCell(value) },
        { key: 'count', label: 'Seen', width: 90, type: 'number', align: 'end',
          render: (value) => (value === null || value === undefined ? el('span', '—', MUTED) : el('span', Number(value).toLocaleString('en'), MONO)) },
    ];

    const message = (table, text) => {
        const note = el('p', text, { ...MUTED, fontSize: '0.9em', margin: '0.5rem 0' });
        note.className = 'lk-pdns-note';
        table.replaceWith(note);
    };

    const fill = async (table) => {
        if (table.dataset.lkPdnsReady) return;
        table.dataset.lkPdnsReady = 'loading';
        const query = table.dataset.lkPdns;
        // The eyes and the shape of the table while it loads (js/components/loader.js, when the page has it)
        const waiting = window.lkSkeleton ? window.lkSkeleton(`Loading the Passive DNS records of ${query}`, 20) : null;
        if (waiting) { table.hidden = true; table.before(waiting); }
        const live = table.dataset.lkPdnsLive === 'true' ? '1' : '0';
        const url = (cursor) => `/pdns_records/${encodeURIComponent(query)}?live=${live}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`;
        const get = (cursor) => fetch(url(cursor), { credentials: 'same-origin' }).then(r => r.json());
        const label = table.getAttribute('label') || 'Passive DNS';
        // A live query comes one page at a time (the server cannot filter by date: a busy
        // IP or domain has thousands of records): "Load more" asks the next one
        const more = document.createElement('button');
        more.type = 'button';
        more.className = 'btn btn-outline-secondary btn-sm lk-pdns-more';
        more.textContent = 'Load more records';
        let rows = [];
        const show = (data) => {
            rows = rows.concat(data.records || []);
            table.setAttribute('label', `${label} (${rows.length}${data.next ? '+' : ''})`);
            table.data = rows;
            more.hidden = !data.next;
            more.dataset.cursor = data.next || '';
        };
        more.addEventListener('click', async () => {
            more.disabled = true;
            more.textContent = 'Loading…';
            try {
                const data = await get(more.dataset.cursor);
                if (data.error) throw new Error(data.error);
                show(data);
                more.textContent = 'Load more records';
            } catch (error) {
                more.textContent = `Unable to load more: ${error.message} (click to retry)`;
            } finally {
                more.disabled = false;
            }
        });
        try {
            const [data] = await Promise.all([get(null), loadTable()]);
            if (data.error) { message(table, data.error); return; }
            if (!data.records?.length) { message(table, `Passive DNS has no record for ${query}.`); return; }
            table.columns = COLUMNS;
            show(data);
            table.after(more);
            table.dataset.lkPdnsReady = 'true';
        } catch (error) {
            message(table, `Unable to get the Passive DNS records of ${query}: ${error.message}`);
        } finally {
            waiting?.remove();
            table.hidden = false;
        }
    };

    const scan = (root) => root.querySelectorAll?.('vt-table[data-lk-pdns]').forEach(fill);
    const start = () => {
        scan(document);
        new MutationObserver(records => records.forEach(record => record.addedNodes.forEach(node => {
            if (node.nodeType !== Node.ELEMENT_NODE) return;
            if (node.matches?.('vt-table[data-lk-pdns]')) fill(node); else scan(node);
        }))).observe(document.body, { childList: true, subtree: true });
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
