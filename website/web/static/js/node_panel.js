// Details of a node of the tree (tree/hostname_popup.html), built with the vitrine
// web components. Data that needs no request is in #lk-node-data (hostnode_summary,
// website/web/__init__.py); the rest is fetched when it is first shown:
//   - a URL card, when it opens: its exchange (route urlnode_exchange) in Lookyloo tables,
//     its WebSocket messages in <vt-log>;
//   - the Network tab: the HAR entries of the node (route har_hostnode) in <vt-waterfall>;
//   - the content of a JSON / text resource (#JsonRenderModal) in <vt-json> / <vt-code>.
// Every value is given to the components as text or JSON, never as HTML.
// Doc: doc/ui/node-panel.md
import './components/vitrine.js';
import { urlTree, queryCount } from './components/url_tree.js';
import { jsonViewButton, formatJsonButton } from './components/json_view.js';
import '../vendor/vitrine/esm/vt-tags.js';
import '../vendor/vitrine/esm/vt-log.js';
import '../vendor/vitrine/esm/vt-waterfall.js';
import '../vendor/vitrine/esm/vt-dns.js';
import '../vendor/vitrine/esm/vt-diff.js';
import '../vendor/vitrine/esm/vt-json.js';
import '../vendor/vitrine/esm/vt-code.js';
import '../vendor/vitrine/esm/vt-gallery.js';
import '../vendor/vitrine/esm/vt-table.js';

const nodeData = JSON.parse(document.getElementById('lk-node-data')?.textContent || '{}');
const panel = document.querySelector('.lk-node');

// One header value per line: a value with a line break would start a new header

// Short sentence under a component (why a body is missing, a request that failed)
function showNote(container, text) {
    const note = container.querySelector('[data-lk-note]');
    if (!note) return;
    note.textContent = text;
    note.hidden = !text;
}

// ---- Copy buttons: next to every element with data-lk-copy="<value>" ----

// The copy button of every value: js/components/actions.js (one look on every panel)
function copyButton(value, label) {
    return window.lkActions.copy(value, label || 'Copy');
}

function setupCopyButtons(root) {
    root.querySelectorAll('[data-lk-copy]').forEach(target => {
        if (target.dataset.lkCopyReady) return;
        target.dataset.lkCopyReady = 'true';
        target.append(copyButton(target.dataset.lkCopy, target.dataset.lkCopyLabel));
    });
}

// "Open in a window" of a URL card: the URL alone in a browser window of its own
function setupUrlWindows() {
    document.addEventListener('click', (event) => {
        const link = event.target.closest?.('a[data-lk-window]');
        if (!link || event.ctrlKey || event.metaKey || event.shiftKey) return;
        event.preventDefault();
        const width = Math.min(1100, screen.availWidth - 40);
        const height = Math.min(900, screen.availHeight - 40);
        window.open(link.href, `lk-url-${link.closest('[data-urlnode]')?.dataset.urlnode || ''}`,
                    `popup,width=${width},height=${height}`);
    });
}

async function fetchJSON(url) {
    const response = await fetch(url, { credentials: 'same-origin' });
    const body = await response.json().catch(() => null);
    if (!response.ok) throw new Error(body?.error || `The server answered ${response.status}.`);
    return body;
}

// ---- Top of the panel: DNS of the node ----

function setupSummary() {
    const dns = panel.querySelector('[data-lk-node="dns"]');
    if (dns && nodeData.dns?.length) dns.data = nodeData.dns;
}

// ---- A URL card: its components are filled the first time it opens ----

// Why the source of a body is not shown (Exchange tab, content part)
const BODY_NOTES = {
    empty: '',
    too_large: 'The body is too large to be shown here: download it with the link above.',
    binary: 'The body is not text or an image: download it with the link above.',
};

// The Cookie / Set-Cookie headers are in the Cookies tab, not repeated in the exchange
const COOKIE_HEADERS = new Set(['cookie', 'set-cookie']);
const certDate = (seconds) => (typeof seconds === 'number' ? new Date(seconds * 1000).toISOString().slice(0, 10) : '');

// A table of name / value pairs (headers, query parameters), every value whole, its copy
// button after it; the cookie headers send to the Cookies tab of the card
function pairsTable(pairs, caption, card) {
    const wrap = el('div', 'table-responsive');
    const table = el('table', 'lk-node-headers');
    const cap = el('caption', 'visually-hidden', caption);
    const body = el('tbody');
    for (const { name, value } of pairs) {
        const row = el('tr');
        const key = el('th', 'lk-mono', name);
        key.scope = 'row';
        const cell = el('td', 'lk-mono');
        if (COOKIE_HEADERS.has(String(name).toLowerCase())) {
            // The cookies have their own section in the same tab (Cookies sent / received)
            cell.append(el('span', 'lk-node-muted', String(name).toLowerCase() === 'cookie'
                ? 'In Cookies sent, below' : 'In Cookies received, below'));
        } else {
            cell.append(String(value ?? ''), ' ', copyButton(String(value ?? ''), `Copy the value of ${name}`));
        }
        row.append(key, cell);
        body.append(row);
    }
    table.append(cap, body);
    wrap.append(table);
    return wrap;
}

// The URL taken apart, as text: the origin muted, the path, then each query parameter
// (its name in the accent colour, its value), the fragment muted
function urlView(url) {
    const node = el('code', 'lk-node-url-view');
    let parsed = null;
    try { parsed = new URL(url); } catch { /* not a URL: shown as it is */ }
    if (!parsed) { node.textContent = url; return node; }
    node.append(el('span', 'is-origin', `${parsed.protocol}//${parsed.host}`), el('span', 'is-path', parsed.pathname));
    if (parsed.search) {
        parsed.search.slice(1).split('&').forEach((pair, index) => {
            const at = pair.indexOf('=');
            node.append(el('span', 'is-sep', index ? '&' : '?'),
                        el('span', 'is-key', at === -1 ? pair : pair.slice(0, at)));
            if (at !== -1) node.append(el('span', 'is-sep', '='), el('span', 'is-value', pair.slice(at + 1)));
        });
    }
    if (parsed.hash) node.append(el('span', 'is-hash', parsed.hash));
    return node;
}

function factRow(list, name, value) {
    if (value === undefined || value === null || value === '') return;
    list.append(el('dt', '', name), el('dd', '', String(value)));
}

// The exchange of a URL (Exchange tab): the connection (added to the server facts), the
// request and the response with their headers; no body (Content), no cookie (Cookies),
// no timings (Network)
function renderExchange(card, entry) {
    // A part of the connection, the request or the response, folded by a click on its title
    const section = (title, count, content, open = false) => {
        const details = el('details', 'lk-node-section');
        details.open = open;
        const summary = el('summary', '', title);
        if (count !== null) summary.append(' ', el('span', 'lk-panel-count', String(count)));
        details.append(summary, content);
        return details;
    };
    const connection = card.querySelector('[data-lk-connection]');
    let connectionMore = null;
    if (connection) {
        // Server IP and headers hash shown; port, HTTP version and TLS folded (rarely needed)
        const more = el('dl', 'lk-panel-facts lk-node-connection');
        factRow(more, 'Port', entry._serverPort);
        factRow(more, 'HTTP version', entry.response?.httpVersion || entry.request?.httpVersion);
        const tls = entry._securityDetails;
        if (tls) {
            factRow(more, 'TLS', tls.protocol);
            factRow(more, 'Certificate', [tls.subjectName, tls.issuer && `issued by ${tls.issuer}`].filter(Boolean).join(', '));
            const from = certDate(tls.validFrom), to = certDate(tls.validTo);
            if (from || to) factRow(more, 'Valid', `${from} → ${to}`);
        }
        if (more.children.length) connectionMore = section(tls ? 'Port, HTTP version, TLS' : 'Port, HTTP version', null, more);
        else if (!connection.children.length) connection.previousElementSibling?.remove(), connection.remove();
    }
    const requestView = card.querySelector('[data-lk-exchange="request"]');
    const responseView = card.querySelector('[data-lk-exchange="response"]');
    if (!requestView || !responseView) return;
    const request = entry.request || {};
    const response = entry.response || {};
    const icon = (name) => document.getElementById(`lk-icon-${name}`)?.content.cloneNode(true) || '';
    // A card: its title with the start line under it, then its sections
    const message = (title, iconName, line) => {
        const box = el('section', 'lk-node-message');
        const head = el('header', 'lk-node-message-head');
        const h = el('h4', 'lk-node-message-title');
        h.append(icon(iconName), ' ', title);
        head.append(h, line);
        box.append(head);
        return box;
    };

    // The URL on 3 lines at most ("Whole URL" shows the rest), then taken apart (folded)
    const line = el('p', 'lk-node-start-line');
    const urlLine = urlView(request.url || '');
    urlLine.classList.add('is-clamped');
    const whole = el('button', 'btn btn-link btn-sm p-0 lk-node-url-whole', 'Whole URL');
    whole.type = 'button';
    whole.title = 'Show the whole URL';
    whole.hidden = true;
    whole.addEventListener('click', () => {
        const clamped = urlLine.classList.toggle('is-clamped');
        whole.textContent = clamped ? 'Whole URL' : 'Less';
    });
    // Only when the URL is cut (measured whenever its size changes: shown, resized)
    new ResizeObserver(() => {
        if (urlLine.classList.contains('is-clamped')) whole.hidden = urlLine.scrollHeight <= urlLine.clientHeight + 1;
    }).observe(urlLine);
    line.append(urlLine, whole, copyButton(request.url || '', 'Copy the URL'));
    const req = message('Request', 'request', line);
    // The method next to the title, on the same line
    if (request.method) req.querySelector('.lk-node-message-title').append(' ', el('span', 'lk-node-method', request.method));
    const tree = request.url ? urlTree(request.url) : null;
    if (tree) req.append(section('URL as a tree', queryCount(request.url) || null, tree));
    req.append(section('Headers', (request.headers || []).length, pairsTable(request.headers || [], 'Request headers', card)));

    const status = el('p', 'lk-node-start-line');
    const kind = `${Math.floor((response.status || 0) / 100)}xx`;
    status.append(el('span', `lk-node-status is-${kind}`, `${response.status ?? ''} ${response.statusText || ''}`.trim()));
    const res = message('Response', 'response', status);
    res.append(section('Headers', (response.headers || []).length, pairsTable(response.headers || [], 'Response headers', card)));

    // What Lookyloo knows (rendered in the page): the posted data in the request, the
    // rest (final page, redirect, body, rendered page, download, embedded) in the response
    card.querySelectorAll('[data-lk-to]').forEach(part => (part.dataset.lkTo === 'request' ? req : res).append(part));
    // The connection in a card too, before the request
    const facts = card.querySelector('[data-lk-connection]');
    const parts = [req];
    if (facts) {
        const conn = message('Connection', 'connection', '');
        facts.previousElementSibling?.matches('h4') && facts.previousElementSibling.remove();
        const body = el('div', 'lk-node-message-body');
        body.append(facts);
        if (connectionMore) body.append(connectionMore);
        conn.append(body);
        parts.unshift(conn);
    }
    requestView.replaceChildren(...parts);
    requestView.hidden = false;
    responseView.replaceChildren(res);
    responseView.hidden = false;
}

// The posted data, in Content (Show the posted data)
function showPosted(card, text) {
    const viewer = card.querySelector('[data-lk-component="posted"]');
    if (!viewer || !text) return;
    viewer.closest('[data-lk-posted]').hidden = false;
    // JSON (whatever its mimetype says, often text/plain): a tree, like a JSON body
    let json;
    if (/^\s*[[{]/.test(text)) {
        try { json = JSON.parse(text); } catch { /* not JSON: shown as text */ }
    }
    if (json === undefined || json === null || typeof json !== 'object') {
        viewer.content = text;
        const format = formatJsonButton(viewer, text, `${card.dataset.urlnode}_posted`);
        if (format) viewer.before(format);
        return;
    }
    const tree = document.createElement('vt-json');
    tree.setAttribute('path', 'false'); // no Copy path bar
    tree.className = viewer.className;
    tree.dataset.lkComponent = 'posted';
    for (const [attribute, value] of [['variant', 'full'], ['view', 'tree'], ['search', ''], ['max-height', '32rem'],
                                      ['label', viewer.getAttribute('label') || 'JSON'], ['download', `${card.dataset.urlnode}_posted.json`]]) {
        tree.setAttribute(attribute, value);
    }
    tree.data = json;
    viewer.replaceWith(tree);
    tree.before(formatJsonButton(tree));
}

async function loadExchange(card) {
    const view = card.querySelector('[data-lk-exchange="request"]');
    const pane = view?.closest('.tab-pane');
    if (!view) return;
    const waiting = sectionLoading('Loading the request and the response');
    view.after(waiting);
    try {
        const { entry, lookyloo } = await fetchJSON(card.dataset.exchange);
        const body = entry.response?.content;
        renderExchange(card, entry);
        const bodyNote = card.querySelector('[data-lk-body-note]');
        if (bodyNote && BODY_NOTES[lookyloo?.response_body]) {
            bodyNote.textContent = BODY_NOTES[lookyloo.response_body];
            bodyNote.hidden = false;
        }
        if (lookyloo?.request_body === 'too_large') showNote(pane, 'The posted data is too large to be shown here: download it with its link.');
        showPosted(card, entry.request?.postData?.text);
        // The body, in Content: coloured only when its section is opened (deferBody)
        deferBody(card, body);
    } catch (error) {
        showNote(pane, `Unable to load the request and the response: ${error.message}`);
    } finally {
        waiting.remove();
    }
}

// The body in the Exchange tab: its folded section is shown at once, the source is
// coloured (showBody, the slow part) the first time it is opened, with the eyes meanwhile
function deferBody(card, content) {
    const section = card.querySelector('[data-lk-body]');
    if (!section || !content?.text || content.encoding === 'base64') return;
    section.hidden = false;
    let done = false;
    const render = () => {
        if (done) return;
        done = true;
        const eyes = document.createElement('div');
        eyes.className = 'lk-exchange-loading';
        if (window.lkLoader) {
            const template = document.createElement('template');
            template.innerHTML = window.lkLoader('Colouring the body', 'md', true);
            eyes.appendChild(template.content);
        } else {
            eyes.textContent = 'Colouring the body…';
        }
        section.querySelector('summary').after(eyes);
        // After the eyes are painted: then the work that blocks the page
        requestAnimationFrame(() => setTimeout(() => {
            try { showBody(card, content); } finally { eyes.remove(); repaintVitrine(section); }
        }, 0));
    };
    if (section.open) render();
    else section.addEventListener('toggle', () => { if (section.open) render(); });
}

// While a section loads: the eyes of Lookyloo and at least 20 lines in the shape of what
// comes (lkSkeleton, js/components/loader.js)
function sectionLoading(label) {
    if (window.lkSkeleton) return window.lkSkeleton(label, 20);
    const wrap = document.createElement('p');
    wrap.className = 'lk-node-muted';
    wrap.textContent = `${label}…`;
    return wrap;
}

// Body of the response in the Exchange tab: its source with colours, never rendered
const BODY_LANGUAGES = [
    [/html/, 'html'], [/javascript|ecmascript/, 'javascript'], [/css/, 'css'],
    [/json/, 'json'], [/xml|svg/, 'xml'],
];
// vitrine colours nothing when one line of a source is longer than 10 000 characters
// (MAX_HIGHLIGHT_LINE, a guard for the browser): a minified script or page on one line
// left the whole body plain. For the display only, those lines are cut at safe places
// (after > in HTML / XML, after ; } or , in JS / CSS), at most LONG_LINE characters each.
const LONG_LINE = 8000;
const LINE_BREAK_AFTER = { html: '>', xml: '>', javascript: ';},', css: ';},' };
function splitLongLines(text, language) {
    const after = LINE_BREAK_AFTER[language];
    if (!after || !text.split('\n').some(line => line.length > LONG_LINE)) return { text, split: false };
    const lines = text.split('\n').flatMap(line => {
        if (line.length <= LONG_LINE) return [line];
        const parts = [];
        let start = 0;
        while (line.length - start > LONG_LINE) {
            // The last safe place before the limit, else a cut at the limit
            let cut = -1;
            for (let i = start + LONG_LINE - 1; i > start + LONG_LINE / 4; i--) {
                if (after.includes(line[i])) { cut = i + 1; break; }
            }
            if (cut === -1) cut = start + LONG_LINE;
            parts.push(line.slice(start, cut));
            start = cut;
        }
        parts.push(line.slice(start));
        return parts;
    });
    return { text: lines.join('\n'), split: true };
}

function showBody(card, content) {
    let viewer = card.querySelector('[data-lk-component="body"]');
    if (!viewer || !content?.text || content.encoding === 'base64') return;
    const mimetype = (content.mimeType || '').toLowerCase();
    const language = BODY_LANGUAGES.find(([pattern]) => pattern.test(mimetype))?.[1];
    const name = `${card.dataset.urlnode}_body`;
    let json;
    if (language === 'json') {
        try { json = JSON.parse(content.text); } catch { /* not valid JSON: shown as source */ }
    }
    if (json !== undefined) {
        // JSON: a tree whose objects and arrays fold, with copy, download, expand / collapse all
        const tree = document.createElement('vt-json');
        tree.setAttribute('path', 'false'); // no Copy path bar
        tree.className = viewer.className;
        tree.dataset.lkComponent = 'body';
        for (const [attribute, value] of [['variant', 'full'], ['view', 'tree'], ['search', ''], ['max-height', '32rem'],
                                          ['label', viewer.getAttribute('label') || 'JSON'], ['download', `${name}.json`]]) {
            tree.setAttribute(attribute, value);
        }
        tree.data = json;
        viewer.replaceWith(tree);
        viewer = tree;
        tree.before(formatJsonButton(tree));
    } else {
        if (language) viewer.setAttribute('language', language);
        viewer.setAttribute('download', `${name}.${{html: 'html', javascript: 'js', css: 'css', xml: 'xml'}[language] || 'txt'}`);
        const shown = splitLongLines(content.text, language);
        viewer.content = shown.text;
        // Maybe JSON all the same (wrong mimetype, invalid, JSONP): try it on a click
        const format = formatJsonButton(viewer, content.text, name);
        if (format) viewer.before(format);
        if (shown.split) {
            // Said under the source: its copy and download have these line breaks too
            const note = document.createElement('p');
            note.className = 'lk-node-muted lk-node-small';
            note.textContent = 'Lines longer than 8 000 characters are cut here to colour them: the copy and the download of this view have these line breaks, the Download of the resource gives the body as it is.';
            viewer.after(note);
        }
    }
}

function setupUrl(card) {
    if (card.dataset.lkReady) return;
    card.dataset.lkReady = 'true';
    const info = nodeData.urls?.[card.dataset.urlnode];
    if (!info) return;

    const websocket = card.querySelector('[data-lk-component="websocket"]');
    if (websocket) {
        // HAR (Chromium, Playwright): time in seconds since the epoch, type "send" / "receive"
        websocket.data = info.websocket.map(message => ({
            time: typeof message.time === 'number' ? new Date(message.time * 1000).toISOString() : message.time,
            msg: String(message.data ?? ''),
            direction: message.type === 'send' ? 'sent' : 'received',
        }));
    }
    loadExchange(card);
    setupRemoteSources(card);
}

// The rendered page and the iFrames: their source fetched and coloured the first time
// their section is opened (they can be large), the eyes meanwhile
function setupRemoteSources(card) {
    card.querySelectorAll('details[data-lk-remote-source]').forEach(section => {
        let done = false;
        const load = async () => {
            if (done || !section.open) return;
            done = true;
            const viewer = section.querySelector('vt-code');
            // Hidden while it loads: empty, it says "Nothing to display" under the eyes
            viewer.hidden = true;
            const waiting = sectionLoading('Loading the source');
            section.querySelector('summary').after(waiting);
            try {
                const response = await fetch(section.dataset.lkRemoteSource, { credentials: 'same-origin' });
                if (!response.ok) throw new Error(`The server answered ${response.status}.`);
                viewer.content = splitLongLines(await response.text(), 'html').text;
                viewer.hidden = false;
            } catch (error) {
                viewer.replaceWith(el('p', 'lk-node-muted', `Unable to load the source: ${error.message}`));
            } finally {
                waiting.remove();
                repaintVitrine(section);
            }
        };
        section.addEventListener('toggle', load);
        load();
    });
}

function setupUrls() {
    const cards = panel.querySelectorAll('.lk-node-url');
    cards.forEach(card => {
        card.addEventListener('toggle', () => { if (card.open) setupUrl(card); });
        if (card.open) setupUrl(card);
    });
    // A link to one URL of the node (#<URL node UUID>): open its card
    const wanted = decodeURIComponent(location.hash.slice(1));
    const target = wanted && [...cards].find(card => card.dataset.urlnode === wanted);
    if (target) {
        target.open = true;
        target.scrollIntoView({ block: 'start' });
    }
}

// Filter of the URL cards (#lk-node-url-filter): every word must be in the URL,
// method, status or type of the card
function setupUrlFilter() {
    const input = document.getElementById('lk-node-url-filter');
    if (!input) return;
    const cards = [...panel.querySelectorAll('.lk-node-url')];
    const count = document.getElementById('lk-node-url-filter-count');
    const none = document.getElementById('lk-node-url-none');
    input.addEventListener('input', () => {
        const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
        let shown = 0;
        cards.forEach(card => {
            const match = words.every(word => card.dataset.lkFilter.includes(word));
            card.hidden = !match;
            if (match) shown += 1;
        });
        count.textContent = words.length ? `${shown} / ${cards.length}` : '';
        none.hidden = shown > 0;
    });
}

// ---- Resources tab: filter by type, and "Open" goes to the URL that loaded the resource ----

function openUrlCard(urlnode) {
    const card = panel.querySelector(`.lk-node-url[data-urlnode="${CSS.escape(urlnode)}"]`);
    if (!card) return;
    bootstrap.Tab.getOrCreateInstance(document.getElementById('lk-node-tab-urls')).show();
    card.hidden = false;
    card.open = true;
    // The Response tab, scrolled to the body
    const response = card.querySelector('[id$="-response-tab"]');
    if (response) bootstrap.Tab.getOrCreateInstance(response).show();
    (card.querySelector('[data-lk-body-card]') || card).scrollIntoView({ block: 'start', behavior: 'smooth' });
}

// The table of the resources (<vt-table>): cells built as DOM nodes, values as text
const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
};
// Inside the shadow DOM of the table: the styles of the page do not apply, so the
// few styles of the cells are set through CSSOM with the vitrine / Lookyloo tokens
const style = (node, css) => { Object.assign(node.style, css); return node; };
const mono = { fontFamily: 'var(--vt-font-mono, ui-monospace, monospace)' };
const muted = { color: 'var(--vt-fg-muted)', fontSize: '0.85em' };

function openResourcePanel(event, row) {
    const side = (typeof capturePage === 'function' ? capturePage() : null)?.lkSidePanel;
    if (side?.openRemote?.('bodyHashDetailsModal', row.more, `Other occurrences of the resource: ${row.hash.slice(0, 12)}…`)) {
        event.preventDefault();
    }
}

// An image resource: the image itself next to the mouse while its type is hovered (or
// focused), like the icons of the old details of a node; loaded only then
let previewBox = null;
function imagePreview(cell, src, name) {
    cell.tabIndex = 0;
    cell.title = 'Hover to preview the image';
    style(cell, { cursor: 'zoom-in' });
    const place = (x, y) => {
        const { innerWidth: w, innerHeight: h } = window;
        const box = previewBox.getBoundingClientRect();
        previewBox.style.left = `${Math.max(8, x + 16 + box.width > w ? x - 16 - box.width : x + 16)}px`;
        previewBox.style.top = `${Math.max(8, Math.min(y + 16, h - box.height - 8))}px`;
    };
    const show = (event) => {
        if (!previewBox) {
            previewBox = style(el('div'), { position: 'fixed', zIndex: '2000', padding: '6px', pointerEvents: 'none',
                background: 'var(--bs-body-bg, #fff)', border: '1px solid var(--bs-border-color, #ccc)',
                borderRadius: '8px', boxShadow: '0 8px 24px rgba(0, 0, 0, 0.18)' });
            previewBox.className = 'lk-node-image-preview';
            document.body.append(previewBox);
        }
        const img = style(el('img'), { display: 'block', maxWidth: '320px', maxHeight: '320px', objectFit: 'contain',
            background: 'repeating-conic-gradient(#e5e5e5 0 25%, #fff 0 50%) 50% / 16px 16px' });
        img.alt = name || 'Preview of the image';
        img.src = src;
        img.addEventListener('load', () => previewBox && place(lastX, lastY));
        img.addEventListener('error', () => previewBox?.replaceChildren(style(el('span', '', 'No preview available'), muted)));
        previewBox.replaceChildren(img);
        previewBox.hidden = false;
        const box = cell.getBoundingClientRect();
        lastX = event.clientX ?? box.right;
        lastY = event.clientY ?? box.top;
        place(lastX, lastY);
    };
    let lastX = 0, lastY = 0;
    const hide = () => { if (previewBox) { previewBox.hidden = true; previewBox.replaceChildren(); } };
    cell.addEventListener('mouseenter', show);
    cell.addEventListener('mousemove', (event) => { lastX = event.clientX; lastY = event.clientY; if (previewBox && !previewBox.hidden) place(lastX, lastY); });
    cell.addEventListener('mouseleave', hide);
    cell.addEventListener('focus', show);
    cell.addEventListener('blur', hide);
}
const RESOURCE_COLUMNS = [
    // The icon of the type (the same as the nodes of the tree and the legend); the value
    // stays the type, for the sort and the filters (type:js)
    { key: 'type', label: 'Type', width: 100, render: (value, row) => {
        const cell = style(el('span'), { display: 'inline-flex', alignItems: 'center', gap: '6px' });
        const icon = el('img');
        icon.src = row.icon;
        icon.alt = '';
        icon.width = 20;
        icon.height = 20;
        cell.append(icon, el('span', '', value));
        if (row.preview) imagePreview(cell, row.preview, row.name);
        return cell;
    } },
    { key: 'name', label: 'Resource', width: 200, render: (value, row) => {
        const cell = el('span');
        cell.title = row.url;
        cell.append(style(el('span', '', value), mono));
        if (row.known) {
            const chip = style(el('span', '', row.known === 'malicious' ? 'Known malicious' : 'Known'), {
                marginLeft: '6px', padding: '0 6px', borderRadius: '999px', fontSize: '0.8em',
                border: '1px solid currentColor',
                color: row.known === 'malicious' ? 'var(--vt-danger)' : 'var(--vt-success)' });
            cell.append(chip);
        }
        cell.append(el('br'), style(el('span', '', row.mimetype || ''), muted));
        return cell;
    } },
    { key: 'size', label: 'Size', width: 110, display: 'bytes', align: 'end' },
    { key: 'occurrences', label: 'Other captures', width: 120, type: 'number', align: 'end',
      render: (value, row) => {
        if (!value) return style(el('span', '', '—'), muted);
        const link = el('a', '', String(value));
        link.href = row.more_page;
        link.target = '_blank';
        link.rel = 'noopener';
        link.title = 'The other captures with this resource';
        style(link, { color: 'var(--vt-accent-fg)' });
        link.addEventListener('click', (event) => openResourcePanel(event, row));
        return link;
      } },
    { key: 'hash', label: 'SHA-512', width: 250, render: (value, row) => {
        const cell = el('span');
        // In the shadow DOM of the table: the button styled through CSSOM
        const copy = style(copyButton(value, 'Copy the SHA-512'), { marginLeft: '4px', padding: '2px 4px', border: '0',
            background: 'none', color: 'var(--vt-fg-muted)', cursor: 'pointer', verticalAlign: 'middle' });
        copy.querySelector('svg')?.setAttribute('width', '14');
        copy.querySelector('svg')?.setAttribute('height', '14');
        // The whole hash, wrapped on several lines (never cut with an ellipsis); then the
        // magnifier alone: the other captures with this resource (words in its tooltip)
        const others = button('', 'Other captures with this resource', (event) => openResourcePanel(event, row), row.more_page, 'info-circle', 'primary');
        others.lastChild?.nodeType === Node.TEXT_NODE && others.lastChild.remove();
        others.setAttribute('aria-label', 'Other captures with this resource');
        others.target = '_blank';
        others.rel = 'noopener';
        Object.assign(others.style, { marginLeft: '4px', padding: '0 0.35rem', verticalAlign: 'middle' });
        cell.append(style(el('span', '', value), { ...mono, wordBreak: 'break-all', overflowWrap: 'anywhere' }), copy, others);
        return cell;
    } },
    { key: 'urlnode', label: 'Actions', width: 230, sortable: false, render: (value, row) => {
        const cell = el('span');
        // The same buttons as everywhere (button(): an icon, outline, primary / secondary)
        const more = button('Other captures', 'Show more information about this resource: the file and the other captures with it',
                            (event) => openResourcePanel(event, row), row.more_page, 'info-circle', 'primary');
        more.target = '_blank';
        more.rel = 'noopener';
        const open = button('Open', 'Show the URL that loaded it', () => openUrlCard(value), null, 'box-arrow-in-down-right');
        let download;
        if (row.embedded) {
            // An embedded resource is downloaded by its hash (POST, route get_ressource)
            download = el('form');
            download.method = 'post';
            download.action = row.download;
            style(download, { display: 'inline' });
            const hash = el('input');
            hash.type = 'hidden';
            hash.name = 'ressource_hash';
            hash.value = row.hash;
            const submit = button('Download', 'Download this embedded resource', null, null, 'download');
            submit.type = 'submit';
            download.append(hash, submit);
        } else {
            download = button('Download', 'Download this resource', null, row.download, 'download');
        }
        style(cell, { display: 'flex', flexWrap: 'wrap', gap: '4px', maxWidth: '100%' });
        cell.append(more, open, download);
        // Pandora (module Pandora, row.pandora when it answers): the file analysed, its
        // report in a new tab (submit_pandora, js/generic.js)
        if (row.pandora && typeof submit_pandora === 'function') {
            cell.append(button('Pandora', 'Submit this resource to Pandora, its analysis opens in a new tab',
                               () => submit_pandora(value, row.hash, null, row.pandora), null, 'pandora'));
        }
        return cell;
    } },
];

// The table of the IP addresses (<vt-table>, IPs & DNS tab): the IP with its buttons
// under it, where it was seen, its AS with its buttons under it
// Buttons as everywhere on the capture page: js/components/actions.js (doc/ui/actions.md).
// Icons by role: info (More info), whois, bgp, download, open
const ICON_ROLES = { 'info-circle': 'info', 'card-text': 'whois', 'bar-chart-line': 'bgp', download: 'download', 'box-arrow-in-down-right': 'open' };
const button = (text, title, onClick, href, icon = null, kind = 'secondary') =>
    window.lkActions.button({ label: text, title, onClick, href, icon: ICON_ROLES[icon] || icon, primary: kind === 'primary' });
const smallCopy = (value, label) => window.lkActions.copy(value, label);
const under = (top, buttons) => {
    const cell = el('div');
    const line = style(el('div'), { marginBottom: '6px' });
    line.append(...top);
    const actions = style(el('div'), { display: 'flex', flexWrap: 'wrap', gap: '4px' });
    actions.append(...buttons.filter(Boolean));
    cell.append(line, actions);
    return cell;
};
// The IP with its country flag and geolocation card (js/components/ip_geo.js, when
// the module IPGeolookup is enabled)
const ipNode = (ip) => {
    const node = style(el('span', '', ip), { ...mono, fontWeight: '600' });
    return window.lkIpGeo ? window.lkIpGeo.decorate(node, ip) : node;
};
const IP_COLUMNS = [
    { key: 'ip', label: 'IP', width: 260, render: (value, row) => under(
        [ipNode(value), smallCopy(value, 'Copy the IP')],
        [button('Other captures', `Other captures with the IP ${value}`, (event) => {
            const side = (typeof capturePage === 'function' ? capturePage() : null)?.lkSidePanel;
            if (side?.openRemote?.('ipDetailsModal', row.more, `IP: ${value}`)) event.preventDefault();
         }, row.more_page, 'info-circle', 'primary'),
         row.whois && button('Whois', `Whois of ${value}`, (event) => { event.preventDefault(); openWhois(value, row.whois); }, row.whois, 'card-text'),
         // BGP Ranking of the AS of this IP (module BGPRanking: row.bgp is null when it is off)
         row.bgp_ip && (() => { const link = button('BGP Ranking', `BGP Ranking of ${value} (CIRCL): its AS and prefix over time, and their ranking`, null, row.bgp_ip, 'bar-chart-line');
                             link.target = '_blank'; link.rel = 'noopener noreferrer'; return link; })()]) },
    { key: 'seen', label: 'Seen in', width: 160, sortable: false, render: (value) => {
        const cell = style(el('span'), { display: 'inline-flex', flexWrap: 'wrap', gap: '4px' });
        const titles = { DNS: 'Answer of the standalone DNS query', Browser: 'Address the browser connected to', Cloudflare: 'Cloudflare network' };
        (value || []).forEach(name => {
            const chip = style(el('span', '', name), { padding: '0 8px', borderRadius: '999px', fontSize: '0.85em',
                border: '1px solid currentColor', color: name === 'Browser' ? 'var(--vt-accent-fg)' : 'var(--vt-fg-muted)' });
            chip.title = titles[name] || name;
            cell.append(chip);
        });
        return cell;
    } },
    { key: 'asn', label: 'AS', width: 300, render: (value, row) => {
        if (!value) return style(el('span', '', '—'), muted);
        const top = [style(el('span', '', value), mono), smallCopy(value, 'Copy the AS')];
        if (row.asn_name) top.push(el('br'), style(el('span', '', row.asn_name), muted));
        return under(top, [
            row.asn_whois && button('Whois', `Whois of ${value}`, (event) => { event.preventDefault(); openWhois(value, row.asn_whois); }, row.asn_whois, 'card-text'),
            row.bgp && (() => { const link = button('BGP Ranking', `BGP Ranking of ${value} (CIRCL): how much malicious activity is seen in its networks`, null, row.bgp, 'bar-chart-line');
                     link.target = '_blank'; link.rel = 'noopener noreferrer'; return link; })(),
        ]);
    } },
];
// ---- The cookies of a URL (<vt-table>, macros/node.html cookie_origins) ----
// A value as it is: never cut (wrapped), its copy button after it; the special ones
// styled like in the JSON viewers: empty, null / true / false / none, numbers, JSON
const KEYWORD = 'var(--_syntax-keyword, var(--vt-syntax-keyword, #7a3ec8))';
const NUMBER = 'var(--_syntax-number, var(--vt-syntax-number, #b45309))';
function cookieValue(value) {
    const cell = style(el('span'), { display: 'inline' });
    const text = String(value ?? '');
    const add = (node) => { cell.append(node, smallCopy(text, 'Copy the value')); return cell; };
    if (!text) {
        cell.append(style(el('span', '', '(empty)'), { ...muted, fontStyle: 'italic' }));
        return cell;
    }
    const wrapped = { ...mono, wordBreak: 'break-all', overflowWrap: 'anywhere', whiteSpace: 'pre-wrap' };
    if (/^(true|false|null|none|undefined)$/i.test(text.trim())) return add(style(el('span', '', text), { ...mono, color: KEYWORD }));
    if (/^-?\d+(\.\d+)?([eE][-+]?\d+)?$/.test(text.trim())) return add(style(el('span', '', text), { ...mono, color: NUMBER }));
    // JSON, as it is or URL-encoded (%7B...): a JSON chip, the text as sent
    let decoded = text;
    try { decoded = decodeURIComponent(text); } catch { /* not encoded */ }
    if (/^\s*[[{]/.test(decoded)) {
        try {
            // JSON (as it is or URL-encoded): shown as JSON, a tree that folds (<vt-json>);
            // the copy keeps the value as it was sent
            const data = JSON.parse(decoded);
            const wrap = style(el('div'), { display: 'flex', alignItems: 'flex-start', gap: '4px' });
            const tree = document.createElement('vt-json');
            tree.setAttribute('path', 'false'); // no Copy path bar
            for (const [name, attr] of [['variant', 'simple'], ['view', 'tree'], ['max-height', '16rem'],
                                        ['label', decoded === text ? 'JSON' : 'JSON, URL-encoded']]) {
                tree.setAttribute(name, attr);
            }
            tree.data = data;
            style(tree, { flex: '1 1 auto', minWidth: '0' });
            // Under the tree, "View larger": the value in a tab of the side panel
            const column = style(el('div'), { flex: '1 1 auto', minWidth: '0' });
            column.append(tree, jsonViewButton(data, 'Cookie value', tree));
            wrap.append(column, smallCopy(text, 'Copy the value as sent'));
            return wrap;
        } catch { /* not JSON */ }
    }
    return add(style(el('span', '', text), wrapped));
}
function cookieColumns(originLabel) {
    return [
        { key: 'name', label: 'Name', width: 220, render: (value, row) => under(
            [style(el('span', '', value), { ...mono, fontWeight: '600', wordBreak: 'break-all' }), smallCopy(value, 'Copy the name')],
            [button('Other captures', `Other captures with a cookie named ${value}`, (event) => {
                const side = (typeof capturePage === 'function' ? capturePage() : null)?.lkSidePanel;
                if (side?.openRemote?.('cookieNameModal', row.more, `Cookie: ${value}`)) event.preventDefault();
            }, row.more_page, 'info-circle', 'primary')]) },
        { key: 'value', label: 'Value', width: 420, sortable: false, render: (value) => cookieValue(value) },
        { key: 'origin', label: originLabel, width: 200, render: (value, row) => {
            if (!row.node) return style(el('span', '', value || '—'), muted);
            // The node it comes from / goes to: shown in the tree
            const locate = button(value, 'Show this node in the tree', () => (typeof capturePage === 'function' ? capturePage() : null)?.LocateNode(row.node), null, 'open');
            return locate;
        } },
    ];
}
// Every cookie of the node (Cookies tab of the node): the columns of the cookies of a
// URL, with the direction and the URL (a click opens its card)
function nodeCookieColumns() {
    const [name, value] = cookieColumns('Other node');
    // Narrower here: the 5 columns fit the panel, nothing hidden on the right
    name.width = 170;
    value.width = 260;
    // The other nodes of a cookie (where it was set, or sent later): one button per
    // hostname; several nodes of the same hostname (other branches of the tree) share it,
    // with their count, each click showing the next one in the tree (1/6, 2/6…)
    // One hostname per line, its name whole (wrapped when long, never cut)
    const nodes = { key: 'origins', label: 'Other nodes', width: 300, sortable: false, render: (list) => {
        const cell = style(el('div'), { display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: '6px' });
        const byHost = new Map();
        for (const { origin, node } of list || []) {
            if (!byHost.has(origin)) byHost.set(origin, []);
            if (node && !byHost.get(origin).includes(node)) byHost.get(origin).push(node);
        }
        for (const [origin, uuids] of byHost) {
            if (!uuids.length) { cell.append(style(el('span', '', origin || '—'), muted)); continue; }
            cell.append(otherNodes(origin, uuids));
        }
        return cell;
    } };
    return [name, value,
        { key: 'direction', label: 'Direction', width: 110, render: (text) => style(el('span', '', text), muted) },
        // The URL whole, wrapped (never cut), its copy and Open buttons under it
        { key: 'url', label: 'URL', width: 240, render: (text, row) => {
            const cell = style(el('div'), { display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '4px', minWidth: '0' });
            const url = style(el('span', '', text), { ...mono, flex: '1 1 100%', minWidth: '0', wordBreak: 'break-all' });
            cell.append(url, smallCopy(text, 'Copy the URL'),
                        button('Open', 'Show this URL, its request and response', () => openUrlCard(row.urlnode), null, 'open'));
            return cell;
        } },
        nodes];
}
// The nodes of one hostname: its name shows the current one in the tree, ‹ › go to the
// previous / next one (several nodes, 2/6), Details opens its details in the side panel
function otherNodes(origin, uuids) {
    const page = () => (typeof capturePage === 'function' ? capturePage() : null);
    const group = style(el('span'), { display: 'inline-flex', flexWrap: 'wrap', alignItems: 'center', gap: '4px' });
    const several = uuids.length > 1;
    let current = 0;
    const show = () => {
        page()?.LocateNode(uuids[current]);
        if (several) locate.lastChild.textContent = `${origin} (${current + 1}/${uuids.length})`;
    };
    const step = (delta) => { current = (current + delta + uuids.length) % uuids.length; show(); };
    const locate = button(several ? `${origin} (${uuids.length} nodes)` : origin,
        several ? `Show this node in the tree (${uuids.length} nodes of ${origin})` : 'Show this node in the tree',
        show, null, 'open');
    const details = button('Details', `Open the details of this node of ${origin} in the side panel`, () => {
        const top = page();
        top?.LocateNode?.(uuids[current]);
        top?.lkTree?.openNode?.(uuids[current], origin);
    }, null, 'info-circle');
    if (several) {
        group.append(button('‹', `Previous node of ${origin}`, () => step(-1)), locate,
                     button('›', `Next node of ${origin}`, () => step(1)), details);
    } else {
        group.append(locate, details);
    }
    return group;
}
// One row per cookie, URL and direction: the other nodes gathered in one cell
function groupNodeCookies(rows) {
    const groups = new Map();
    for (const row of rows) {
        const key = JSON.stringify([row.name, row.value, row.direction, row.urlnode]);
        if (!groups.has(key)) groups.set(key, { ...row, origins: [] });
        groups.get(key).origins.push({ origin: row.origin, node: row.node });
    }
    return [...groups.values()];
}
function setupNodeCookies() {
    const table = document.querySelector('[data-lk-node-cookies]');
    if (!table) return;
    const rows = JSON.parse(document.getElementById('lk-node-cookies-data')?.textContent || '[]');
    customElements.whenDefined('vt-table').then(() => {
        table.columns = nodeCookieColumns();
        table.data = groupNodeCookies(rows);
    });
}
function setupCookieTables(root = document) {
    root.querySelectorAll('[data-lk-cookies]').forEach(table => {
        if (table.dataset.lkReady) return;
        table.dataset.lkReady = 'true';
        const data = table.nextElementSibling?.matches('[data-lk-cookies-data]') ? table.nextElementSibling : null;
        const rows = JSON.parse(data?.textContent || '[]');
        customElements.whenDefined('vt-table').then(() => {
            table.columns = cookieColumns(table.dataset.lkOriginLabel || 'Origin');
            table.data = rows;
        });
    });
}

function setupIps() {
    const table = document.querySelector('[data-lk-ips]');
    if (!table) return;
    const rows = JSON.parse(document.getElementById('lk-node-ips-data')?.textContent || '[]');
    customElements.whenDefined('vt-table').then(() => {
        table.columns = IP_COLUMNS;
        table.data = rows;
    });
}

function setupResources() {
    const pane = document.getElementById('lk-node-resources');
    if (!pane) return;
    const table = pane.querySelector('[data-lk-resources]');
    const rows = JSON.parse(document.getElementById('lk-node-resources-data')?.textContent || '[]');
    if (table) {
        customElements.whenDefined('vt-table').then(() => {
            table.columns = RESOURCE_COLUMNS;
            table.data = rows;
        });
    }
    // The type buttons: the rows of the table and the gallery
    const filters = pane.querySelectorAll('[data-lk-type].is-filter');
    filters.forEach(button => button.addEventListener('click', () => {
        const type = button.dataset.lkType;
        filters.forEach(other => other.setAttribute('aria-pressed', other === button ? 'true' : 'false'));
        if (table) table.data = type ? rows.filter(row => row.type === type) : rows;
        pane.querySelectorAll('[data-lk-type-block]').forEach(block => { block.hidden = Boolean(type) && block.dataset.lkTypeBlock !== type; });
        // Only the images asked: the gallery (hidden at first) is opened
        if (type === 'image') pane.querySelector('details.lk-node-gallery')?.setAttribute('open', '');
    }));
}

// ---- Links to panels of the capture page (data-lk-panel): a tab of its side panel ----
function setupPanelLinks(root) {
    root.querySelectorAll('[data-lk-panel]').forEach(link => link.addEventListener('click', (event) => {
        const side = (typeof capturePage === 'function' ? capturePage() : null)?.lkSidePanel;
        // Without the side panel (window of its own): the page in a new tab (href)
        if (side?.openRemote?.(link.dataset.lkPanel, link.dataset.lkPanelRemote, link.dataset.lkPanelTitle)) {
            event.preventDefault();
        }
    }));
}

// ---- Images blurred at first (like the screenshot): a click on one shows it ----
function setupBlur() {
    panel.querySelectorAll('.lk-node-image').forEach(figure => figure.addEventListener('click', () => {
        if (panel.classList.contains('is-images-blurred')) figure.classList.toggle('is-revealed');
    }));
}

// ---- Network tab: waterfall of the requests of the node ----

function setupNetwork() {
    const tab = document.getElementById('lk-node-tab-network');
    const waterfall = panel.querySelector('[data-lk-node="waterfall"]');
    if (!tab || !waterfall) return;
    const pane = waterfall.closest('.tab-pane');
    tab.addEventListener('shown.bs.tab', async () => {
        if (waterfall.dataset.lkReady) return;
        waterfall.dataset.lkReady = 'true';
        waterfall.hidden = true;
        const waiting = sectionLoading('Loading the requests of this node');
        waterfall.before(waiting);
        try {
            waterfall.content = JSON.stringify(await fetchJSON(panel.dataset.har));
            waterfall.hidden = false;
            showNote(pane, '');
        } catch (error) {
            showNote(pane, `Unable to load the requests of this node: ${error.message}`);
        } finally {
            waiting.remove();
        }
    });
}

// ---- Content of a JSON / text resource (links of hash_icon, #JsonRenderModal) ----

function setupContentModal() {
    const modal = document.getElementById('JsonRenderModal');
    if (!modal) return;
    const body = modal.querySelector('.modal-body');
    modal.addEventListener('show.bs.modal', async (event) => {
        // The icon of the body of a URL: its source is already in the card (Show the body),
        // opened there instead, one way to see it (the modal stays for the embedded resources)
        const facts = event.relatedTarget?.closest('.lk-node-body-facts');
        const shown = facts?.parentElement.querySelector(':scope > [data-lk-body]:not([hidden])');
        if (shown) {
            event.preventDefault();
            shown.open = true;
            shown.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
            return;
        }
        body.replaceChildren();
        const remote = event.relatedTarget?.dataset.remote;
        if (!remote) return;
        try {
            // The fragment (tree/prettify_text.html) says where the content is
            const fragment = new DOMParser().parseFromString(await (await fetch(remote)).text(), 'text/html');
            const contentUrl = fragment.getElementById('pretty_data')?.dataset.urlcontent;
            if (!contentUrl) throw new Error('no content');
            const text = await (await fetch(contentUrl)).text();
            let viewer;
            try {
                const json = JSON.parse(text);
                viewer = document.createElement('vt-json');
                viewer.setAttribute('path', 'false'); // no Copy path bar
                viewer.setAttribute('variant', 'full');
                viewer.data = json;
            } catch {
                viewer = document.createElement('vt-code');
                viewer.setAttribute('variant', 'full');
                viewer.setAttribute('wrap', '');
                viewer.content = text;
            }
            viewer.className = 'lk-vitrine';
            const format = formatJsonButton(viewer, text, 'content');
            const download = document.createElement('a');
            download.className = 'btn btn-outline-secondary btn-sm lk-node-modal-download';
            download.href = contentUrl;
            download.textContent = 'Download the content';
            download.title = 'Download the content';
            body.append(download, ...(format ? [document.createElement('br'), format] : []), viewer);
        } catch {
            const error = document.createElement('p');
            error.className = 'lk-node-note';
            error.textContent = 'Unable to get the content of this resource.';
            body.append(error);
        }
    });
}

// ---- vitrine components shown after they were filled in a hidden part ----
// A source filled while its tab (or folded section) was hidden stayed blank once shown:
// its lines are in chunks with content-visibility: auto, and Chrome does not paint them
// again when the part shows. A scroll of one pixel of their scroll areas, once shown,
// makes it check again (the rulezet.org body was blank until scrolled).
function repaintVitrine(root) {
    requestAnimationFrame(() => {
        root.querySelectorAll('.lk-vitrine').forEach(component => {
            component.shadowRoot?.querySelectorAll('.body').forEach(area => {
                const top = area.scrollTop;
                area.scrollTop = top + 1;
                area.scrollTop = top;
            });
        });
    });
}
// The dialog itself: js/components/whois.js (shared with the Analysis panels of the capture page)
const openWhois = (query, href) => window.lkWhois?.open(query, href);

function setupRepaint() {
    // A tab of a URL card or of the node shown (Bootstrap), a folded section opened
    document.addEventListener('shown.bs.tab', (event) => {
        const pane = document.querySelector(event.target.dataset.bsTarget || event.target.getAttribute('href') || '');
        if (pane) repaintVitrine(pane);
    });
    document.addEventListener('toggle', (event) => {
        if (event.target instanceof HTMLDetailsElement && event.target.open) repaintVitrine(event.target);
    }, true);
}

// ---- The "more columns" indicator of the tables (blue line on their right) ----
// In a tab of the side panel (this page is in its frame): a click widens the panel by
// what the table misses; at its widest, or in a window of its own, vitrine fits the
// columns to the room there is (vt-table-fit not cancelled)
function setupTableFit() {
    document.addEventListener('vt-table-fit', (event) => {
        let side = null;
        try { side = window.parent !== window ? window.parent.lkSidePanel : null; } catch { /* another origin */ }
        if (side?.widen?.(event.detail.missing)) event.preventDefault();
    });
}

// ---- Headers of the vitrine components: only the Download button (and the wrap toggle of a source), on the left ----
// The magnifier of a JSON or a source kept (KEEP_SEARCH): a click opens its search.
// No search elsewhere, no full screen, filters, columns, density or shortcuts buttons, no blue dot,
// title or badge (the CSS hides the title and puts the toolbar first: node-panel.css).
// Copy: off, except where it also gives the copy buttons at the end of the rows (the
// exchange, the cookies), whose header copy button is hidden by the CSS instead.
const KEEP_ROW_COPY = new Set(['VT-HTTP', 'VT-COOKIES']);
const NO_HEADER = new Set(['VT-STATS', 'VT-TAGS', 'VT-SKELETON', 'VT-GALLERY']);
const NO_DOWNLOAD = new Set(['VT-DNS', 'VT-COOKIES']);
const KEEP_SEARCH = new Set(['VT-JSON', 'VT-CODE']);
function cleanHeader(node) {
    if (!node.tagName?.startsWith('VT-') || NO_HEADER.has(node.tagName)) return;
    const off = ['fullscreen', 'dot', 'badge'];
    if (!KEEP_SEARCH.has(node.tagName)) off.push('search');
    if (!KEEP_ROW_COPY.has(node.tagName)) off.push('copy');
    // The funnel of a table is shown when its column menus or filters are on, or when it
    // has a filters attribute at all (even "false"): the simple preset (neither), no
    // filters attribute, the header back on for the Download button
    if (node.tagName === 'VT-TABLE') {
        off.push('column-chooser', 'density-toggle', 'shortcuts');
        node.removeAttribute('filters');
        if (node.getAttribute('variant') !== 'simple') node.setAttribute('variant', 'simple');
        for (const name of ['header', 'download']) if (node.getAttribute(name) !== 'true') node.setAttribute(name, 'true');
    }
    // Nothing left to put in the header (no Download: the DNS answers, the cookies): no header
    if (NO_DOWNLOAD.has(node.tagName)) off.push('header');
    // The source of a body: wrapped at first, its own button next to Download switches to one
    // line per line of the source (a horizontal scroll)
    for (const name of off) if (node.getAttribute(name) !== 'false') node.setAttribute(name, 'false');
}
function setupCleanHeaders() {
    document.querySelectorAll('*').forEach(cleanHeader);
    // The components created later (exchange, bodies, JSON cells, whois dialog...)
    new MutationObserver(records => records.forEach(record => record.addedNodes.forEach(added => {
        if (added.nodeType !== Node.ELEMENT_NODE) return;
        cleanHeader(added);
        added.querySelectorAll('*').forEach(cleanHeader);
    }))).observe(document.body, { childList: true, subtree: true });
}

if (panel) {
    setupCleanHeaders();
    setupRepaint();
    setupTableFit();
    setupCookieTables();
    setupNodeCookies();
    setupIps();
    setupCopyButtons(document);
    setupUrlWindows();
    setupSummary();
    setupUrls();
    setupUrlFilter();
    setupResources();
    setupPanelLinks(document);
    setupBlur();
    setupNetwork();
    setupContentModal();
}
