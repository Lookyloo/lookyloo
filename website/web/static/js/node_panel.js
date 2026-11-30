// Details of a node of the tree (tree/hostname_popup.html), built with the vitrine
// web components. Data that needs no request is in #lk-node-data (hostnode_summary,
// website/web/__init__.py); the rest is fetched when it is first shown:
//   - a URL card, when it opens: its exchange (route urlnode_exchange) in <vt-http>,
//     its response headers in <vt-headers>, the URL in <vt-url>, its Set-Cookie
//     headers in <vt-cookies>, its WebSocket messages in <vt-log>;
//   - the Network tab: the HAR entries of the node (route har_hostnode) in <vt-waterfall>;
//   - the content of a JSON / text resource (#JsonRenderModal) in <vt-json> / <vt-code>.
// Every value is given to the components as text or JSON, never as HTML.
// Doc: doc/ui/node-panel.md
import './components/vitrine.js';
import '../vendor/vitrine/esm/vt-stats.js';
import '../vendor/vitrine/esm/vt-tags.js';
import '../vendor/vitrine/esm/vt-http.js';
import '../vendor/vitrine/esm/vt-headers.js';
import '../vendor/vitrine/esm/vt-url.js';
import '../vendor/vitrine/esm/vt-cookies.js';
import '../vendor/vitrine/esm/vt-log.js';
import '../vendor/vitrine/esm/vt-waterfall.js';
import '../vendor/vitrine/esm/vt-dns.js';
import '../vendor/vitrine/esm/vt-skeleton.js';
import '../vendor/vitrine/esm/vt-diff.js';
import '../vendor/vitrine/esm/vt-json.js';
import '../vendor/vitrine/esm/vt-code.js';
import '../vendor/vitrine/esm/vt-gallery.js';
import '../vendor/vitrine/esm/vt-table.js';

const nodeData = JSON.parse(document.getElementById('lk-node-data')?.textContent || '{}');
const panel = document.querySelector('.lk-node');

// One header value per line: a value with a line break would start a new header
const oneLine = (value) => String(value ?? '').replace(/[\r\n]+/g, ' ');

// Short sentence under a component (why a body is missing, a request that failed)
function showNote(container, text) {
    const note = container.querySelector('[data-lk-note]');
    if (!note) return;
    note.textContent = text;
    note.hidden = !text;
}

// ---- Copy buttons: next to every element with data-lk-copy="<value>" ----

function copyButton(value, label) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'lk-copy-button';
    button.title = label || 'Copy';
    button.setAttribute('aria-label', button.title);
    const icon = document.getElementById('lk-copy-icon')?.content.cloneNode(true);
    if (icon) button.append(icon);
    button.addEventListener('click', async (event) => {
        // In the summary of a URL card: copy, do not open / close the card
        event.preventDefault();
        event.stopPropagation();
        let ok = false;
        try {
            await navigator.clipboard.writeText(value);
            ok = true;
        } catch { /* no clipboard (insecure context, refused) */ }
        button.classList.toggle('is-copied', ok);
        button.classList.toggle('is-copy-failed', !ok);
        button.title = ok ? 'Copied' : 'Copy failed';
        clearTimeout(button.lkTimer);
        button.lkTimer = setTimeout(() => {
            button.classList.remove('is-copied', 'is-copy-failed');
            button.title = label || 'Copy';
        }, 1500);
    });
    return button;
}

function setupCopyButtons(root) {
    root.querySelectorAll('[data-lk-copy]').forEach(target => {
        if (target.dataset.lkCopyReady) return;
        target.dataset.lkCopyReady = 'true';
        target.append(copyButton(target.dataset.lkCopy, target.dataset.lkCopyLabel));
    });
}

// ---- Downloads of content written in the page (rendered iFrames): data-lk-download="<base64>" ----
// A Blob URL, not a data: URL: browsers block the data: links in a frame (side panel)
function setupDownloads(root) {
    root.querySelectorAll('[data-lk-download]').forEach(button => button.addEventListener('click', () => {
        const bytes = Uint8Array.from(atob(button.dataset.lkDownload), c => c.charCodeAt(0));
        const link = document.createElement('a');
        link.href = URL.createObjectURL(new Blob([bytes], { type: 'text/plain' }));
        link.download = button.dataset.lkDownloadName || 'download.txt';
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    }));
}

async function fetchJSON(url) {
    const response = await fetch(url, { credentials: 'same-origin' });
    const body = await response.json().catch(() => null);
    if (!response.ok) throw new Error(body?.error || `The server answered ${response.status}.`);
    return body;
}

// ---- Top of the panel: figures and flags of the node ----

function setupSummary() {
    const stats = panel.querySelector('[data-lk-node="stats"]');
    if (stats) stats.data = nodeData.stats || [];
    const flags = panel.querySelector('[data-lk-node="flags"]');
    if (flags) flags.data = nodeData.flags || [];
    const dns = panel.querySelector('[data-lk-node="dns"]');
    if (dns && nodeData.dns?.length) dns.data = nodeData.dns;
}

// ---- A URL card: its components are filled the first time it opens ----

const BODY_NOTES = {
    empty: '',
    too_large: 'The body of the response is too large to be shown here: download it from the Content tab.',
    binary: 'The body of the response is not text or an image: download it from the Content tab.',
};

async function loadExchange(card) {
    const http = card.querySelector('[data-lk-component="http"]');
    const pane = http?.closest('.tab-pane');
    if (!http) return;
    // Hidden until it has its content (empty, it says "Nothing to display")
    http.hidden = true;
    const waiting = exchangeLoading();
    http.after(waiting);
    try {
        const { entry, lookyloo } = await fetchJSON(card.dataset.exchange);
        http.content = JSON.stringify(entry);
        http.hidden = false;
        showBody(card, entry.response?.content);
        const notes = [BODY_NOTES[lookyloo?.response_body] || ''];
        if (lookyloo?.request_body === 'too_large') notes.push('The posted data is too large to be shown here: download it from the Content tab.');
        showNote(pane, notes.filter(Boolean).join(' '));
    } catch (error) {
        showNote(pane, `Unable to load the request and the response: ${error.message}`);
    } finally {
        waiting.remove();
    }
}

// While an exchange loads: the eyes of Lookyloo (js/components/loader.js) and the
// shape of a request and a response (<vt-skeleton>)
function exchangeLoading() {
    const wrap = document.createElement('div');
    wrap.className = 'lk-exchange-loading';
    if (window.lkLoader) {
        const eyes = document.createElement('template');
        eyes.innerHTML = window.lkLoader('Loading the request and the response', 'md', true);
        wrap.appendChild(eyes.content);
    } else {
        wrap.textContent = 'Loading the request and the response…';
    }
    // Request line, a few headers, response line, a few headers
    const bones = document.createElement('div');
    bones.className = 'lk-exchange-skeleton';
    bones.setAttribute('aria-hidden', 'true');
    ['55%', '80%', '70%', '60%', '45%', '75%', '65%', '85%'].forEach((width, index) => {
        const bone = document.createElement('vt-skeleton');
        bone.setAttribute('shape', index % 4 === 0 ? 'heading' : 'text');
        bone.setAttribute('lines', '1');
        bone.setAttribute('width', width);
        bone.setAttribute('active', '');
        if (index === 4) bone.classList.add('lk-exchange-skeleton-gap');
        bones.appendChild(bone);
    });
    wrap.appendChild(bones);
    return wrap;
}

// Body of the response in the Content tab: its source with colours, never rendered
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
        tree.className = viewer.className;
        tree.dataset.lkComponent = 'body';
        for (const [attribute, value] of [['variant', 'full'], ['view', 'tree'], ['search', ''], ['max-height', '32rem'],
                                          ['label', viewer.getAttribute('label') || 'JSON'], ['download', `${name}.json`]]) {
            tree.setAttribute(attribute, value);
        }
        tree.data = json;
        viewer.replaceWith(tree);
        viewer = tree;
    } else {
        if (language) viewer.setAttribute('language', language);
        viewer.setAttribute('download', `${name}.${{html: 'html', javascript: 'js', css: 'css', xml: 'xml'}[language] || 'txt'}`);
        const shown = splitLongLines(content.text, language);
        viewer.content = shown.text;
        if (shown.split) {
            // Said under the source: its copy and download have these line breaks too
            const note = document.createElement('p');
            note.className = 'lk-node-muted lk-node-small';
            note.textContent = 'Lines longer than 8 000 characters are cut here to colour them: the copy and the download of this view have these line breaks, the Download of the resource gives the body as it is.';
            viewer.after(note);
        }
    }
    // Its folded section (closed: the source of a page is long)
    viewer.closest('[data-lk-body]').hidden = false;
}

function setupUrl(card) {
    if (card.dataset.lkReady) return;
    card.dataset.lkReady = 'true';
    const info = nodeData.urls?.[card.dataset.urlnode];
    if (!info) return;

    const headers = card.querySelector('[data-lk-component="headers"]');
    if (headers) {
        headers.data = { response: { status: info.status, httpVersion: info.http_version,
                                     headers: info.headers.map(h => ({ name: h.name, value: oneLine(h.value) })) } };
    }
    const url = card.querySelector('[data-lk-component="url"]');
    if (url) url.content = oneLine(info.url);

    const cookies = card.querySelector('[data-lk-component="cookies"]');
    if (cookies && info.set_cookie.length) {
        cookies.content = info.set_cookie.map(value => `Set-Cookie: ${oneLine(value)}`).join('\n');
        cookies.hidden = false;
    }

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
    const content = card.querySelector('[id$="-content-tab"]');
    if (content) bootstrap.Tab.getOrCreateInstance(content).show();
    card.scrollIntoView({ block: 'start', behavior: 'smooth' });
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
const actionStyle = { display: 'inline-flex', alignItems: 'center', gap: '4px', marginRight: '6px', padding: '2px 8px',
                      border: '1px solid var(--vt-border-strong)', borderRadius: 'var(--vt-radius, 6px)',
                      background: 'none', color: 'var(--vt-accent-fg)', font: 'inherit', fontSize: '0.85em',
                      textDecoration: 'none', cursor: 'pointer', whiteSpace: 'nowrap' };

function openResourcePanel(event, row) {
    const side = (typeof capturePage === 'function' ? capturePage() : null)?.lkSidePanel;
    if (side?.openRemote?.('bodyHashDetailsModal', row.more, `Other occurrences of the resource: ${row.hash.slice(0, 12)}…`)) {
        event.preventDefault();
    }
}

const RESOURCE_COLUMNS = [
    // The icon of the type (the same as the nodes of the tree and the legend); the value
    // stays the type, for the sort and the filters (type:js)
    { key: 'type', label: 'Type', width: 110, render: (value, row) => {
        const cell = style(el('span'), { display: 'inline-flex', alignItems: 'center', gap: '6px' });
        const icon = el('img');
        icon.src = row.icon;
        icon.alt = '';
        icon.width = 20;
        icon.height = 20;
        cell.append(icon, el('span', '', value));
        return cell;
    } },
    { key: 'name', label: 'Resource', width: 240, render: (value, row) => {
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
    { key: 'occurrences', label: 'Other captures', width: 150, type: 'number', align: 'end',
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
    { key: 'hash', label: 'SHA-512', width: 300, render: (value) => {
        const cell = el('span');
        // In the shadow DOM of the table: the button styled through CSSOM
        const copy = style(copyButton(value, 'Copy the SHA-512'), { marginLeft: '4px', padding: '2px 4px', border: '0',
            background: 'none', color: 'var(--vt-fg-muted)', cursor: 'pointer', verticalAlign: 'middle' });
        copy.querySelector('svg')?.setAttribute('width', '14');
        copy.querySelector('svg')?.setAttribute('height', '14');
        // The whole hash, wrapped on several lines (never cut with an ellipsis)
        cell.append(style(el('span', '', value), { ...mono, wordBreak: 'break-all', overflowWrap: 'anywhere' }), copy);
        return cell;
    } },
    { key: 'urlnode', label: 'Actions', width: 250, sortable: false, render: (value, row) => {
        const cell = el('span');
        const more = style(el('a', '', 'More info'), actionStyle);
        more.href = row.more_page;
        more.target = '_blank';
        more.rel = 'noopener';
        more.title = 'Show more information about this resource: the file and the other captures with it';
        more.addEventListener('click', (event) => openResourcePanel(event, row));
        const open = style(el('button', '', 'Open'), actionStyle);
        open.type = 'button';
        open.title = 'Show the URL that loaded it';
        open.addEventListener('click', () => openUrlCard(value));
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
            const submit = style(el('button', '', 'Download'), actionStyle);
            submit.type = 'submit';
            submit.title = 'Download this embedded resource';
            download.append(hash, submit);
        } else {
            download = style(el('a', '', 'Download'), actionStyle);
            download.href = row.download;
            download.title = 'Download this resource';
        }
        cell.append(more, open, download);
        return cell;
    } },
];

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

// ---- Images blurred at first (like the screenshot): #lk-node-blur for all, a click for one ----
function setupBlur() {
    const toggle = document.getElementById('lk-node-blur');
    toggle?.addEventListener('click', () => {
        const blurred = panel.classList.toggle('is-images-blurred');
        toggle.setAttribute('aria-pressed', blurred ? 'true' : 'false');
        toggle.querySelector('span').textContent = blurred ? 'Unblur images' : 'Blur images';
        toggle.title = blurred ? 'The images of this node are blurred: click to show them' : 'Blur the images again';
        panel.querySelectorAll('.lk-node-image.is-revealed').forEach(figure => figure.classList.remove('is-revealed'));
    });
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
        showNote(pane, 'Loading the requests of this node…');
        try {
            waterfall.content = JSON.stringify(await fetchJSON(panel.dataset.har));
            waterfall.hidden = false;
            showNote(pane, '');
        } catch (error) {
            showNote(pane, `Unable to load the requests of this node: ${error.message}`);
        }
    });
}

// ---- Content of a JSON / text resource (links of hash_icon, #JsonRenderModal) ----

function setupContentModal() {
    const modal = document.getElementById('JsonRenderModal');
    if (!modal) return;
    const body = modal.querySelector('.modal-body');
    modal.addEventListener('show.bs.modal', async (event) => {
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
                viewer.setAttribute('variant', 'full');
                viewer.data = json;
            } catch {
                viewer = document.createElement('vt-code');
                viewer.setAttribute('variant', 'full');
                viewer.setAttribute('wrap', '');
                viewer.content = text;
            }
            viewer.className = 'lk-vitrine';
            const download = document.createElement('a');
            download.className = 'btn btn-outline-secondary btn-sm lk-node-modal-download';
            download.href = contentUrl;
            download.textContent = 'Download the content';
            download.title = 'Download the content';
            body.append(download, viewer);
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

if (panel) {
    setupRepaint();
    setupCopyButtons(document);
    setupDownloads(document);
    setupSummary();
    setupUrls();
    setupUrlFilter();
    setupResources();
    setupPanelLinks(document);
    setupBlur();
    setupNetwork();
    setupContentModal();
}
