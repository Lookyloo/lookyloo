// "View larger" of a JSON value shown small in a table (cookies, storage...): the value
// in a <vt-json> of its own, in a new tab of the side panel of the capture page
// (js/side_panel.js, lkSidePanel.openView). From the details of a node (a frame of the
// panel, or a window of its own) the capture page is found through capturePage()
// (js/generic.js). Without a side panel (a page alone), the small viewer is unfolded in
// place instead. Doc: doc/ui/vitrine.md, "JSON values"

function sidePanel() {
    if (window.lkSidePanel?.openView) return window.lkSidePanel;
    try {
        const page = typeof capturePage === 'function' ? capturePage() : null;
        if (page?.lkSidePanel?.openView) return page.lkSidePanel;
    } catch { /* another origin */ }
    return null;
}

// The button: data is the parsed JSON, title the name of the tab, inline the small viewer
// unfolded when there is no side panel
export function jsonViewButton(data, title, inline = null) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'lk-json-view-button';
    button.title = 'View this JSON larger, in a new tab of the side panel';
    button.setAttribute('aria-label', button.title);
    // Inline style: the button can be in the shadow DOM of a vitrine table
    Object.assign(button.style, {
        display: 'inline-flex', alignItems: 'center', gap: '4px', padding: '1px 8px', marginTop: '4px',
        border: '1px solid var(--bs-border-color, #ccc)', borderRadius: '6px', background: 'transparent',
        color: 'var(--lk-color-accent, #1D4ED8)', font: 'inherit', fontSize: '0.8rem', cursor: 'pointer',
    });
    button.textContent = '⤢ View larger';
    button.addEventListener('click', (event) => {
        event.stopPropagation();
        const panel = sidePanel();
        if (!panel) {
            // No side panel: the small viewer shows everything
            inline?.removeAttribute('max-height');
            button.remove();
            return;
        }
        // Built in the document of the panel: its own vt-json, not one of this frame
        const doc = (panel === window.lkSidePanel ? document : capturePage().document);
        const viewer = doc.createElement('vt-json');
        viewer.setAttribute('path', 'false'); // no Copy path bar
        viewer.className = 'lk-vitrine';
        for (const [name, value] of [['variant', 'full'], ['view', 'tree'], ['search', ''],
                                     ['label', title || 'JSON'], ['download', 'value.json']]) {
            viewer.setAttribute(name, value);
        }
        viewer.data = JSON.parse(JSON.stringify(data));
        panel.openView(title || 'JSON', viewer);
    });
    return button;
}

// Format of a JSON in its raw source: a small button in the toolbar of the viewer, next
// to Download and Copy (injected in its shadow DOM, again after each render), a braces
// icon, pressed when the source shown is formatted:
// - <vt-json> in Raw: formatted (indented, the default) or as it came (one line);
// - <vt-code> whose text may be JSON (a body whose mimetype is not JSON or that did not
//   parse, posted data, the content of a resource): a click reads it as JSON (the text,
//   then without an anti-XSSI prefix or a JSONP call around it) and shows it indented,
//   again back to the text as it came. Not offered above FORMAT_JSON_MAX characters:
//   parsing and drawing more freezes the page.
// Every viewer of the page, also the ones created later (setupJsonFormat, run once),
// and the closing brace of each opened object / array of a tree (addClosers).
export const FORMAT_JSON_MAX = 2 * 1024 * 1024;
const MAYBE_JSON = /^\s*(\)\]\}|for\s*\(|while\s*\(|[\w$.]+\s*\(\s*)?[[{]/;
const BRACES = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false" class="icon"><path d="M8 3H7a2 2 0 0 0-2 2v5a2 2 0 0 1-2 2 2 2 0 0 1 2 2v5c0 1.1.9 2 2 2h1"/><path d="M16 21h1a2 2 0 0 0 2-2v-5c0-1.1.9-2 2-2a2 2 0 0 1-2-2V5a2 2 0 0 0-2-2h-1"/></svg>';

function lenientParse(text) {
    const attempts = [text.trim()];
    const noPrefix = attempts[0].replace(/^\)\]\}'?,?\s*|^for\s*\(\s*;\s*;\s*\)\s*;\s*|^while\s*\(\s*1\s*\)\s*;\s*/, '');
    attempts.push(noPrefix);
    const jsonp = noPrefix.match(/^[\w$.]+\s*\(([\s\S]*)\)\s*;?$/);
    if (jsonp) attempts.push(jsonp[1]);
    let error;
    for (const attempt of attempts) {
        try {
            const value = JSON.parse(attempt);
            if (value !== null && typeof value === 'object') return { value };
        } catch (e) { error = e; }
    }
    return { error: error?.message || 'not a JSON object or array' };
}

// Raw view of a <vt-json>: no tree body in its shadow DOM
const isRaw = (viewer) => viewer.localName === 'vt-json' && !viewer.shadowRoot.querySelector('.tree-body');

function formatState(viewer) {
    if (viewer.localName === 'vt-json') {
        return { on: viewer.getAttribute('indent') !== '0', title: viewer.getAttribute('indent') === '0'
            ? 'Format: show this JSON indented' : 'Formatted: click to show it as it came (one line)' };
    }
    const formatted = viewer.lkFormatOriginal !== undefined;
    return { on: formatted, title: formatted ? 'Formatted JSON: click to show the text as it came'
                                             : 'Format as JSON: read this text as JSON and indent it' };
}

function toggleFormat(viewer, button) {
    if (viewer.localName === 'vt-json') {
        viewer.setAttribute('indent', viewer.getAttribute('indent') === '0' ? '2' : '0');
        return;
    }
    if (viewer.lkFormatOriginal !== undefined) {
        const original = viewer.lkFormatOriginal;
        viewer.lkFormatOriginal = undefined;
        viewer.setAttribute('language', viewer.lkFormatLanguage || '');
        if (!viewer.lkFormatLanguage) viewer.removeAttribute('language');
        viewer.content = original;
        return;
    }
    const text = viewer.content || '';
    const { value, error } = lenientParse(text);
    if (error) {
        button.title = `Not valid JSON: ${error}`;
        button.disabled = true;
        return;
    }
    viewer.lkFormatOriginal = text;
    viewer.lkFormatLanguage = viewer.getAttribute('language');
    viewer.setAttribute('language', 'json');
    viewer.content = JSON.stringify(value, null, 2);
}

function wanted(viewer) {
    if (viewer.localName === 'vt-json') return isRaw(viewer);
    if (viewer.lkFormatOriginal !== undefined) return true;
    // Decided once per text (reading the content of a long source at each render, a
    // resize of the panel re-renders them all, made the page lag)
    if (viewer.lkFormatWanted !== undefined) return viewer.lkFormatWanted;
    const text = viewer.content || '';
    if (!text) return false;
    viewer.lkFormatWanted = text.length <= FORMAT_JSON_MAX && MAYBE_JSON.test(text);
    return viewer.lkFormatWanted;
}

function placeButton(viewer) {
    const toolbar = viewer.shadowRoot?.querySelector('[part~="toolbar"]');
    let button = toolbar?.querySelector('.lk-format-button');
    if (!toolbar || !wanted(viewer)) { button?.remove(); return; }
    if (!button) {
        button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn lk-format-button';
        button.setAttribute('part', 'button format-button');
        button.innerHTML = BRACES;
        button.addEventListener('click', () => toggleFormat(viewer, button));
        // Next to Download
        const download = toolbar.querySelector('[part~="download-button"]');
        download ? download.after(button) : toolbar.append(button);
    }
    const { on, title } = formatState(viewer);
    if (!button.disabled) button.title = title;
    button.setAttribute('aria-label', button.title);
    button.setAttribute('aria-pressed', String(on));
}

// The tree of a <vt-json> closes each opened object / array: a "}" or "]" line under its
// content, at its level (vitrine shows only the opening one)
function addClosers(viewer) {
    const body = viewer.shadowRoot?.querySelector('.tree-body');
    if (!body) return;
    body.querySelectorAll('li.item[aria-expanded="true"]').forEach(item => {
        const last = item.lastElementChild;
        if (last?.classList.contains('lk-close')) return;
        const row = item.querySelector(':scope > .row');
        if (!row) return;
        const close = document.createElement('div');
        close.className = 'row lk-close';
        close.setAttribute('aria-hidden', 'true');
        close.style.background = 'transparent'; // not highlighted with its selected item
        close.style.setProperty('--_level', row.style.getPropertyValue('--_level'));
        const spacer = document.createElement('span');
        spacer.className = 'toggle leaf';
        const brace = document.createElement('span');
        brace.className = 'punct hljs-punctuation';
        brace.textContent = item.classList.contains('array') ? ']' : '}';
        close.append(spacer, brace);
        item.append(close);
    });
}

function watch(viewer) {
    if (viewer.lkFormatWatched || !viewer.shadowRoot) return;
    viewer.lkFormatWatched = true;
    let queued = false;
    const update = () => {
        if (queued) return;
        queued = true;
        requestAnimationFrame(() => {
            queued = false;
            placeButton(viewer);
            if (viewer.localName === 'vt-json') addClosers(viewer);
        });
    };
    new MutationObserver(update).observe(viewer.shadowRoot, { childList: true, subtree: true });
    update();
}

export function setupJsonFormat(root = document) {
    if (root.lkFormatSetup) return;
    root.lkFormatSetup = true;
    const scan = (node) => {
        if (node.localName === 'vt-json' || node.localName === 'vt-code') watch(node);
        node.querySelectorAll?.('vt-json, vt-code').forEach(watch);
    };
    scan(root.body || root);
    new MutationObserver(records => records.forEach(record => record.addedNodes.forEach(node => {
        if (node.nodeType === Node.ELEMENT_NODE) scan(node);
    }))).observe(root.body || root, { childList: true, subtree: true });
}
