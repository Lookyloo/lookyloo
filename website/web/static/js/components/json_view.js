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

// Format of a JSON, an HTML or a CSS in its raw source: a small button in the toolbar of the viewer, next
// to Download and Copy (injected in its shadow DOM, again after each render), a braces
// icon, pressed when the source shown is formatted:
// - <vt-json> in Raw: formatted (indented, the default) or as it came (one line);
// - <vt-code> whose text may be JSON (a body whose mimetype is not JSON or that did not
//   parse, posted data, the content of a resource): a click reads it as JSON (the text,
//   then without an anti-XSSI prefix or a JSONP call around it) and shows it indented,
//   again back to the text as it came;
// - <vt-code> of HTML (or XML), CSS or JavaScript: indented (formatHtml, formatCss,
//   formatJs), and back.
// Not offered above FORMAT_JSON_MAX characters:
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

// ---- HTML and CSS: indented by hand (no library), the text itself never changed ----
const INDENT = '  ';
const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta',
                           'param', 'source', 'track', 'wbr', '!doctype']);
const RAW_TAGS = new Set(['script', 'style', 'pre', 'textarea']);

// One tag or comment per line, the content of a tag one level in; an element with only
// a short text in it on one line; the content of script, style, pre and textarea kept as
// it is (up to its end tag in the text: it may hold "<" itself)
export function formatHtml(text) {
    const out = [];
    let level = 0;
    const push = (line) => out.push(INDENT.repeat(level) + line);
    const token = /<!--[\s\S]*?-->|<\/?[a-zA-Z!][^>]*>|[^<]+|</g;
    let match;
    while ((match = token.exec(text))) {
        const part = match[0];
        if (part.startsWith('<!--')) { push(part); continue; }
        const tag = part.match(/^<(\/?)([a-zA-Z!][\w:-]*)/);
        if (!tag) {
            const words = part.replace(/\s+/g, ' ').trim();
            if (words) push(words);
            continue;
        }
        const name = tag[2].toLowerCase();
        if (tag[1]) {
            level = Math.max(0, level - 1);
            push(part);
            continue;
        }
        if (VOID_TAGS.has(name) || part.endsWith('/>')) { push(part); continue; }
        if (RAW_TAGS.has(name)) {
            const close = text.slice(token.lastIndex).search(new RegExp(`</${name}\\s*>`, 'i'));
            const stop = close === -1 ? text.length : token.lastIndex + close;
            const raw = text.slice(token.lastIndex, stop);
            const endTag = close === -1 ? '' : text.slice(stop).match(new RegExp(`^</${name}\\s*>`, 'i'))[0];
            if (!raw.trim() || (raw.length < 80 && !raw.includes('\n'))) {
                push(part + raw.trim() + endTag);
            } else {
                push(part);
                out.push(raw.replace(/^\n+|\s+$/g, ''));
                if (endTag) push(endTag);
            }
            token.lastIndex = stop + endTag.length;
            continue;
        }
        // Only a short text, then its end tag: on one line
        const short = text.slice(token.lastIndex).match(new RegExp(`^([^<]{0,80})</${name}\\s*>`, 'i'));
        if (short) {
            push(part + short[1].replace(/\s+/g, ' ').trim() + `</${tag[2]}>`);
            token.lastIndex += short[0].length;
            continue;
        }
        push(part);
        level += 1;
    }
    return out.join('\n');
}

// A rule per line block: the declarations one level in, one per line; strings and
// comments kept as they are
export function formatCss(text) {
    let out = '';
    let level = 0;
    let line = '';
    const flush = () => { if (line.trim()) out += INDENT.repeat(level) + line.trim() + '\n'; line = ''; };
    for (let i = 0; i < text.length; i++) {
        const c = text[i];
        if (c === '"' || c === "'") {
            let j = i + 1;
            while (j < text.length && text[j] !== c) j += text[j] === '\\' ? 2 : 1;
            line += text.slice(i, j + 1);
            i = j;
        } else if (c === '/' && text[i + 1] === '*') {
            const j = text.indexOf('*/', i + 2);
            const stop = j === -1 ? text.length : j + 2;
            line += text.slice(i, stop);
            i = stop - 1;
        } else if (c === '{') {
            line += ' {'; flush(); level += 1;
        } else if (c === '}') {
            flush(); level = Math.max(0, level - 1); line = '}'; flush();
        } else if (c === ';') {
            line += ';'; flush();
        } else if (c === '\n' || c === '\r') {
            line += ' ';
        } else {
            line += c;
        }
    }
    flush();
    return out.replace(/\n$/, '');
}

// A statement per line, the blocks indented: new lines after "{", ";" and before "}"
// (not inside parentheses: for (;;)); strings, template literals, regular expressions
// and comments kept as they are. The code itself is never changed
export function formatJs(text) {
    let out = '';
    let line = '';
    let level = 0;
    let parens = 0;
    let last = '';  // the last character that is not a space, to tell a regex from a division
    const flush = () => { if (line.trim()) out += INDENT.repeat(Math.max(0, level)) + line.trim() + '\n'; line = ''; };
    const skipString = (i, quote) => {
        let j = i + 1;
        while (j < text.length && text[j] !== quote) {
            if (text[j] === '\\') j += 1;
            else if (quote === '`' && text[j] === '$' && text[j + 1] === '{') {
                // ${...} of a template literal, with its own braces
                let depth = 1;
                j += 2;
                while (j < text.length && depth) {
                    if (text[j] === '{') depth += 1;
                    else if (text[j] === '}') depth -= 1;
                    else if (text[j] === '"' || text[j] === "'" || text[j] === '`') j = skipString(j, text[j]);
                    j += 1;
                }
                continue;
            } else if (quote !== '`' && text[j] === '\n') break;
            j += 1;
        }
        return j;
    };
    for (let i = 0; i < text.length; i++) {
        const c = text[i];
        if (c === '"' || c === "'" || c === '`') {
            const j = skipString(i, c);
            line += text.slice(i, j + 1);
            i = j;
            last = c;
        } else if (c === '/' && text[i + 1] === '/') {
            const j = text.indexOf('\n', i);
            const stop = j === -1 ? text.length : j;
            line += text.slice(i, stop);
            flush();
            i = stop;
        } else if (c === '/' && text[i + 1] === '*') {
            const j = text.indexOf('*/', i + 2);
            const stop = j === -1 ? text.length : j + 2;
            line += text.slice(i, stop);
            i = stop - 1;
        } else if (c === '/' && (last === '' || /[(,=:[!&|?{};+\-*%<>~^]/.test(last) || /\b(return|typeof|case|in|of|void|delete|throw)$/.test(line.trimEnd()))) {
            // A regular expression: up to its closing slash (not one in a [class])
            let j = i + 1;
            let inClass = false;
            while (j < text.length && text[j] !== '\n') {
                if (text[j] === '\\') j += 1;
                else if (text[j] === '[') inClass = true;
                else if (text[j] === ']') inClass = false;
                else if (text[j] === '/' && !inClass) break;
                j += 1;
            }
            while (j + 1 < text.length && /[a-z]/i.test(text[j + 1])) j += 1;
            line += text.slice(i, j + 1);
            i = j;
            last = '/';
        } else if (c === '(' || c === '[') {
            parens += 1; line += c; last = c;
        } else if (c === ')' || c === ']') {
            parens = Math.max(0, parens - 1); line += c; last = c;
        } else if (c === '{' && /^\s*}/.test(text.slice(i + 1, i + 40))) {
            // {}: kept together
            const j = text.indexOf('}', i);
            line += '{}'; i = j; last = '}';
        } else if (c === '{') {
            line += '{'; flush(); level += 1; last = c;
        } else if (c === '}') {
            flush(); level -= 1; line = '}'; last = c;
            // "}" then ")", "(", ",", ";" or else / catch / while stays on its line
            const next = text.slice(i + 1).match(/^\s*([()\],;.]|else\b|catch\b|finally\b|while\b)/);
            if (!next) flush();
        } else if (c === ';' && parens === 0) {
            line += ';'; flush(); last = c;
        } else if (c === '\n' || c === '\r') {
            if (line.trim()) line += ' ';
        } else {
            line += c;
            if (!/\s/.test(c)) last = c;
        }
    }
    flush();
    return out.replace(/\n$/, '');
}

// What the Format button of a viewer does: 'json' (vt-json, or a text that may be JSON),
// 'html', 'css' or 'js'
function formatKind(viewer) {
    if (viewer.localName === 'vt-json') return 'json';
    const language = (viewer.lkFormatLanguage ?? viewer.getAttribute('language') ?? '').toLowerCase();
    if (language === 'html' || language === 'xml') return 'html';
    if (language === 'css') return 'css';
    if (language === 'javascript' || language === 'js') return 'js';
    return 'json';
}
const KIND_NAME = { json: 'JSON', html: 'HTML', css: 'CSS', js: 'JavaScript' };

function formatState(viewer) {
    if (viewer.localName === 'vt-json') {
        return { on: viewer.getAttribute('indent') !== '0', title: viewer.getAttribute('indent') === '0'
            ? 'Format: show this JSON indented' : 'Formatted: click to show it as it came (one line)' };
    }
    const name = KIND_NAME[formatKind(viewer)];
    const formatted = viewer.lkFormatOriginal !== undefined;
    return { on: formatted, title: formatted ? `Formatted ${name}: click to show the text as it came`
                                             : `Format as ${name}: indent this text` };
}

function toggleFormat(viewer, button) {
    if (viewer.localName === 'vt-json') {
        viewer.setAttribute('indent', viewer.getAttribute('indent') === '0' ? '2' : '0');
        return;
    }
    if (viewer.lkFormatOriginal !== undefined) {
        const original = viewer.lkFormatOriginal;
        viewer.lkFormatOriginal = undefined;
        if (viewer.lkFormatLanguage) viewer.setAttribute('language', viewer.lkFormatLanguage);
        else viewer.removeAttribute('language');
        viewer.content = original;
        return;
    }
    const text = viewer.content || '';
    const kind = formatKind(viewer);
    let formatted;
    if (kind === 'json') {
        const { value, error } = lenientParse(text);
        if (error) {
            button.title = `Not valid JSON: ${error}`;
            button.disabled = true;
            return;
        }
        formatted = JSON.stringify(value, null, 2);
    } else {
        formatted = { html: formatHtml, css: formatCss, js: formatJs }[kind](text);
    }
    viewer.lkFormatOriginal = text;
    viewer.lkFormatLanguage = viewer.getAttribute('language');
    if (kind === 'json') viewer.setAttribute('language', 'json');
    viewer.content = formatted;
}

function wanted(viewer) {
    if (viewer.localName === 'vt-json') return isRaw(viewer);
    if (viewer.lkFormatOriginal !== undefined) return true;
    // Decided once per text (reading the content of a long source at each render, a
    // resize of the panel re-renders them all, made the page lag)
    if (viewer.lkFormatWanted !== undefined) return viewer.lkFormatWanted;
    const text = viewer.content || '';
    if (!text) return false;
    const kind = formatKind(viewer);
    viewer.lkFormatWanted = text.length <= FORMAT_JSON_MAX && (kind !== 'json' || MAYBE_JSON.test(text));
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
