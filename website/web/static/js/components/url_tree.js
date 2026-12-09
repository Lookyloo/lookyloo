// A URL taken apart, as a text tree (in the spirit of unfurl): scheme, host and its
// labels, port, path and its segments, each query parameter with its value decoded
// (percent-encoding, Base64, JSON, Unix time, UUID, a URL in a value taken apart in
// turn), the fragment. Built with DOM nodes and text only, never HTML.
// Used by js/node_panel.js (Request card of a URL, "URL taken apart").
// Doc: doc/ui/node-panel.md

const MAX_DEPTH = 3;          // a URL in a value in a URL in a value...
const MAX_TEXT = 2000;        // longer values are cut (the copy keeps them whole)

function node(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
}

// One line of the tree: a label (muted), a value, an optional note, then its children
function item(label, value, note) {
    const li = node('li');
    const line = node('div', 'lk-url-tree-line');
    line.append(node('span', 'lk-url-tree-label', label));
    if (value !== undefined && value !== null) {
        const text = String(value);
        const shown = node('span', 'lk-url-tree-value', text.length > MAX_TEXT ? `${text.slice(0, MAX_TEXT)}…` : text);
        if (text === '') shown.append(node('span', 'lk-url-tree-note', '(empty)'));
        line.append(shown);
        if (text && window.lkActions?.copy) line.append(window.lkActions.copy(text, `Copy ${label}`));
    }
    if (note) line.append(node('span', 'lk-url-tree-note', note));
    li.append(line);
    return li;
}

function children(li, items) {
    const list = items.filter(Boolean);
    if (!list.length) return li;
    const ul = node('ul');
    ul.append(...list);
    li.append(ul);
    return li;
}

const decode = (text, plus = false) => {
    try { return decodeURIComponent(plus ? text.replace(/\+/g, ' ') : text); } catch { return text; }
};

function asUrl(text) {
    if (!/^[a-z][a-z0-9+.-]*:\/\/[^\s]+$/i.test(text)) return null;
    try { return new URL(text); } catch { return null; }
}

function asJson(text) {
    if (!/^\s*[[{]/.test(text)) return undefined;
    try { return JSON.parse(text); } catch { return undefined; }
}

// Base64 (standard or URL-safe) that decodes to readable text
function asBase64(text) {
    if (text.length < 12 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(text)) return null;
    let standard = text.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
    if (standard.length % 4 === 1) return null;
    standard += '='.repeat((4 - standard.length % 4) % 4);
    let decoded;
    try {
        const bytes = Uint8Array.from(atob(standard), c => c.charCodeAt(0));
        decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch { return null; }
    const readable = [...decoded].filter(c => c >= ' ' || c === '\n' || c === '\t').length;
    return decoded && readable / decoded.length > 0.95 ? decoded : null;
}

// A Unix time (seconds or milliseconds) between 2000 and 2040
function asTime(text) {
    if (!/^\d{10}(\d{3})?$/.test(text)) return null;
    const ms = text.length === 13 ? Number(text) : Number(text) * 1000;
    if (ms < 946684800000 || ms > 2208988800000) return null;
    return new Date(ms).toISOString().replace('.000Z', 'Z');
}

function asUuid(text) {
    const match = /^[0-9a-f]{8}-[0-9a-f]{4}-([0-9a-f])[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$/i.exec(text);
    return match ? `UUID, version ${match[1]}` : null;
}

// What a value holds, as lines under it
function explain(value, depth) {
    const lines = [];
    if (!value) return lines;
    const url = asUrl(value);
    if (url && depth < MAX_DEPTH) return [urlItem(url, depth + 1, 'URL')];
    const json = asJson(value);
    if (json !== undefined) return [jsonItem('JSON', json, depth)];
    const time = asTime(value);
    if (time) lines.push(item('Unix time', time));
    const uuid = asUuid(value);
    if (uuid) lines.push(item('Identifier', uuid));
    const base64 = !time && asBase64(value);
    if (base64) lines.push(children(item('Base64', base64), depth < MAX_DEPTH ? explain(base64, depth + 1) : []));
    return lines;
}

function jsonItem(label, value, depth) {
    if (value === null || typeof value !== 'object') {
        const text = typeof value === 'string' ? value : JSON.stringify(value);
        return children(item(label, text), typeof value === 'string' ? explain(value, depth + 1) : []);
    }
    const entries = Array.isArray(value) ? value.map((v, i) => [`[${i}]`, v]) : Object.entries(value);
    const li = item(label, undefined, Array.isArray(value) ? `array, ${entries.length} items` : `object, ${entries.length} keys`);
    if (depth >= MAX_DEPTH + 2) return li;
    return children(li, entries.slice(0, 200).map(([key, v]) => jsonItem(key, v, depth + 1)));
}

// name=value pairs of a query string (or a fragment written like one)
function pairs(text) {
    return text.split('&').filter(Boolean).map(pair => {
        const at = pair.indexOf('=');
        return at === -1 ? [decode(pair, true), null] : [decode(pair.slice(0, at), true), decode(pair.slice(at + 1), true)];
    });
}

function paramItems(list, depth) {
    return list.map(([name, value]) => value === null
        ? item(name, undefined, 'no value')
        : children(item(name, value), explain(value, depth)));
}

function urlItem(url, depth, label) {
    // No value on its line: the whole URL is just above it (the request, or the parameter)
    const li = item(label, undefined);
    const host = url.hostname;
    const isIp = /^[\d.]+$/.test(host) || host.startsWith('[');
    const labels = isIp ? [] : host.split('.');
    const parts = [
        item('Scheme', url.protocol.replace(/:$/, '')),
        url.username || url.password ? item('Credentials', decode(url.username) + (url.password ? `:${decode(url.password)}` : '')) : null,
        children(item(isIp ? 'IP address' : 'Host', host),
                 labels.length > 2 ? labels.map((part, index) => item(
                     index === labels.length - 1 ? 'Top level' : (index === labels.length - 2 ? 'Domain' : 'Subdomain'), decode(part))) : []),
        url.port ? item('Port', url.port) : null,
    ];
    const segments = url.pathname.split('/').filter(Boolean);
    parts.push(children(item('Path', decode(url.pathname)),
                        segments.length > 1 ? segments.map((segment, index) => children(item(`Segment ${index + 1}`, decode(segment)),
                                                                                        explain(decode(segment), depth))) : []));
    if (url.search.length > 1) {
        const query = pairs(url.search.slice(1));
        parts.push(children(item('Query', undefined, `${query.length} parameter${query.length > 1 ? 's' : ''}`), paramItems(query, depth)));
    }
    if (url.hash.length > 1) {
        const fragment = url.hash.slice(1);
        parts.push(children(item('Fragment', decode(fragment)), fragment.includes('=') ? paramItems(pairs(fragment), depth) : explain(decode(fragment), depth)));
    }
    return children(li, parts);
}

// The tree of a URL, or null when it is not a URL
export function urlTree(text) {
    let url;
    try { url = new URL(text); } catch { return null; }
    const ul = node('ul', 'lk-url-tree');
    ul.append(urlItem(url, 0, 'URL'));
    return ul;
}

// The number of query parameters of a URL (for the count of the folded section)
export function queryCount(text) {
    try { return pairs(new URL(text).search.slice(1)).length; } catch { return 0; }
}
