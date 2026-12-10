"use strict";
// Right click on a selected text: a small menu to search it on Lookyloo (the pivot page of
// what it looks like: IP, URL, hostname, hash, cookie…) or to decode it (Base64, URL, hex) and see
// the result in a pop-over next to the selection, as plain text (never HTML), with its
// copy button, or a download when the result is binary. Every page (layouts/main.html),
// in the shadow DOM of the vitrine components too. Shift + right click: the menu of the
// browser. Doc: doc/ui/decode-menu.md
(() => {
    const MAX_PREVIEW = 20000;

    // The text selected in the page, in an input or a textarea, or in a shadow root
    function selectedText(event) {
        const active = deepActive(document);
        if (active && (active.tagName === 'TEXTAREA' || active.tagName === 'INPUT')) {
            // selectionStart throws on the inputs without selection (email, number…)
            let start = null, end = null;
            try { ({ selectionStart: start, selectionEnd: end } = active); } catch { /* no selection API */ }
            if (typeof start === 'number' && end > start) return active.value.slice(start, end);
        }
        let text = window.getSelection()?.toString() || '';
        // A selection in a shadow root (vitrine) is not in the one of the document (Chrome)
        for (const node of event.composedPath()) {
            if (text) break;
            if (node instanceof ShadowRoot && node.getSelection) text = node.getSelection()?.toString() || '';
        }
        if (!text) {
            const selection = window.getSelection();
            const ranges = selection?.getComposedRanges?.({ shadowRoots: [...shadowRoots(event)] }) || [];
            text = ranges.map((range) => rangeText(range)).join('');
        }
        return text;
    }

    function shadowRoots(event) {
        return event.composedPath().filter((node) => node instanceof ShadowRoot);
    }

    // The text of a StaticRange (getComposedRanges), across shadow boundaries
    function rangeText(range) {
        if (range.collapsed) return '';
        try {
            const live = document.createRange();
            live.setStart(range.startContainer, range.startOffset);
            live.setEnd(range.endContainer, range.endOffset);
            return live.toString();
        } catch {
            return '';
        }
    }

    function deepActive(root) {
        let el = root.activeElement;
        while (el?.shadowRoot?.activeElement) el = el.shadowRoot.activeElement;
        return el;
    }

    // Decoders: the bytes of the result, or an Error with what is wrong
    function base64Bytes(text) {
        let clean = text.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
        if (!clean || !/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) throw new Error('Not Base64: only A-Z, a-z, 0-9, + / (or - _) and = at the end.');
        clean = clean.replace(/=+$/, '');
        if (clean.length % 4 === 1) throw new Error('Not Base64: the length is wrong (one character too many or missing).');
        clean += '='.repeat((4 - clean.length % 4) % 4);
        const binary = atob(clean);
        return Uint8Array.from(binary, (c) => c.charCodeAt(0));
    }

    function hexBytes(text) {
        const clean = text.replace(/^0x/i, '').replace(/[\s:,-]|\\x|0x/gi, '');
        if (!clean || clean.length % 2 || /[^0-9a-f]/i.test(clean)) throw new Error('Not hexadecimal: pairs of 0-9 and a-f expected.');
        return Uint8Array.from(clean.match(/../g), (pair) => parseInt(pair, 16));
    }

    function urlText(text) {
        try {
            return decodeURIComponent(text.replace(/\+/g, ' '));
        } catch {
            throw new Error('Not URL-encoded: a % is not followed by a valid sequence.');
        }
    }

    // Bytes as text when they are UTF-8 without control characters, else null (binary)
    function asText(bytes) {
        try {
            const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
            return /[\x00-\x08\x0E-\x1F\x7F]/.test(text) ? null : text;
        } catch {
            return null;
        }
    }

    function hexDump(bytes) {
        const lines = [];
        const max = Math.min(bytes.length, 512);
        for (let i = 0; i < max; i += 16) {
            const row = Array.from(bytes.slice(i, i + 16));
            const hex = row.map((b) => b.toString(16).padStart(2, '0')).join(' ').padEnd(47);
            const ascii = row.map((b) => (b >= 0x20 && b < 0x7F ? String.fromCharCode(b) : '.')).join('');
            lines.push(`${i.toString(16).padStart(8, '0')}  ${hex}  ${ascii}`);
        }
        if (bytes.length > max) lines.push(`… ${bytes.length - max} more bytes (download them)`);
        return lines.join('\n');
    }

    // ---- Search on Lookyloo: what the selection looks like, the pivot pages for it ----

    const ROUTES = (() => {
        try { return JSON.parse(document.getElementById('lk-search-routes')?.textContent || 'null'); } catch { return null; }
    })();
    // The panel of the side panel showing each kind (tree page), when there is one
    const PANELS = { ip: 'ipDetailsModal', hostname: 'hostnameDetailsModal', url: 'urlDetailsModal',
                     body: 'bodyHashDetailsModal', favicon: 'faviconDetailsModal', hhh: 'hhhDetailsModal',
                     cookie: 'cookieNameModal' };
    const KIND_LABELS = { ip: 'IP', hostname: 'Hostname', url: 'URL', body: 'Resource (body SHA-512)',
                          favicon: 'Favicon (SHA-512)', hhh: 'HTTP headers hash', cookie: 'Cookie name' };

    const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
    const HOSTNAME = /^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/i;

    function isIp(text) {
        if (IPV4.test(text)) return true;
        if (!text.includes(':') || !/^[0-9a-f:.]+$/i.test(text)) return false;
        try { new URL(`http://[${text}]/`); return true; } catch { return false; }
    }

    function hostOf(text) {
        let host = text.toLowerCase().replace(/\.$/, '');
        try { host = new URL(`http://${host}/`).hostname; } catch { return null; }  // IDN to punycode
        return HOSTNAME.test(host) ? host : null;
    }

    // [kind, value] pairs to search, the most likely first
    function searches(raw) {
        const text = raw.trim().replace(/^\[|\]$/g, '');
        if (!text || text.length > 4096 || /\s/.test(text)) return [];
        if (isIp(text)) return [['ip', text]];
        if (/^hhh:\d+:[0-9a-f]+$/i.test(text)) return [['hhh', text]];
        if (/^[0-9a-f]{128}$/i.test(text)) return [['body', text.toLowerCase()], ['favicon', text.toLowerCase()]];
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
            const found = [['url', text]];
            try {
                const host = new URL(text).hostname.replace(/^\[|\]$/g, '');
                if (isIp(host)) found.push(['ip', host]);
                else if (HOSTNAME.test(host)) found.push(['hostname', host]);
            } catch { /* not a URL the browser understands: the URL only */ }
            return found;
        }
        const host = text.includes('.') && !text.includes('/') ? hostOf(text) : null;
        if (host) return [['hostname', host]];
        // Numbers and dots only (a wrong IP, a version): nothing to search
        if (/^[\d.:]+$/.test(text)) return [];
        // A short token: maybe the name of a cookie
        if (text.length <= 256 && /^[\x21-\x7E]+$/.test(text) && !/[;,"\\]/.test(text)) return [['cookie', text]];
        return [];
    }

    // Base64 URL-safe of the UTF-8 bytes, with padding (python base64.urlsafe_b64encode)
    function urlsafeBase64(text) {
        const bytes = new TextEncoder().encode(text);
        let binary = '';
        bytes.forEach((b) => { binary += String.fromCharCode(b); });
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_');
    }

    function routeFor(kind, value) {
        const template = ROUTES?.[kind];
        if (!template) return null;
        const part = kind === 'url' ? urlsafeBase64(value) : encodeURIComponent(value);
        return template.replace(ROUTES.sample, part);
    }

    // The side panel of the tree page (this window, or the page holding this frame)
    function sidePanel() {
        for (const win of [window, window.parent]) {
            try {
                if (win.lkSidePanel?.openRemote) return win.lkSidePanel;
            } catch { /* another origin */ }
        }
        return null;
    }

    function search(kind, value) {
        close();
        const href = routeFor(kind, value);
        if (!href) return;
        const title = `${KIND_LABELS[kind]}: ${value.length > 80 ? `${value.slice(0, 80)}…` : value}`;
        if (sidePanel()?.openRemote(PANELS[kind], href, title)) return;
        window.open(href, '_blank', 'noopener');
    }

    const ACTIONS = [
        { label: 'Decode Base64', run: (t) => ({ bytes: base64Bytes(t) }) },
        { label: 'Decode URL (%XX)', run: (t) => ({ text: urlText(t) }) },
        { label: 'Decode hexadecimal', run: (t) => ({ bytes: hexBytes(t) }) },
    ];

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    let current = null;
    function close() {
        current?.remove();
        current = null;
    }

    // Inside the window, near the click
    function place(box, x, y) {
        document.body.append(box);
        const { width, height } = box.getBoundingClientRect();
        box.style.left = `${Math.max(8, Math.min(x, window.innerWidth - width - 8))}px`;
        box.style.top = `${Math.max(8, Math.min(y, window.innerHeight - height - 8))}px`;
        current = box;
    }

    function copy(text, button) {
        navigator.clipboard?.writeText(text).then(() => {
            button.textContent = 'Copied';
            setTimeout(() => { button.textContent = 'Copy'; }, 1200);
        });
    }

    function showResult(action, source, x, y) {
        close();
        const box = el('div', 'lk-decode lk-decode-result');
        box.setAttribute('role', 'dialog');
        box.setAttribute('aria-label', action.label);
        const head = el('div', 'lk-decode-head');
        head.append(el('strong', '', action.label));
        const shut = el('button', 'lk-decode-close', '×');
        shut.type = 'button';
        shut.title = 'Close (Esc)';
        shut.addEventListener('click', close);
        head.append(shut);
        box.append(head);

        let result;
        try {
            result = action.run(source);
        } catch (error) {
            box.append(el('p', 'lk-decode-error', error.message));
            place(box, x, y);
            return;
        }
        const text = result.text ?? asText(result.bytes);
        const foot = el('div', 'lk-decode-foot');
        if (text !== null) {
            const shown = text.length > MAX_PREVIEW ? `${text.slice(0, MAX_PREVIEW)}\n… (${text.length - MAX_PREVIEW} more characters: copy them)` : text;
            box.append(el('pre', 'lk-decode-output', shown));
            foot.append(el('span', 'lk-decode-meta', `${text.length} characters`));
            const button = el('button', 'lk-decode-btn', 'Copy');
            button.type = 'button';
            button.addEventListener('click', () => copy(text, button));
            foot.append(button);
        } else {
            box.append(el('p', 'lk-decode-meta', 'Binary content, not text: its first bytes.'));
            box.append(el('pre', 'lk-decode-output', hexDump(result.bytes)));
            foot.append(el('span', 'lk-decode-meta', `${result.bytes.length} bytes`));
            const button = el('button', 'lk-decode-btn', 'Download');
            button.type = 'button';
            button.addEventListener('click', () => {
                const link = el('a');
                link.href = URL.createObjectURL(new Blob([result.bytes], { type: 'application/octet-stream' }));
                link.download = 'decoded.bin';
                link.click();
                setTimeout(() => URL.revokeObjectURL(link.href), 1000);
            });
            foot.append(button);
        }
        box.append(foot);
        place(box, x, y);
    }

    function menuItem(label, onClick, detail) {
        const item = el('button', 'lk-decode-item', label);
        item.type = 'button';
        item.setAttribute('role', 'menuitem');
        if (detail) {
            item.title = detail;
            item.append(el('span', 'lk-decode-detail', detail));
        }
        item.addEventListener('click', onClick);
        return item;
    }

    // The sections to search the selection in: the ones it looks like first (detected),
    // then every other one, still a choice (a SHA-512 section needs a SHA-512)
    function showSearch(text, x, y) {
        close();
        const menu = el('div', 'lk-decode lk-decode-menu');
        menu.setAttribute('role', 'menu');
        const found = searches(text);
        const raw = text.trim();
        menu.append(el('div', 'lk-decode-section', 'Search on Lookyloo'));
        for (const [kind, value] of found) {
            const item = menuItem(KIND_LABELS[kind], () => search(kind, value), value);
            item.classList.add('is-detected');
            item.firstChild.after(el('span', 'lk-decode-badge', 'detected'));
            menu.append(item);
        }
        const others = Object.keys(KIND_LABELS).filter((kind) => !found.some(([k]) => k === kind));
        if (others.length) {
            if (found.length) menu.append(el('hr'), el('div', 'lk-decode-section', 'Other sections'));
            for (const kind of others) {
                const needsHash = (kind === 'body' || kind === 'favicon') && !/^[0-9a-f]{128}$/i.test(raw);
                const item = menuItem(KIND_LABELS[kind], () => search(kind, kind === 'body' || kind === 'favicon' ? raw.toLowerCase() : raw),
                                      needsHash ? 'Needs a SHA-512 (128 hexadecimal characters)' : raw);
                item.disabled = needsHash;
                menu.append(item);
            }
        }
        place(menu, x, y);
        menu.querySelector('button:not(:disabled)')?.focus();
    }

    function showMenu(text, x, y) {
        close();
        const menu = el('div', 'lk-decode lk-decode-menu');
        menu.setAttribute('role', 'menu');
        if (ROUTES) {
            menu.append(menuItem('Search on Lookyloo…', () => showSearch(text, x, y)), el('hr'));
        }
        for (const action of ACTIONS) {
            const item = el('button', 'lk-decode-item', action.label);
            item.type = 'button';
            item.setAttribute('role', 'menuitem');
            item.addEventListener('click', () => showResult(action, text, x, y));
            menu.append(item);
        }
        const copyItem = el('button', 'lk-decode-item', 'Copy the selection');
        copyItem.type = 'button';
        copyItem.setAttribute('role', 'menuitem');
        copyItem.addEventListener('click', () => { navigator.clipboard?.writeText(text); close(); });
        menu.append(el('hr'), copyItem);
        menu.append(el('div', 'lk-decode-hint', 'Shift + right click: menu of the browser'));
        place(menu, x, y);
        menu.querySelector('button')?.focus();
    }

    document.addEventListener('contextmenu', (event) => {
        if (event.shiftKey) return;
        if (current?.contains(event.composedPath()[0])) return;
        const text = selectedText(event).trim();
        if (!text) return close();
        event.preventDefault();
        showMenu(text, event.clientX, event.clientY);
    });
    document.addEventListener('pointerdown', (event) => {
        if (current && !event.composedPath().includes(current)) close();
    }, true);
    document.addEventListener('keydown', (event) => { if (event.key === 'Escape') close(); });
    window.addEventListener('blur', close);
    window.addEventListener('resize', close);
    document.addEventListener('scroll', (event) => {
        if (current && !current.contains(event.target)) close();
    }, true);
})();
