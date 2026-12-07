"use strict";
// Right click on a selected text: a small menu to decode it (Base64, URL, hex) and see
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

    function showMenu(text, x, y) {
        close();
        const menu = el('div', 'lk-decode lk-decode-menu');
        menu.setAttribute('role', 'menu');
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
