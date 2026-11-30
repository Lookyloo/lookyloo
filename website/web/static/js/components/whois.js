"use strict";
// Whois of a hostname, IP or AS (route whois, module UniversalWhois / uwhoisd) in a
// dialog instead of a text file to download: the eyes while the whois servers answer,
// then the text in a <vt-code> (search, wrap, copy, download) when vitrine is on the
// page, in a <pre> otherwise. Used by the details of a node (js/node_panel.js) and the
// Analysis panels of the capture page (js/capture_panels.js).
// window.lkWhois.open(query, href); links with data-lk-whois="<value>" open it too
// (Ctrl / ⌘ / Shift + click keeps the download). Doc: doc/ui/whois.md
(() => {
    const open = async (query, href) => {
        const dialog = document.createElement('dialog');
        dialog.className = 'lk-whois-dialog';
        dialog.setAttribute('aria-label', `Whois of ${query}`);
        const head = document.createElement('div');
        head.className = 'lk-whois-head';
        const title = document.createElement('h2');
        title.textContent = `Whois of ${query}`;
        const close = document.createElement('button');
        close.type = 'button';
        close.className = 'btn-close';
        close.setAttribute('aria-label', 'Close');
        close.addEventListener('click', () => dialog.close());
        head.append(title, close);
        const body = document.createElement('div');
        body.className = 'lk-whois-wait';
        if (window.lkLoader) {
            const template = document.createElement('template');
            template.innerHTML = window.lkLoader('Asking the whois servers', 'md', true);
            body.appendChild(template.content);
        } else {
            body.textContent = 'Asking the whois servers…';
        }
        dialog.append(head, body);
        dialog.addEventListener('click', (event) => { if (event.target === dialog) dialog.close(); });
        dialog.addEventListener('close', () => dialog.remove());
        document.body.appendChild(dialog);
        dialog.showModal();
        try {
            const response = await fetch(href, { credentials: 'same-origin' });
            if (!response.ok) throw new Error(`${response.status} ${response.statusText}`);
            const text = (await response.text()).trim() || 'No whois data for this value.';
            let view;
            if (customElements.get('vt-code')) {
                view = document.createElement('vt-code');
                view.className = 'lk-vitrine';
                for (const [name, value] of [['variant', 'full'], ['search', ''], ['wrap', ''], ['max-height', '60vh'],
                                             ['label', `Whois of ${query}`], ['download', `whois.${query}.txt`]]) {
                    view.setAttribute(name, value);
                }
                view.content = text;
            } else {
                view = document.createElement('pre');
                view.className = 'lk-whois-text';
                view.textContent = text;
            }
            body.replaceWith(view);
        } catch (error) {
            body.className = 'lk-whois-error';
            body.textContent = `Unable to get the whois of ${query}: ${error.message}`;
        }
    };
    window.lkWhois = { open };

    document.addEventListener('click', (event) => {
        const link = event.target.closest?.('[data-lk-whois]');
        if (!link || event.ctrlKey || event.metaKey || event.shiftKey) return;
        event.preventDefault();
        open(link.dataset.lkWhois, link.href);
    });
})();
