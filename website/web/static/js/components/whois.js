"use strict";
// Whois of a hostname, IP or AS (route whois, module UniversalWhois / uwhoisd) in a
// dialog instead of a text file to download: the eyes while the whois servers answer,
// then <vt-whois> of vitrine, on its Terminal view (the answer as printed), its Details
// view a tab away (registrar, dates, statuses, name servers, contacts, findings such as
// a very young domain); a <pre> if vitrine cannot be loaded. Used by the details of a
// node (js/node_panel.js) and the Analysis panels of the capture page (js/capture_panels.js).
// window.lkWhois.open(query, href); links with data-lk-whois="<value>" open it too
// (Ctrl / ⌘ / Shift + click keeps the download). Doc: doc/ui/whois.md
(() => {
    // vitrine, next to this script: its set up (theme, paths) then <vt-whois>
    const base = new URL('.', document.currentScript?.src || location.href);
    let whoisReady = null;
    const loadWhois = () => {
        if (!whoisReady) {
            whoisReady = import(new URL('vitrine.js', base).href)
                .then(() => import(new URL('../../vendor/vitrine/esm/vt-whois.js', base).href))
                .then(() => customElements.whenDefined('vt-whois'));
        }
        return whoisReady;
    };

    const open = async (query, href) => {
        const dialog = document.createElement('dialog');
        dialog.className = 'lk-whois-dialog';
        dialog.setAttribute('aria-label', `Whois of ${query}`);
        const head = document.createElement('div');
        head.className = 'lk-whois-head';
        // A header like the panels: the globe of the Whois buttons, then "Whois"; the
        // value is in the header of <vt-whois> under it
        const title = document.createElement('h2');
        const mark = document.createElement('span');
        mark.className = 'lk-whois-icon';
        if (window.lkActions) mark.appendChild(window.lkActions.icon('whois', 18));
        title.append(mark, document.createTextNode('Whois'));
        const close = document.createElement('button');
        close.type = 'button';
        close.className = 'btn-close';
        close.setAttribute('aria-label', 'Close');
        close.addEventListener('click', () => dialog.close());
        const views = document.createElement('div');
        views.className = 'lk-whois-views';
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
            // <vt-whois> of vitrine: its Terminal view (the answer as printed) first, its
            // Details view (laid out, with findings) a tab away. The text in a <pre> if
            // vitrine cannot be loaded
            let view;
            try {
                await loadWhois();
                view = document.createElement('vt-whois');
                view.className = 'lk-vitrine';
                view.setAttribute('variant', 'full');
                view.setAttribute('view', 'terminal');
                view.setAttribute('label', `Whois of ${query}`);
                view.content = text;
            } catch {
                view = document.createElement('pre');
                view.className = 'lk-whois-text';
                view.textContent = text;
            }
            views.appendChild(view);
            body.replaceWith(views);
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
