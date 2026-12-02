// A panel of the capture page in its own window (templates/panel_page.html): its HTML
// fragment, fetched from this instance only, then the same setup as in the side panel
// (js/side_panel.js, setupContent). Doc: doc/ui/side-panel.md
"use strict";

const box = document.getElementById('lk-panel-page');
const src = new URL(box?.dataset.src || '', window.location.origin);

if (box && src.origin === window.location.origin) {
    fetch(src, {credentials: 'same-origin'})
        .then(response => {
            if (!response.ok) throw new Error(response.statusText);
            return response.text();
        })
        .then(html => {
            box.innerHTML = html;
            if (typeof renderTables === 'function') renderTables();
            if (typeof setupCapturePanels === 'function') setupCapturePanels(box);
        })
        .catch(() => {
            const error = document.createElement('p');
            error.className = 'text-danger';
            error.textContent = 'This panel could not be loaded.';
            box.replaceChildren(error);
        });
}

// "Back to the panel": the capture page that opened this window opens the tab again
// in its side panel (js/side_panel.js, message lk-reattach), then this window closes
const reattach = document.getElementById('lk-panel-reattach');
if (reattach && box && window.opener && !window.opener.closed) {
    reattach.hidden = false;
    reattach.addEventListener('click', () => {
        window.opener.postMessage({type: 'lk-reattach', kind: box.dataset.kind, src: box.dataset.src,
                                   title: box.dataset.title}, window.location.origin);
        window.opener.focus();
        window.close();
    });
}
