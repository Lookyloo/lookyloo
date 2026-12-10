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
