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

// "Format JSON" of a source shown as text (<vt-code>) that may be JSON: a body whose
// mimetype is not JSON, posted data, the content of a resource, or JSON the browser could
// not parse. A click tries: the text alone, then without an anti-XSSI prefix ()]}', for(;;);)
// or a JSONP call around it; parsed, the viewer becomes a <vt-json> (Tree, and Raw indented).
// Not done above FORMAT_JSON_MAX characters: parsing and drawing more freezes the page.
export const FORMAT_JSON_MAX = 2 * 1024 * 1024;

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

// viewer: the <vt-code>; text: its source (as given, before any line was cut); name: the
// file of the download. Returns the button (to put before the viewer), or null when the
// text cannot be JSON
function buttonStyle(button) {
    Object.assign(button.style, {
        display: 'inline-flex', alignItems: 'center', gap: '4px', padding: '1px 8px', margin: '0 0 6px',
        border: '1px solid var(--bs-border-color, #ccc)', borderRadius: '6px', background: 'transparent',
        color: 'var(--lk-color-accent, #1D4ED8)', font: 'inherit', fontSize: '0.8rem', cursor: 'pointer',
    });
}

function formatToggle(viewer) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'lk-json-format-button';
    buttonStyle(button);
    const update = () => {
        const raw = viewer.getAttribute('view') === 'raw';
        button.textContent = raw ? '{ } Show as a tree' : '{ } Format JSON';
        button.title = raw ? 'Back to the tree of the JSON' : 'The JSON formatted: its source indented';
    };
    button.addEventListener('click', () => {
        viewer.setAttribute('view', viewer.getAttribute('view') === 'raw' ? 'tree' : 'raw');
        update();
    });
    update();
    return button;
}

export function formatJsonButton(viewer, text, name = 'data') {
    // Already a JSON viewer (<vt-json>): the button shows it formatted, the raw source
    // indented, and back to the tree
    if (viewer.localName === 'vt-json') return formatToggle(viewer);
    if (typeof text !== 'string' || !/^\s*(\)\]\}|for\s*\(|while\s*\(|[\w$.]+\s*\(\s*)?[[{]/.test(text)) return null;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'lk-json-format-button';
    Object.assign(button.style, {
        display: 'inline-flex', alignItems: 'center', gap: '4px', padding: '1px 8px', margin: '0 0 6px',
        border: '1px solid var(--bs-border-color, #ccc)', borderRadius: '6px', background: 'transparent',
        color: 'var(--lk-color-accent, #1D4ED8)', font: 'inherit', fontSize: '0.8rem', cursor: 'pointer',
    });
    const tooLarge = text.length > FORMAT_JSON_MAX;
    button.textContent = tooLarge ? '{ } Too large to format' : '{ } Format JSON';
    button.title = tooLarge
        ? `Over ${FORMAT_JSON_MAX / 1024 / 1024} MiB: not formatted here (the page would freeze), download it instead`
        : 'Read this text as JSON: a tree, and the raw source indented';
    button.disabled = tooLarge;
    if (tooLarge) button.style.cursor = 'not-allowed';
    button.addEventListener('click', () => {
        const { value, error } = lenientParse(text);
        if (error) {
            button.textContent = '{ } Not valid JSON';
            button.title = `Could not read it as JSON: ${error}`;
            button.disabled = true;
            return;
        }
        const tree = document.createElement('vt-json');
        tree.setAttribute('path', 'false'); // no Copy path bar
        tree.className = viewer.className;
        if (viewer.dataset.lkComponent) tree.dataset.lkComponent = viewer.dataset.lkComponent;
        for (const [attribute, value_] of [['variant', 'full'], ['view', 'tree'], ['search', ''],
                                           ['max-height', viewer.getAttribute('max-height') || '32rem'],
                                           ['label', 'JSON (formatted)'], ['download', `${name}.json`]]) {
            tree.setAttribute(attribute, value_);
        }
        tree.data = value;
        viewer.replaceWith(tree);
        button.remove();
    });
    return button;
}
