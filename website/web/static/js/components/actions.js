"use strict";
// One look for the actions next to a value, on every panel of the capture page
// (doc/ui/actions.md): More info / View all captures (blue), Whois and BGP Ranking
// (grey), Download / Open (grey): a small outlined button, an icon and a word; Copy:
// an icon alone after the value, which becomes a green check for a moment once clicked.
// - Our markup (Jinja, macros/actions.html): the classes .lk-action, .lk-action.is-primary,
//   .lk-copy-action of css/components/actions.css.
// - The vitrine tables (shadow DOM: the page styles do not apply): window.lkActions
//   builds the same buttons, styled inline with the same values and the --lk-* tokens
//   (they cross the shadow DOM, so the light / dark theme is followed).
(() => {
    // Bootstrap Icons, as paths: the same drawing in the light and in the shadow DOM.
    // More info / View all captures: search (magnifier); Whois: globe2; BGP Ranking: bar-chart-line
    const ICONS = {
        pandora: 'M5.338 1.59a61 61 0 0 0-2.837.856.48.48 0 0 0-.328.39c-.554 4.157.726 7.19 2.253 9.188a10.7 10.7 0 0 0 2.287 2.233c.346.244.652.42.893.533q.18.085.293.118a1 1 0 0 0 .101.025 1 1 0 0 0 .1-.025q.114-.034.294-.118c.24-.113.547-.29.893-.533a10.7 10.7 0 0 0 2.287-2.233c1.527-1.997 2.807-5.031 2.253-9.188a.48.48 0 0 0-.328-.39c-.651-.213-1.75-.56-2.837-.855C9.552 1.29 8.531 1.067 8 1.067c-.53 0-1.552.223-2.662.524zM5.072.56C6.157.265 7.31 0 8 0s1.843.265 2.928.56c1.11.3 2.229.655 2.887.87a1.54 1.54 0 0 1 1.044 1.262c.596 4.477-.787 7.795-2.465 9.99a11.8 11.8 0 0 1-2.517 2.453 7 7 0 0 1-1.048.625c-.28.132-.581.24-.829.24s-.548-.108-.829-.24a7 7 0 0 1-1.048-.625 11.8 11.8 0 0 1-2.517-2.453C1.928 10.487.545 7.169 1.141 2.692A1.54 1.54 0 0 1 2.185 1.43 63 63 0 0 1 5.072.56 M10.854 5.146a.5.5 0 0 1 0 .708l-3 3a.5.5 0 0 1-.708 0l-1.5-1.5a.5.5 0 1 1 .708-.708L7.5 7.793l2.646-2.647a.5.5 0 0 1 .708 0',
        info: 'M11.742 10.344a6.5 6.5 0 1 0-1.397 1.398h-.001q.044.06.098.115l3.85 3.85a1 1 0 0 0 1.415-1.414l-3.85-3.85a1 1 0 0 0-.115-.1zM12 6.5a5.5 5.5 0 1 1-11 0 5.5 5.5 0 0 1 11 0',
        whois: 'M0 8a8 8 0 1 1 16 0A8 8 0 0 1 0 8m7.5-6.923c-.67.204-1.335.82-1.887 1.855q-.215.403-.395.872c.705.157 1.472.257 2.282.287zM4.249 3.539q.214-.577.481-1.078a7 7 0 0 1 .597-.933A7 7 0 0 0 3.051 3.05q.544.277 1.198.49zM3.509 7.5c.036-1.07.188-2.087.436-3.008a9 9 0 0 1-1.565-.667A6.96 6.96 0 0 0 1.018 7.5zm1.4-2.741a12.3 12.3 0 0 0-.4 2.741H7.5V5.091c-.91-.03-1.783-.145-2.591-.332M8.5 5.09V7.5h2.99a12.3 12.3 0 0 0-.399-2.741c-.808.187-1.681.301-2.591.332zM4.51 8.5c.035.987.176 1.914.399 2.741A13.6 13.6 0 0 1 7.5 10.91V8.5zm3.99 0v2.409c.91.03 1.783.145 2.591.332.223-.827.364-1.754.4-2.741zm-3.282 3.696q.18.469.395.872c.552 1.035 1.218 1.65 1.887 1.855V11.91c-.81.03-1.577.13-2.282.287zm.11 2.276a7 7 0 0 1-.598-.933 9 9 0 0 1-.481-1.079 8.4 8.4 0 0 0-1.198.49 7 7 0 0 0 2.276 1.522zm-1.383-2.964A13.4 13.4 0 0 1 3.508 8.5h-2.49a6.96 6.96 0 0 0 1.362 3.675c.47-.258.995-.482 1.565-.667m6.728 2.964a7 7 0 0 0 2.275-1.521 8.4 8.4 0 0 0-1.197-.49 9 9 0 0 1-.481 1.078 7 7 0 0 1-.597.933M8.5 11.909v3.014c.67-.204 1.335-.82 1.887-1.855q.216-.403.395-.872A12.6 12.6 0 0 0 8.5 11.91zm3.555-.401c.57.185 1.095.409 1.565.667A6.96 6.96 0 0 0 14.982 8.5h-2.49a13.4 13.4 0 0 1-.437 3.008M14.982 7.5a6.96 6.96 0 0 0-1.362-3.675c-.47.258-.995.482-1.565.667.248.92.4 1.938.437 3.008zM11.27 2.461q.266.502.482 1.078a8.4 8.4 0 0 0 1.196-.49 7 7 0 0 0-2.275-1.52c.218.283.418.597.597.932m-.488 1.343a8 8 0 0 0-.395-.872C9.835 1.897 9.17 1.282 8.5 1.077V4.09c.81-.03 1.577-.13 2.282-.287z',
        bgp: 'M11 2a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v12h.5a.5.5 0 0 1 0 1H.5a.5.5 0 0 1 0-1H1v-3a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v3h1V7a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v7h1zm1 12h2V2h-2zm-3 0V7H7v7zm-5 0v-3H2v3z',
        list: 'M11.742 10.344a6.5 6.5 0 1 0-1.397 1.398h-.001q.044.06.098.115l3.85 3.85a1 1 0 0 0 1.415-1.414l-3.85-3.85a1 1 0 0 0-.115-.1zM12 6.5a5.5 5.5 0 1 1-11 0 5.5 5.5 0 0 1 11 0',
        copy: 'M4 1.5H3a2 2 0 0 0-2 2V14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V3.5a2 2 0 0 0-2-2h-1v1h1a1 1 0 0 1 1 1V14a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V3.5a1 1 0 0 1 1-1h1z M9.5 1a.5.5 0 0 1 .5.5v1a.5.5 0 0 1-.5.5h-3a.5.5 0 0 1-.5-.5v-1a.5.5 0 0 1 .5-.5zm-3-1A1.5 1.5 0 0 0 5 1.5v1A1.5 1.5 0 0 0 6.5 4h3A1.5 1.5 0 0 0 11 2.5v-1A1.5 1.5 0 0 0 9.5 0z',
        check: 'M12.736 3.97a.733.733 0 0 1 1.047 0c.286.289.29.756.01 1.05L7.88 12.01a.733.733 0 0 1-1.065.02L3.217 8.384a.757.757 0 0 1 0-1.06.733.733 0 0 1 1.047 0l3.052 3.093 5.4-6.425z',
        download: 'M.5 9.9a.5.5 0 0 1 .5.5v2.5a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-2.5a.5.5 0 0 1 1 0v2.5a2 2 0 0 1-2 2H2a2 2 0 0 1-2-2v-2.5a.5.5 0 0 1 .5-.5 M7.646 11.854a.5.5 0 0 0 .708 0l3-3a.5.5 0 0 0-.708-.708L8.5 10.293V1.5a.5.5 0 0 0-1 0v8.793L5.354 8.146a.5.5 0 1 0-.708.708z',
        open: 'M6.364 2.5a.5.5 0 0 1 .5-.5H13.5A1.5 1.5 0 0 1 15 3.5v10a1.5 1.5 0 0 1-1.5 1.5h-10A1.5 1.5 0 0 1 2 13.5V6.864a.5.5 0 1 1 1 0V13.5a.5.5 0 0 0 .5.5h10a.5.5 0 0 0 .5-.5v-10a.5.5 0 0 0-.5-.5H6.864a.5.5 0 0 1-.5-.5 M11 10.5a.5.5 0 0 1-.5.5h-5a.5.5 0 0 1 0-1h3.793L1.146 1.854a.5.5 0 1 1 .708-.708L10 9.293V5.5a.5.5 0 0 1 1 0z',
    };
    const NS = 'http://www.w3.org/2000/svg';
    const icon = (name, size = 13) => {
        const svg = document.createElementNS(NS, 'svg');
        svg.setAttribute('viewBox', '0 0 16 16');
        svg.setAttribute('width', String(size));
        svg.setAttribute('height', String(size));
        svg.setAttribute('fill', 'currentColor');
        svg.setAttribute('aria-hidden', 'true');
        (ICONS[name] || '').split(/ (?=M)/).forEach(d => {
            if (!d) return;
            const path = document.createElementNS(NS, 'path');
            path.setAttribute('d', d);
            svg.appendChild(path);
        });
        return svg;
    };

    // The values of css/components/actions.css, for the shadow DOM
    const PRIMARY = 'var(--lk-color-accent, #1d4ed8)';
    const SECONDARY = 'var(--lk-color-muted, #6b7280)';
    const BASE = {
        boxSizing: 'border-box', height: '24px', flex: 'none', alignSelf: 'center',
        display: 'inline-flex', alignItems: 'center', gap: '0.3rem', padding: '0 0.5rem',
        border: '1px solid', borderRadius: '6px', background: 'transparent',
        fontFamily: 'inherit', fontSize: '12px', fontWeight: '500', lineHeight: '1',
        textDecoration: 'none', whiteSpace: 'nowrap', cursor: 'pointer', verticalAlign: 'middle',
    };

    // A button (a link when href is given): label, icon, title, primary (blue)
    const button = ({ label, icon: name, title, href = null, primary = false, onClick = null, newTab = false }) => {
        const node = document.createElement(href ? 'a' : 'button');
        node.className = `lk-action${primary ? ' is-primary' : ''}`;
        const color = primary ? PRIMARY : SECONDARY;
        Object.assign(node.style, BASE, { borderColor: color, color });
        const hover = (on) => {
            node.style.background = on ? color : 'transparent';
            node.style.color = on ? 'var(--lk-color-on-accent, #fff)' : color;
        };
        node.addEventListener('mouseenter', () => hover(true));
        node.addEventListener('mouseleave', () => hover(false));
        node.addEventListener('focus', () => hover(true));
        node.addEventListener('blur', () => hover(false));
        if (name) node.append(icon(name));
        node.append(document.createTextNode(label));
        if (title) node.title = title;
        if (href) {
            node.href = href;
            if (newTab) { node.target = '_blank'; node.rel = 'noopener noreferrer'; }
        } else {
            node.type = 'button';
        }
        if (onClick) node.addEventListener('click', onClick);
        return node;
    };

    // Copy: an icon alone, grey; ✓ green "Copied" (or red "Copy failed") for 1.5 s
    const copy = (value, label = 'Copy') => {
        const node = document.createElement('button');
        node.type = 'button';
        node.className = 'lk-copy-action';
        node.title = label;
        node.setAttribute('aria-label', label);
        // Smaller than the buttons, on the bottom line of the text it copies
        Object.assign(node.style, {
            boxSizing: 'border-box', height: '18px', flex: 'none', alignSelf: 'flex-end',
            display: 'inline-flex', alignItems: 'flex-end', gap: '0.2rem', marginLeft: '0.25rem', padding: '0 0.2rem 1px',
            border: '0', borderRadius: '4px', background: 'transparent', color: SECONDARY,
            fontFamily: 'inherit', fontSize: '12px', lineHeight: '1', cursor: 'pointer', verticalAlign: 'text-bottom',
        });
        const show = (state) => {
            // A click: the icon becomes a check (copied) for a moment
            node.replaceChildren(icon(state === 'ok' ? 'check' : 'copy', 13));
            node.title = state === 'ok' ? 'Copied' : state === 'error' ? 'Copy failed' : label;
            node.style.color = state === 'ok' ? 'var(--lk-color-success, #15803d)'
                : state === 'error' ? 'var(--lk-color-danger, #b91c1c)' : SECONDARY;
        };
        show(null);
        node.addEventListener('mouseenter', () => { if (!node.lkTimer) node.style.color = PRIMARY; });
        node.addEventListener('mouseleave', () => { if (!node.lkTimer) node.style.color = SECONDARY; });
        node.addEventListener('click', async (event) => {
            event.preventDefault();
            event.stopPropagation();
            let ok = false;
            const text = String((typeof value === 'function' ? value() : value) ?? '').trim();
            try { if (text) { await navigator.clipboard.writeText(text); ok = true; } } catch { /* refused, insecure */ }
            show(ok ? 'ok' : 'error');
            clearTimeout(node.lkTimer);
            node.lkTimer = setTimeout(() => { node.lkTimer = null; show(null); }, 1500);
        });
        return node;
    };

    // The usual ones
    const more = (href, title, onClick = null) => button({ label: 'Other captures', icon: 'info', title, href, primary: true, onClick });
    const viewAll = (href, title, onClick = null) => button({ label: 'View all captures', icon: 'list', title, href, primary: true, onClick });
    const whois = (query, href) => button({ label: 'Whois', icon: 'whois', title: `Whois of ${query}`, href,
        onClick: (event) => { if (window.lkWhois && !(event.ctrlKey || event.metaKey || event.shiftKey)) { event.preventDefault(); window.lkWhois.open(query, href); } } });
    const bgp = (href, title) => button({ label: 'BGP Ranking', icon: 'bgp', title, href, newTab: true });

    window.lkActions = { icon, button, copy, more, viewAll, whois, bgp };

    // Our markup (macros/actions.html, copy_action): <button class="lk-copy-action" data-copy="…">
    document.addEventListener('click', async (event) => {
        const node = event.target.closest?.('.lk-copy-action[data-copy]');
        if (!node) return;
        event.preventDefault();
        event.stopPropagation();
        let ok = false;
        try { await navigator.clipboard.writeText(node.dataset.copy); ok = true; } catch { /* refused, insecure */ }
        node.classList.toggle('is-copied', ok);
        node.classList.toggle('is-copy-failed', !ok);
        const label = node.dataset.label || node.title;
        node.dataset.label = label;
        node.title = ok ? 'Copied' : 'Copy failed';
        clearTimeout(node.lkTimer);
        node.lkTimer = setTimeout(() => {
            node.classList.remove('is-copied', 'is-copy-failed');
            node.title = label;
        }, 1500);
    }, true);
})();
