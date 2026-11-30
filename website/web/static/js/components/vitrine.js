// Set up of the vitrine web components (vendor/vitrine/, tools/3rdparty.py) for a
// page: where its languages, syntax themes and vendored files are, and the theme
// of the site (data-bs-theme on <html>, js/theme_toggle.js), followed when it
// changes. Imported by the modules that use vitrine (js/capture_panels.js,
// js/node_panel.js) before the components. Doc: doc/ui/vitrine.md
import { configure, registerLocale } from '../../vendor/vitrine/esm/api.js';

const base = new URL('../../vendor/vitrine/', import.meta.url).href;
const lookylooTheme = () => (document.documentElement.getAttribute('data-bs-theme') === 'dark' ? 'dark' : 'light');

configure({
    languagesUrl: `${base}languages/`,
    syntaxThemesUrl: `${base}syntax-themes/`,
    vendorUrl: `${base}vendor/`,
    theme: lookylooTheme(),
    // Bodies coloured up to 1 MiB (vitrine's default stops at 300 000 characters): the
    // bodies sent with an exchange are at most that size (EXCHANGE_BODY_MAX, website/web/__init__.py)
    highlightLimit: 1024 * 1024,
});
new MutationObserver(() => configure({ theme: lookylooTheme() }))
    .observe(document.documentElement, { attributes: true, attributeFilter: ['data-bs-theme'] });

// Placeholder of the search of the tables: an example with Lookyloo columns, not
// vitrine's demo (team:Core, score:>50...). Only keys vitrine knows are kept, and the
// strings of the table exist once vt-table is loaded: registered then (the tables on
// the page update)
customElements.whenDefined('vt-table').then(() => registerLocale('en', {
    tableQueryPlaceholder: 'Filter: type:image, size:>1000, -type:js, or any text…',
}));

export { configure };
