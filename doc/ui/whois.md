# Whois

The whois of a hostname, an IP or an AS (route `whois`, module **UniversalWhois**:
a local [uwhoisd](https://github.com/Lookyloo/uwhoisd), `config/modules.json`) is
shown in a dialog, not downloaded as a file: `js/components/whois.js`
(`window.lkWhois.open(query, href)`, loaded by `layouts/main.html`), styles in
`css/components/whois.css`.

- The eyes of Lookyloo while the whois servers answer, then the text in a
  `<vt-code>` (search, wrap, copy, download `whois.<value>.txt`) when vitrine is on
  the page, in a `<pre>` otherwise.
- Closed by the cross, Escape or a click outside.
- Any link with `data-lk-whois="<value>"` opens it; Ctrl / ⌘ / Shift + click keeps
  the download of the text.

Where: the details of a node (Whois buttons of the IPs, the AS, the CNAMEs, *Whois
of the hostname*, see [node-panel.md](node-panel.md)) and Analysis › IP addresses
of the capture page (a Whois button next to *View all captures*, `whois` in the rows
of `tree_analysis`). Shown only when uwhoisd answers (`lookyloo.uwhois.available`).
