# Whois

The whois of a hostname, an IP or an AS (route `whois`, module **UniversalWhois**:
a local [uwhoisd](https://github.com/Lookyloo/uwhoisd), `config/modules.json`) is
shown in a dialog, not downloaded as a file: `js/components/whois.js`
(`window.lkWhois.open(query, href)`, loaded by `layouts/main.html`), styles in
`css/components/whois.css`.

- The eyes of Lookyloo while the whois servers answer, then `<vt-whois>` of vitrine
  (vitrine 9081e68d7f or later, loaded the first time: `js/components/vitrine.js`
  then `vendor/vitrine/esm/vt-whois.js`), on its **Terminal** view (the answer as
  printed, line numbers, keys) by default; its **Details** view is a tab away
  (registrar, dates and what is left before expiry, statuses explained, name servers
  and DNSSEC, contacts, RIR objects, findings such as a very young or expiring
  domain). Copy, fullscreen in its header. Nothing more is queried: it reads the
  same text. A `<pre>` with the text if vitrine cannot be loaded.
- Closed by the cross, Escape or a click outside.
- Any link with `data-lk-whois="<value>"` opens it; Ctrl / ⌘ / Shift + click keeps
  the download of the text.

Where: the details of a node (Whois buttons of the IPs, the AS, the CNAMEs, *Whois
of the hostname*, see [node-panel.md](node-panel.md)) and Analysis › IP addresses
of the capture page (a Whois button next to *View all captures*, `whois` in the rows
of `tree_analysis`). Shown only when uwhoisd answers (`lookyloo.uwhois.available`).
