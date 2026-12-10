// Shared by js/capture_panels.js (analysis panels) and js/node_panel.js (Cookies tab of a node).
// A long URL cut in the middle, for display (the full URL in the title and the copy
// button): scheme and host kept whole, then the start and the end of the rest (the
// end often says the most: /login.php, ?id=). A host too long is cut in its middle.
const SHORT_URL_MAX = 120, SHORT_URL_TAIL = 30;
export const shortUrl = (url) => {
    if (typeof url !== 'string' || url.length <= SHORT_URL_MAX) return url;
    const match = /^([a-z][a-z0-9+.-]*:\/\/)?([^/]*)(.*)$/i.exec(url);
    const head = match[1] || '', host = match[2], path = match[3];
    if (head.length + host.length > SHORT_URL_MAX - SHORT_URL_TAIL - 2) {
        const keep = SHORT_URL_MAX - head.length - 1;
        return `${head}${host.slice(0, keep - Math.floor(keep / 2))}…${host.slice(-Math.floor(keep / 2))}`;
    }
    const room = SHORT_URL_MAX - head.length - host.length - 1;
    return `${head}${host}${path.slice(0, room - SHORT_URL_TAIL)}…${path.slice(-SHORT_URL_TAIL)}`;
};
