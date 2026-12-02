"use strict";
// Favicons that are (almost) all white cannot be seen on a light page (and the
// black ones on a dark page): their pixels are read on a small canvas once the
// image is loaded, and the image gets .lk-favicon-light or .lk-favicon-dark,
// which puts a backdrop behind it (css/components/favicon.css).
// Images marked [data-lk-favicon] are checked on load and when they are added
// to the page (side panel, tables); window.lkFaviconContrast(img) checks one.
// Only data: URIs are read (the favicons are embedded by Lookyloo): no request,
// and the canvas is never tainted.
(() => {
    const SIZE = 32;
    const LIGHT = 0.85;    // luminance (0..1) above which a pixel is light
    const DARK = 0.15;     // ... below which it is dark
    const SHARE = 0.9;     // share of the visible pixels that must be light / dark

    const classify = (img) => {
        const canvas = document.createElement('canvas');
        canvas.width = SIZE;
        canvas.height = SIZE;
        const context = canvas.getContext('2d', { willReadFrequently: true });
        if (!context) return null;
        try {
            context.drawImage(img, 0, 0, SIZE, SIZE);
            const pixels = context.getImageData(0, 0, SIZE, SIZE).data;
            let visible = 0, light = 0, dark = 0;
            for (let i = 0; i < pixels.length; i += 4) {
                if (pixels[i + 3] < 64) continue;   // (almost) transparent
                visible++;
                const luminance = (0.2126 * pixels[i] + 0.7152 * pixels[i + 1] + 0.0722 * pixels[i + 2]) / 255;
                if (luminance >= LIGHT) light++;
                else if (luminance <= DARK) dark++;
            }
            if (!visible) return null;
            if (light / visible >= SHARE) return 'light';
            if (dark / visible >= SHARE) return 'dark';
        } catch (e) {
            return null;    // undecodable image
        }
        return null;
    };

    // The tone of an image from its data: URI, without showing it: for the tables
    // that render their cells themselves (js/capture_panels.js, TABLES.favicons)
    const tone = (src) => new Promise(resolve => {
        if (typeof src !== 'string' || !src.startsWith('data:image/')) return resolve(null);
        const img = new Image();
        img.onload = () => resolve(classify(img));
        img.onerror = () => resolve(null);
        img.src = src;
    });
    window.lkFaviconTone = tone;

    const check = (img) => {
        if (!(img instanceof HTMLImageElement) || img.dataset.lkFaviconChecked !== undefined) return;
        if (!img.src.startsWith('data:image/')) return;
        const run = () => {
            img.dataset.lkFaviconChecked = '';
            const kind = classify(img);
            if (kind) img.classList.add(`lk-favicon-${kind}`);
        };
        if (img.complete && img.naturalWidth) run();
        else img.addEventListener('load', run, { once: true });
    };
    window.lkFaviconContrast = check;

    const scan = (root) => {
        if (root instanceof HTMLImageElement) check(root);
        root.querySelectorAll?.('img[data-lk-favicon]').forEach(check);
    };
    const start = () => {
        scan(document);
        new MutationObserver(records => records.forEach(record => record.addedNodes.forEach(node => {
            if (node.nodeType === Node.ELEMENT_NODE) scan(node);
        }))).observe(document.body, { childList: true, subtree: true });
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
