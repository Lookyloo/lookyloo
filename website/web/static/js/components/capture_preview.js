"use strict";
// Capture preview: shown at the left of each capture in the capture lists
// (templates/macros/capture_row.html).
//
// The screenshot of the capture (its thumbnail), always blurred first: pages can
// show anything (porn, gore...). A click blurs it less (the layout and the colours,
// not the details of an image), another one blurs it strongly again: the clear
// screenshot is in the capture itself. When there is no screenshot, the identicon of
// the hostname rendered next to it takes its place, like the GitHub avatars.
// Doc: doc/ui/capture-list.md

(() => {
    const PEEK = 'Click to preview the screenshot (still slightly blurred)';
    const BLUR = 'Still slightly blurred on purpose: a captured page can be shocking. To see it in full, open the capture. Click here to blur it again.';

    document.addEventListener('click', (event) => {
        const button = event.target.closest?.('.lk-thumb');
        if (!button) return;
        const blurred = button.classList.toggle('is-blurred');
        button.classList.toggle('is-peek', !blurred);
        button.setAttribute('aria-pressed', String(!blurred));
        button.setAttribute('aria-label', blurred ? PEEK : BLUR);
        button.title = blurred ? PEEK : BLUR;
    });

    // No screenshot: the identicon instead (error does not bubble: capture phase)
    document.addEventListener('error', (event) => {
        const image = event.target;
        if (!(image instanceof HTMLImageElement) || !image.closest('.lk-thumb')) return;
        const button = image.closest('.lk-thumb');
        button.nextElementSibling?.removeAttribute('hidden');
        button.remove();
    }, true);
})();
