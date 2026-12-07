"use strict";
// Lookyloo eyes loading indicator for JavaScript. Same markup as the loader()
// Jinja macro (templates/macros/loader.html): keep both in sync.
// Doc: doc/ui/loader.md

// Returns the HTML of the loader. The label is escaped (set through textContent).
function lkLoader(label = 'Loading', size = 'md', showLabel = false) {
    const wrapper = document.createElement('span');
    wrapper.className = `lk-loader lk-loader-${['sm', 'md', 'lg'].includes(size) ? size : 'md'}`;
    wrapper.setAttribute('role', 'status');
    wrapper.innerHTML = `<svg class="lk-loader-eyes" viewBox="0 0 64 30" aria-hidden="true" focusable="false">
    <g class="lk-eye"><circle class="lk-eye-ring" cx="15" cy="15" r="11.5" pathLength="100"></circle><circle class="lk-eye-pupil" cx="17.5" cy="17.5" r="4.6"></circle></g>
    <g class="lk-eye"><circle class="lk-eye-ring" cx="49" cy="15" r="11.5" pathLength="100"></circle><circle class="lk-eye-pupil" cx="51.5" cy="17.5" r="4.6"></circle></g>
  </svg>`;
    const text = document.createElement('span');
    text.className = showLabel ? 'lk-loader-label' : 'visually-hidden';
    text.textContent = label;
    wrapper.appendChild(text);
    return wrapper.outerHTML;
}

// A section that loads: the eyes with their label, then the shape of what comes, at
// least 20 lines (a heading every few lines, widths that vary). Returns an element;
// remove it once the content is there. Styles: css/components/loader.css (.lk-skeleton).
function lkSkeleton(label = 'Loading', lines = 20) {
    const wrap = document.createElement('div');
    wrap.className = 'lk-skeleton';
    const eyes = document.createElement('template');
    eyes.innerHTML = lkLoader(label, 'md', true);
    wrap.appendChild(eyes.content);
    const bones = document.createElement('div');
    bones.className = 'lk-skeleton-lines';
    bones.setAttribute('aria-hidden', 'true');
    const widths = [55, 85, 70, 92, 64, 78, 48, 88, 72, 60];
    for (let index = 0; index < Math.max(20, lines); index += 1) {
        const bone = document.createElement('span');
        bone.className = index % 6 === 0 ? 'lk-skeleton-line is-heading' : 'lk-skeleton-line';
        bone.style.width = `${widths[index % widths.length]}%`;
        bones.appendChild(bone);
    }
    wrap.appendChild(bones);
    return wrap;
}
window.lkSkeleton = lkSkeleton;

// Forms with data-lk-loading="Label": on submit, the submit button shows the eyes and is disabled.
document.addEventListener('submit', event => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || !form.dataset.lkLoading) {
        return;
    }
    const button = event.submitter || form.querySelector('[type="submit"]');
    if (button) {
        button.dataset.lkOriginal = button.innerHTML;
        button.classList.add('lk-btn-loading');
        button.innerHTML = lkLoader(form.dataset.lkLoading, 'sm', true);
        // Disabled after the submission has been built, so the button value is still sent
        setTimeout(() => { button.disabled = true; }, 0);
    }
});

// Back button (page restored from the browser cache): give the buttons back their content
window.addEventListener('pageshow', event => {
    if (!event.persisted) {
        return;
    }
    document.querySelectorAll('.lk-btn-loading').forEach(button => {
        button.innerHTML = button.dataset.lkOriginal || button.innerHTML;
        button.classList.remove('lk-btn-loading');
        button.disabled = false;
    });
});
