"use strict";
function mispSelector() {
  let mispSelectorButtons = document.querySelectorAll('#mispSelector button');
  mispSelectorButtons.forEach((b) => {
    b.addEventListener('click', (e) => {
      e.currentTarget.parentNode.childNodes.forEach((s) => {
        if (s.nodeType !== 3) {
            // not text node
            s.classList.remove("active");
        }
      });
      document.getElementById(e.currentTarget.value).parentNode.childNodes.forEach((s) => {
        if (s.nodeType !== 3) {
          // not text node
          s.style.display = 'none';
        }
      });
      e.currentTarget.classList.add('active')
      document.getElementById(e.currentTarget.value).style.display = 'block';
    });
  });
};

//download the tree as png file
const downloadSvg = () => {
    const svg = document.querySelector('svg');
    const svgCopy = svg.cloneNode(true);
    const images = svgCopy.querySelectorAll('image');
    const promises = [];
    images.forEach((imageElement) => {
        const promise = new Promise((resolve, reject) => {
            const canvas = document.createElement('canvas');
            const ctx = canvas.getContext('2d');

            const image = new Image();
            image.onload = function() {
                canvas.width = image.width;
                canvas.height = image.height;
                ctx.drawImage(image, 0, 0);
                const dataURL = canvas.toDataURL("image/svg+xml");
                imageElement.setAttribute('href', dataURL);
                resolve();
            };
            image.onerror = function() {
                reject(new Error('Error'));
            };
            image.src = imageElement.getAttribute('href');
        });
        promises.push(promise);
    });

    Promise.all(promises).then(() => {
        let svgData = new XMLSerializer().serializeToString(svgCopy);
        let svgBlob = new Blob([svgData], { type: "image/svg+xml;charset=utf-8" });
        let url = URL.createObjectURL(svgBlob);
        let img = new Image();
        img.onload = function() {
            let canvas = document.createElement('canvas');
            canvas.width = svgCopy.width.baseVal.value;
            canvas.height = svgCopy.height.baseVal.value;
            let ctx = canvas.getContext('2d');
            ctx.fillStyle='white';
            ctx.fillRect(0,0,canvas.width,canvas.height)
            ctx.drawImage(img, 0, 0, canvas.width, canvas.height);

            let png = canvas.toDataURL('image/png');
            let a = document.createElement('a');
            a.download = 'tree.png';
            a.href = png;
            a.click();
            URL.revokeObjectURL(url);
        };
        img.src = url;
    }).catch((error) => {
        console.error('Error:', error);
    });
};

// Show a node of the tree ("Locate in tree" of the details of a node, of the
// panels...): scrolled into view, its card pulses for a few seconds
// (css/tree.css, .is-located). Nothing to show for a node in a folded branch.
function LocateNode(hostnode_uuid) {
    const node = document.getElementById(`node_${hostnode_uuid}`);
    if (!node) return;
    node.scrollIntoView({behavior: "smooth", block: "center", inline: "center"});
    node.classList.remove('is-located');
    // Restart the animation when the same node is located again
    void node.getBoundingClientRect();
    node.classList.add('is-located');
    clearTimeout(node.lkLocated);
    node.lkLocated = setTimeout(() => node.classList.remove('is-located'), 4000);
};

// "Locate in tree" of a URL opened in a tab of its own (js/generic.js): the capture page
// that holds the node shows it
if ('BroadcastChannel' in window) {
    new BroadcastChannel('lk-locate').addEventListener('message', (event) => {
        const uuid = event.data?.hostnode;
        if (typeof uuid !== 'string' || !document.getElementById(`node_${uuid}`)) return;
        window.focus();
        LocateNode(uuid);
    });
}

// Modals
document.addEventListener("DOMContentLoaded", () => {
    ["#hashlookupModal", "#modulesModal", "#historyModal", "#categoriesModal", "#statsModal",
     "#downloadModal", "#videoModal",
     "#identifiersModal", "#identifierDetailsModal",
     "#faviconsModal", "#faviconDetailsModal",
     "#faviconDetailsProbabilisticHashModal",
     "#captureHashesTypesModal", "#captureHashesTypesDetailsModal",
     "#cloudflareNSModal", "#cloudflareNSDetailsModal",
     "#bodyHashesModal", "#bodyHashDetailsModal",
     "#hostnamesModal", "#hostnameDetailsModal", "#hhhDetailsModal",
     "#urlsModal", "#urlDetailsModal", "#consoleMessagesModal",
     "#urlsInPageModal", "#storageStateModal", "#downloadsModal",
     "#ipsModal", "#ipDetailsModal", "#ollamaModal",
     "#mispPushModal", "#mispLookupModal"].forEach(modal => {
        // A modal can be absent (categorization, MISP, Ollama... disabled)
        document.querySelector(modal)?.addEventListener('show.bs.modal', function(e) {
          var curTarget = e.currentTarget;
          fetch(e.relatedTarget.dataset.remote)
            .then(response => response.text())
            .then(data => {
                curTarget.querySelector('.modal-body').innerHTML = data;
                renderTables();
                submitPandoraListener();
                mispSelector();
                document.getElementById("dlTreeAsSVG")?.addEventListener("click", downloadSvg);
            })
        });
    });

    // OnClicks
    document.getElementById("removeCapture")?.addEventListener("click", function (e) {
      e.preventDefault();
      if (confirm('Are you sure you want to remove the capture?')) {
        window.location = this.href;
      };
    }, false);

    document.getElementById("unbookmarkAllNodes")?.addEventListener("click", UnbookmarkAllNodes);

    document.getElementById("markAsKnown")?.addEventListener("click", function (e) {
      MarkAsKnown(treeUUID)
    });

    // Blur of the screenshot, blurred at first (tree/tree.html, doc/ui/screenshot-blur.md):
    // level in % shown next to it (100% = 20px), clear spot under the mouse, Unblur / Blur in one click.
    // The thumbnail of the landing node in the tree (js/tree.js) follows the level.
    setupScreenshotBlur();
});

function setupScreenshotBlur() {
  const shot = document.getElementById('screenshot');
  const level = document.getElementById('blurLevel');
  if (!shot || !level) return;
  const spotlight = document.getElementById('spotlightScreenshot');
  const frame = document.getElementById('screenshotFrame');
  const spot = document.getElementById('screenshotSpot');
  const toggle = document.getElementById('blurScreenshot');
  const output = document.getElementById('blurLevelValue');
  const MAX_PX = 20, THUMB_MAX_PX = 3;

  const apply = (percent) => {
    percent = Math.max(0, Math.min(100, Math.round(percent)));
    level.value = percent;
    if (output) output.textContent = `${percent}%`;
    shot.classList.remove('blur');
    shot.style.filter = percent ? `blur(${MAX_PX * percent / 100}px)` : 'none';
    spot.style.filter = 'none';
    const thumb = document.getElementById('screenshot_thumbnail');
    if (thumb) {
      thumb.classList.remove('blur');
      thumb.style.filter = percent ? `blur(${THUMB_MAX_PX * percent / 100}px)` : 'none';
    }
    if (toggle) {
      toggle.setAttribute('aria-pressed', percent ? 'true' : 'false');
      toggle.querySelector('span').textContent = percent ? 'Unblur' : 'Blur';
    }
    if (spotlight && !percent) setSpotlight(false);
  };
  const setSpotlight = (on) => {
    spotlight.setAttribute('aria-pressed', on ? 'true' : 'false');
    spotlight.classList.toggle('active', on);
    frame.classList.toggle('is-spotlight', on);
    if (!on) spot.hidden = true;
  };

  // Unblur (0 %) / Blur (100 %) in one click
  toggle?.addEventListener('click', () => apply(Number(level.value) ? 0 : 100));
  level.addEventListener('input', () => apply(level.value));

  // Clear copy of the screenshot over the blurred one, masked to a circle at the mouse
  spotlight?.addEventListener('click', () => {
    const on = spotlight.getAttribute('aria-pressed') !== 'true';
    if (on && Number(level.value) === 0) apply(100);
    setSpotlight(on);
  });
  frame?.addEventListener('pointermove', (e) => {
    if (!frame.classList.contains('is-spotlight')) return;
    const box = frame.getBoundingClientRect();
    frame.style.setProperty('--lk-spot-x', `${e.clientX - box.left + frame.scrollLeft}px`);
    frame.style.setProperty('--lk-spot-y', `${e.clientY - box.top + frame.scrollTop}px`);
    spot.hidden = false;
  });
  frame?.addEventListener('pointerleave', () => { spot.hidden = true; });

  // On load: blurred unless enable_default_blur_screenshot is false
  // (data-default-blur). A browser can restore the slider of the last visit
  // (reload, back): the image and the level must not disagree.
  apply(document.getElementById('screenshotBlur')?.dataset.defaultBlur === 'false' ? 0 : 100);
}
