# Screenshot blurred at first (capture page)

A capture can show shocking content (gore, porn, scam pages...). On the
capture page (`tree/tree.html`), the screenshot is therefore **blurred at
first** when `enable_default_blur_screenshot` is `true` in
`config/generic.json` (passed to the page as `data-default-blur` on
`#screenshotBlur`); when it is `false`, the screenshot is shown clear (slider at
0 %) and can still be blurred with the controls below:

- the screenshot of the **Screenshot** panel (`#screenshot`, class `blur`,
  `blur(20px)`);
- the 64 px thumbnail on the landing node of the tree (`#screenshot_thumbnail`,
  drawn by `js/tree.js`, `blur(3px)`).

The analyst then reveals it as they want, with the controls above the image
(`#screenshotBlur`, `setupScreenshotBlur()` in `js/tree_modals.js`):

on one line, left to right:

- **Blur** slider (`#blurLevel`), from 0 to 100 % (100 % = 20 px), with the
  current value next to it (`#blurLevelValue`);
- **Spotlight** (`#spotlightScreenshot`, `aria-pressed`): a clear circle
  follows the mouse over the blurred screenshot (a clear copy of the image,
  `#screenshotSpot`, masked with a radial gradient at `--lk-spot-x/y`);
- **Unblur** / **Blur** (`#blurScreenshot`, `aria-pressed`): 0 or back to
  100 in one click.

The thumbnail of the tree follows the level (0 to 3 px). Nothing is
remembered: every new page load starts at 100 %. **Download** gives the
original file.

Same idea as the previews of the list of the captures (doc/ui/capture-list.md).
