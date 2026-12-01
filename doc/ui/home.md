
## Santa hat on the logo

From December 1 to January 6 (`is_christmas()`, a template global of
`website/web/__init__.py`), a Santa hat sits over the first two "o" of the logo, in the
site header (`partials/header.html`) and on the home page (`home/home.html`).
`images/ui/santa-hat.svg` is the hat alone, drawn in the coordinates of the 706x316 logo
moved 70 px down (706x386): laid over the logo (`.lk-xmas-hat`, `css/components/site.css`),
as wide as it, 70/316 of its height above it. The logo is not changed, so the moving
pupils of the home page stay in place, and the hat keeps its colours in the dark theme
(the logo is inverted there, not the hat).
