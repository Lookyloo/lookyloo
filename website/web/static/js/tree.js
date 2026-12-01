"use strict";
// From : https://bl.ocks.org/d3noob/43a860bc0024792f8803bba8ca0d5ecd

// Set the dimensions and margins of the diagram
let margin = {
    top: document.getElementById('menu_horizontal_content').clientHeight + 30,
    right: 200,
    bottom: 10,
    left: 90
};

let menuHeight = document.getElementById('menu_vertical').clientHeight + 60;
let min_height = menuHeight * 2;

// The capture bar (#menu_vertical) is as wide as the page, the menus are in it
let min_width = document.getElementById('menu_vertical').clientWidth;

let node_width = 10;
let node_height = 55;
let center_node = null;

// Keys selected in the legend filter (tree/legend.html): the nodes having at
// least one of them are highlighted, the others dimmed.
const active_filters = new Set();
// Several icons chosen: the nodes with any of them ('or') or with all of them ('and')
let legend_mode = 'or';

document.getElementById('tree_svg').style.width = min_width;
document.getElementById('tree_svg').style.height = min_height;

let main_svg = d3.select("#tree_svg").append("svg")
            .attr("width", min_width + margin.right + margin.left)
            .attr("height", min_height + margin.top + margin.bottom)

// Zoom of the tree (buttons of #tree-zoom, Ctrl + wheel): the SVG is drawn at its
// size times tree_zoom, its viewBox keeps the coordinates of the layout (svg_size).
// Limits: below, the cards are unreadable; above, a card no longer fits the window
const ZOOM_MIN = 0.25;
const ZOOM_MAX = 2;
let tree_zoom = 1;
let svg_size = {width: min_width + margin.right + margin.left, height: min_height + margin.top + margin.bottom};

function applyZoom() {
    main_svg.attr('viewBox', `0 0 ${svg_size.width} ${svg_size.height}`)
            .attr('width', svg_size.width * tree_zoom)
            .attr('height', svg_size.height * tree_zoom);
    updateColumns();
}

// Zoom, keeping the point under the pointer (or the centre of the window) in place
function setZoom(zoom, client_x=null, client_y=null) {
    zoom = Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, Math.round(zoom * 100) / 100));
    if (zoom === tree_zoom) return;
    const rect = main_svg.node().getBoundingClientRect();
    const cx = client_x ?? window.innerWidth / 2;
    const cy = client_y ?? window.innerHeight / 2;
    const point_x = (cx - rect.left) / tree_zoom;
    const point_y = (cy - rect.top) / tree_zoom;
    const old_zoom = tree_zoom;
    tree_zoom = zoom;
    applyZoom();
    window.scrollTo({left: window.scrollX + point_x * (zoom - old_zoom), top: window.scrollY + point_y * (zoom - old_zoom), behavior: 'instant'});
    updateZoomButtons();
}

// Bring a node to the middle of the window, under the capture bar (after a
// drag or a zoom that went far). As far as the free room around the tree
// (css/tree.css, half the window) allows.
// rendered: the node of the URL rendered in the browser (center_node, the
// Center button); the first node of the tree (the root) when it is unknown or
// hidden in a collapsed branch.
// smooth: a short glide to the node (the Center button, the opening of the page);
// instant when the user prefers reduced motion
function centerOnRoot(align='middle', smooth=true, rendered=false) {
    let root_node = rendered && center_node ? document.getElementById(`node_${center_node}`) : null;
    // The first node of the tree: the one without parent (not the first <g> of
    // the SVG, whose order changes when nodes are expanded / collapsed)
    if (!root_node) root_node = node_container.selectAll('g.node').filter(d => !d.parent).node();
    if (!root_node) return;
    scrollToNode(root_node, align, smooth);
}

// Scroll the page so that a node is in view: in the middle of the space left of
// the side panel, under the capture bar ('left': near the left edge)
function scrollToNode(node, align='middle', smooth=true) {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) smooth = false;
    // The card of the node, not its group: Firefox gives the <g> a box that also
    // covers its hidden parts, and the view went far from the node
    const card = node.querySelector('.node_data > rect') || node;
    const box = card.getBoundingClientRect();
    const top = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--lk-capture-top-height')) || 0;
    // Room taken by the side panel at the right (js/side_panel.js): centred in what is left
    const panel = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--lk-side-panel-space')) || 0;
    // Phone: the panel is a sheet at the bottom, the node is centred in the room above it
    const bottom = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--lk-side-panel-bottom')) || 0;
    window.scrollTo({
        left: align === 'left' ? window.scrollX + box.left - 40
                               : window.scrollX + box.left + box.width / 2 - (window.innerWidth - panel) / 2,
        // Phone, opening of the page ('left'): the node right under the controls of the tree,
        // not in the middle of the screen (the space above it was empty)
        top: align === 'left' && window.matchMedia('(max-width: 767.98px)').matches
            ? window.scrollY + box.top - top - 52
            : window.scrollY + box.top + box.height / 2 - (top + window.innerHeight - bottom) / 2,
        behavior: smooth ? 'smooth' : 'instant'});
}

// The node whose details are shown in the side panel (js/side_panel.js): outlined
// in the tree (css/tree.css, .is-selected) and scrolled into view
let selected_node = null;
function selectNode(hostnode_uuid) {
    clearNodeSelection();
    selected_node = hostnode_uuid;
    const node = document.getElementById(`node_${hostnode_uuid}`);
    if (!node) return;   // in a collapsed branch
    node.classList.add('is-selected');
    // After the panel has taken its room
    requestAnimationFrame(() => scrollToNode(node));
}
function clearNodeSelection() {
    selected_node = null;
    document.querySelectorAll('g.node.is-selected').forEach(n => n.classList.remove('is-selected'));
}
// openNode: the details of a node in the side panel (js/node_panel.js, other nodes of a cookie)
window.lkTree = { selectNode, clearNodeSelection, openNode: open_hostnode_popup };

// Show the zoom, and disable - / + at the limits
function updateZoomButtons() {
    const reset = document.getElementById('tree-zoom-reset');
    if (reset) reset.textContent = `${Math.round(tree_zoom * 100)} %`;
    const zoom_out = document.getElementById('tree-zoom-out');
    if (zoom_out) zoom_out.disabled = tree_zoom <= ZOOM_MIN;
    const zoom_in = document.getElementById('tree-zoom-in');
    if (zoom_in) zoom_in.disabled = tree_zoom >= ZOOM_MAX;
}

function setupZoom() {
    document.getElementById('tree-zoom-in')?.addEventListener('click', () => setZoom(tree_zoom * 1.2));
    document.getElementById('tree-zoom-out')?.addEventListener('click', () => setZoom(tree_zoom / 1.2));
    document.getElementById('tree-zoom-reset')?.addEventListener('click', () => setZoom(1));
    document.getElementById('tree-center')?.addEventListener('click', () => centerOnRoot('middle', true, true));
    // Ctrl + wheel over the tree: zoom the tree, not the page
    document.getElementById('tree_svg').addEventListener('wheel', (event) => {
        if (!event.ctrlKey) return;
        // Not over the side panel, the legend or the controls: only over the tree
        if (event.target.closest('#lk-side-panel, #legend, #tree-zoom')) return;
        event.preventDefault();
        setZoom(tree_zoom * Math.exp(-event.deltaY * 0.0015), event.clientX, event.clientY);
    }, {passive: false});
}
setupZoom();

// dummy container for tooltip
d3.select('body')
    .append('div')
    .attr('id', 'tooltip')
    .attr('class', 'tooltip')
    .attr('style', 'position: absolute; opacity: 0;');

// Define SVGs
let defs = main_svg.append("defs");

// Add background pattern
let pattern = defs.append('pattern')
    .attr('id', 'backstripes')
    .attr('x', margin.left)
    .attr("width", node_width * 2)
    .attr("height", min_height)
    .attr('patternUnits', "userSpaceOnUse" )

pattern.append('rect')
    .attr('width', node_width)
    .attr('height', min_height)
    .attr("fill", "#EEEEEE");

// Background of the tree (#tree-background buttons): columns (default, one
// stripe per depth), dots or plain. All drawn by CSS on the body, so the whole
// page has them, not only the tree. Remembered in localStorage.
const BACKGROUNDS = {columns: 'none', dots: 'none', plain: 'none'};
const BACKGROUND_KEY = 'lk-tree-background';
let tree_background = 'columns';
// Width of one depth of the tree (layout coordinates), for the columns
let column_width = node_width;

// Columns on the body: aligned on the depths of the tree, at the current zoom
function updateColumns() {
    const svg = main_svg.node();
    const left = svg.getBoundingClientRect().left + window.scrollX + margin.left * tree_zoom;
    const style = document.body.style;
    style.setProperty('--lk-tree-column-width', `${column_width * tree_zoom}px`);
    style.setProperty('--lk-tree-column-left', `${left}px`);
}
window.addEventListener('resize', updateColumns);
try {
    const stored = localStorage.getItem(BACKGROUND_KEY);
    if (stored in BACKGROUNDS) tree_background = stored;
} catch (e) { /* storage unavailable: default */ }

function setBackground(name) {
    if (!(name in BACKGROUNDS)) return;
    tree_background = name;
    main_svg.select('#tree-background-rect').style('fill', BACKGROUNDS[name]);
    // On the body: its background fills the whole page, however far it scrolls
    document.body.classList.toggle('lk-bg-dots', name === 'dots');
    document.body.classList.toggle('lk-bg-columns', name === 'columns');
    if (name === 'columns') updateColumns();
    document.querySelectorAll('#tree-background [data-background]').forEach(button => {
        button.setAttribute('aria-pressed', button.dataset.background === name ? 'true' : 'false');
        button.classList.toggle('active', button.dataset.background === name);
    });
    try {
        localStorage.setItem(BACKGROUND_KEY, name);
    } catch (e) { /* not remembered */ }
}

document.querySelectorAll('#tree-background [data-background]').forEach(button => {
    button.addEventListener('click', () => setBackground(button.dataset.background));
});

// append the svg object to the body of the page
// appends a 'group' element to 'svg'
// moves the 'group' element to the top left margin
let node_container = main_svg.append("g")
                             .attr("transform", `translate(${margin.left}, ${margin.top})`);

// declares a tree layout
let tree = d3.tree();
// The first node drawn (the first page, or the node of a view from a node)
let tree_root = null;
// Search in the tree and selected nodes (setupTreeSearch, setupSelection, at the end):
// declared here, the tree is drawn before the end of the module is run
let search_matches = [];
let search_index = -1;
const selected_nodes = new Set();

// Constants of the nodes (drawNode, below): defined before the tree is drawn
const NODE_PAD = 12;         // inner margin of a card
const NODE_LEAD = 34;        // the round host mark at the start of a card, before the hostname
const NODE_ICON = 16;        // icons of the content
const CARD_HEIGHT = node_height + 5;
const THUMBNAIL_SIZE = 64;
// Bootstrap Icons sprite of bootstrap-flask, as used by render_icon() in the page
const ICON_SPRITE = (() => {
    const use = document.querySelector('svg.bi use');
    return (use?.getAttribute('href') || use?.getAttribute('xlink:href') || '/bootstrap/static/icons/bootstrap-icons.svg#').split('#')[0];
})();

// Kinds of content: data key of the node -> icon and explanation (the same keys as
// the legend, tree/legend.html, and as nodeHas())
const NODE_ICONS = new Map([
    ['js', {path: "/static/images/ui/javascript.png", tooltip: "URL(s) loading Javascript"}],
    ['exe', {path: "/static/images/ui/exe.png", tooltip: "URL(s) loading executables"}],
    ['css', {path: "/static/images/ui/css.png", tooltip: "URL(s) loading CSS"}],
    ['font', {path: "/static/images/ui/font.png", tooltip: "URL(s) loading fonts"}],
    ['html', {path: "/static/images/ui/html.png", tooltip: "URL(s) loading HTML"}],
    ['json', {path: "/static/images/ui/json.png", tooltip: "URL(s) loading Json"}],
    ['iframe', {path: "/static/images/ui/ifr.png", tooltip: "URL(s) loaded from an Iframe"}],
    ['image', {path: "/static/images/ui/img.png", tooltip: "URL(s) loading images"}],
    ['unknown_mimetype', {path: "/static/images/ui/wtf.png", tooltip: "URL(s) loading contents of an unknown type"}],
    ['video', {path: "/static/images/ui/video.png", tooltip: "URL(s) loading videos"}],
    ['request_cookie', {path: "/static/images/ui/cookie_read.png", tooltip: "cookie(s) sent to the server in the request"}],
    ['response_cookie', {path: "/static/images/ui/cookie_received.png", tooltip: "cookie(s) received in the response"}],
    ['redirect', {path: "/static/images/ui/redirect.png", tooltip: "redirect(s)"}],
    ['redirect_to_nothing', {path: "/static/images/ui/cookie_in_url.png", tooltip: "redirect(s) to URL(s) missing in the capture"}],
    ['empty', {path: "/static/images/ui/empty.svg", tooltip: "URL(s) returning no content"}],
    ['downloaded_filename', {path: "/static/images/ui/download.png", tooltip: "contains a downloaded file."}],
    ['websocket_session', {path: "/static/images/ui/websocket.svg", tooltip: "contains a websocket session."}],
    ['posted_data', {path: "/static/images/ui/send-arrow-up.svg", tooltip: "POSTs content."}]
]);

// Kinds of content that are signals (drawn as signals, not as plain content chips)
const NODE_SIGNAL_KEYS = {
    exe: {icon: 'filetype-exe', word: 'EXE', kind: 'is-danger'},
    downloaded_filename: {icon: 'file-earmark-arrow-down', word: 'Download', kind: 'is-danger'},
    posted_data: {icon: 'send', word: 'POST', kind: 'is-warning'},
    unknown_mimetype: {icon: 'question-circle', word: 'Unknown', kind: 'is-warning'},
    redirect_to_nothing: {icon: 'signpost-split', word: 'Lost redirect', kind: 'is-warning'},
    websocket_session: {icon: 'broadcast', word: 'WebSocket', kind: 'is-info'},
};
// Value of a data key of a node: present or not, and a count when it is one
function nodeValue(d, key) {
    const value = d.data[key];
    if (value instanceof Array) return {has: value.length > 0, count: value.length};
    if (typeof value === 'number') return {has: value > 0, count: value};
    return {has: Boolean(value), count: 0};
}

// ---- Tooltip of the tree (the page has no other one) ----
const tree_tooltip = document.createElement('div');
tree_tooltip.className = 'lk-tree-tooltip';
tree_tooltip.setAttribute('role', 'tooltip');
tree_tooltip.hidden = true;
document.body.append(tree_tooltip);

try {
  const treeDumpURL = document.getElementById('tree_js').dataset.remote;
  const response = await fetch(treeDumpURL);
  if (!response.ok) {
    throw new Error(`Response status: ${response.status}`);
  }

  const treeData = await response.json();

  // View from a node (/tree/<capture>/node/<node>): the tree starts at this node,
  // the path from the first page to it is in the crumbs (setupViewCrumbs)
  const view_uuid = document.getElementById('tree_js').dataset.view;
  const view_path = view_uuid ? (findPath(treeData, view_uuid) || []) : [];

  // Assigns parent, children, height, depth
  let root = d3.hierarchy(view_path.length ? view_path[view_path.length - 1] : treeData);
  root.x0 = min_height / 2;
  root.y0 = 0;
  tree_root = root;

  update(root);
  setupLegendFilter(root);
  setupViewCrumbs(view_path);
  setupDepth();
  setupTreeSearch();
  setupSelection();
  // Phone: the first 2 levels at first (a small screen shows little of a big tree);
  // not when the page asks for a node (Locate in tree, /tree/<capture>/<node>):
  // All in the Display menu shows everything
  if (window.matchMedia('(max-width: 767.98px)').matches && document.getElementById('tree_js').dataset.urlnode == null) {
    setDepth(2);
  }
  document.getElementById("tree-loading").style.display = "none";

  if (document.getElementById('tree_js').dataset.urlnode != null){
    history.scrollRestoration = "manual";
    LocateNode(document.getElementById('tree_js').dataset.urlnode);
    window.lkSidePanel?.restore();
  } else {
    // Open on the first node, near the left edge, the tree going right (it used
    // to scroll smoothly to the node of the rendered page, at the bottom)
    history.scrollRestoration = "manual";
    // Once the layout is settled: the SVG still shrinks right after the first
    // draw, and the node ended up under the left edge
    // In a tab opened in the background ("open in a new tab"), nothing can be
    // placed while it is hidden (the page stayed at the top left): once it is shown
    const place = (smooth) => requestAnimationFrame(() => requestAnimationFrame(() => {
      centerOnRoot('left', smooth);
      // The tabs of the side panel kept in the URL (#panels=..., js/side_panel.js), once
      // the tree is drawn and placed: the node of a node tab is then selected (scrolled to)
      window.lkSidePanel?.restore();
    }));
    if (document.visibilityState === 'visible') {
      place(true);
    } else {
      document.addEventListener('visibilitychange', function shown() {
        if (document.visibilityState !== 'visible') return;
        document.removeEventListener('visibilitychange', shown);
        place(false);
      });
    }
  }

  if (parent_uuid != null && view_path.length <= 1) {

      let parent_box_y = root.y - 70;
      let parent_box_x = root.x - 150;

      // Card and arrow themed in css/tree.css (.lk-tree-parent)
      let parent_rect = node_container.append('rect')
        .attr('class', 'lk-tree-parent')
        .attr("rx", 8)
        .attr("ry", 8)
        .attr("transform", `translate(${parent_box_y}, ${parent_box_x})`)

      let text = node_container
          .data([
              {
                  "line1": 'This capture was triggered',
                  "line2": 'from a previous capture.',
                  "line3": 'See the parent',
                  "parent_uuid": parent_uuid
              }
          ])
          .append('text')
          .attr('class', 'lk-tree-parent-text')
          .attr("dy", 0)
          .attr("transform", `translate(${parent_box_y + 3}, ${parent_box_x + 15})`);

      text
          .append('tspan')
          .text(d => d.line1);

      text
          .append('tspan')
          .attr("x", 8)
          .attr("dy", 18)
          .text(d => d.line2);

      text
          .append('tspan')
          .attr("x", 30)
          .attr("dy", 20)
          .text(d => d.line3)
          .attr('class', 'lk-tree-parent-link')
          .on('click', (event, d) => { openTreeInNewTab(d.parent_uuid) } );

      parent_rect
          .attr('width', text.node().getBBox().width + 6)
          .attr('height', text.node().getBBox().height + 10)

      let line_arrow = node_container
                         .append('g');
                         //.attr("transform", `translate(${root.y}, ${root.x})`);

      let line = d3.line()
                      // Other options: http://bl.ocks.org/d3indepth/raw/b6d4845973089bc1012dec1674d3aff8/
                      //.curve(d3.curveCardinal)
                      .curve(d3.curveBundle)
                      .x(point => point.lx)
                      .y(point => point.ly);

      let line_tip = d3.symbol()
                      .type(d3.symbolTriangle)
                      .size(200);

      line_arrow
          .append("path")
          .attr('class', 'lk-tree-parent-arrow is-line')
          .data([{
              source: {x: 0, y: parent_box_x + parent_rect.node().getBBox().height},
              target: {x: 50, y: parent_box_x + parent_rect.node().getBBox().height + 42}
          }])
          .attr("d", d => line(
              [{lx: d.source.x, ly: d.source.y},
               {lx: d.target.x, ly: d.source.y},
               {lx: d.target.x, ly: d.target.y}
              ])
          );

      line_arrow
          .append("path")
          .attr("d", line_tip)
          .attr('class', 'lk-tree-parent-arrow')
          .attr("transform", `translate(50, ${parent_box_x + parent_rect.node().getBBox().height + 48}) rotate(60)`);
  };
} catch (error) {
  console.error(error.message);
  document.getElementById("tree-loading").style.display = "none";
}


// ****************** Legend & icon filter (tree/legend.html) ******************

// Does the node have this icon? Same test as icon_list(): true, a non-empty
// string, a number > 0 or a non-empty list.
function nodeHas(d, key) {
    const value = d.data[key];
    if (value instanceof Array) return value.length > 0;
    if (typeof value === 'number') return value > 0;
    return Boolean(value);
}

function legendMatch(d) {
    const keys = [...active_filters];
    return legend_mode === 'and' ? keys.every(key => nodeHas(d, key)) : keys.some(key => nodeHas(d, key));
}
function applyLegendFilter() {
    const filtering = active_filters.size > 0;
    let matches = 0;
    // The or / and choice only when there is something to combine
    const mode = document.getElementById('legend-mode');
    if (mode) mode.hidden = active_filters.size < 2;
    node_container.selectAll('g.node').each(function(d) {
        const match = filtering && legendMatch(d);
        if (match) matches++;
        d3.select(this)
          .classed('is-filter-match', match)
          .classed('is-filter-dimmed', filtering && !match);
    });
    const active = document.getElementById('legend-active');
    if (active) {
        active.hidden = !filtering;
        active.textContent = filtering ? `${matches} node${matches === 1 ? '' : 's'}` : '';
    }
    const clear = document.getElementById('legend-clear');
    if (clear) clear.hidden = !filtering;
    const select = document.getElementById('legend-select');
    if (select) select.hidden = !filtering;
}

function setupLegendFilter(root) {
    const present = document.getElementById('legend-present');
    if (!present) return;
    const absent = document.getElementById('legend-absent');
    const nodes = root.descendants();
    let absent_count = 0;
    present.querySelectorAll('.lk-legend-item').forEach(button => {
        const key = button.dataset.key;
        const count = nodes.filter(d => nodeHas(d, key)).length;
        button.querySelector('.lk-legend-count').textContent = count;
        button.closest('li').dataset.count = count;
        if (count === 0) {
            // Icons that are not in this capture: in the collapsed "Not in this capture"
            button.disabled = true;
            absent.appendChild(button.closest('li'));
            absent_count++;
            return;
        }
        button.title = `${button.title}: ${count} of ${nodes.length} nodes`;
        button.addEventListener('click', () => {
            if (active_filters.has(key)) active_filters.delete(key);
            else active_filters.add(key);
            button.setAttribute('aria-pressed', active_filters.has(key) ? 'true' : 'false');
            applyLegendFilter();
        });
    });
    // Most frequent first
    [...present.children]
        .sort((a, b) => b.dataset.count - a.dataset.count)
        .forEach(li => present.appendChild(li));
    document.getElementById('legend-absent-count').textContent = absent_count;
    document.getElementById('legend-absent-panel').hidden = absent_count === 0;
    // Every node of the filter, folded ones included, added to the selection
    document.getElementById('legend-select')?.addEventListener('click', () => {
        const matches = everyNode().filter(d => legendMatch(d));
        reveal(matches);
        matches.forEach(d => selected_nodes.add(d.data.uuid));
        applyMarks();
    });
    document.querySelectorAll('#legend-mode [data-mode]').forEach(button => {
        button.addEventListener('click', () => {
            legend_mode = button.dataset.mode;
            document.querySelectorAll('#legend-mode [data-mode]').forEach(other => {
                other.setAttribute('aria-pressed', other === button ? 'true' : 'false');
            });
            applyLegendFilter();
        });
    });
    document.getElementById('legend-clear').addEventListener('click', () => {
        active_filters.clear();
        present.querySelectorAll('.lk-legend-item').forEach(b => b.setAttribute('aria-pressed', 'false'));
        applyLegendFilter();
    });
    // The tree is drawn: the legend appears, open (css/tree.css, .is-ready)
    const legend = document.getElementById('legend');
    // Folded on a phone: open, it would hide the tree
    legend.open = !window.matchMedia('(max-width: 767.98px)').matches;
    requestAnimationFrame(() => legend.classList.add('is-ready'));
}

function open_hostnode_popup(hostnode_uuid, name=null) {
    // /tree is kept, with the seed of the capture (if present); the same URL as
    // the one restored by js/side_panel.js (hostPageURL)
    const seed = new URLSearchParams(document.location.search).get('seed');
    const url = `/tree/${treeUUID}/host/${hostnode_uuid}${seed ? `?seed=${encodeURIComponent(seed)}` : ''}`;
    // In a tab of the side panel (js/side_panel.js); the ⇱ button of the tab
    // opens it in its own window
    if (window.lkSidePanel) {
        window.lkSidePanel.openPage(url, name ? `Node: ${name}` : 'Node', 'hostnode', hostnode_uuid);
        return;
    }
    let win = window.open(url, '_blank', 'width=1024,height=768,left=200,top=100');
    if (win == null) {
        alert("The browser didn't allow Lookyloo to open a pop-up. There should be an icon on the right of your URL bar to allow it.");
        return;
    }
    win.focus();
}

// ****************** Nodes of the tree ******************
// Each host node is a card (css/tree.css, .lk-node-card): the hostname (and its
// punycode), the number of URLs, one icon per kind of content (with a count),
// badges for what needs attention (unencrypted, known malicious / known content
// only / empty), a bookmark button, the button that folds its children, and the
// thumbnail of the screenshot on the node of the final page. A click or Enter on
// the card opens its details (open_hostnode_popup). Doc: doc/ui/tree.md, "Nodes"


function moveTooltip(event) {
    const room = 12;
    const box = tree_tooltip.getBoundingClientRect();
    tree_tooltip.style.left = `${Math.min(event.clientX + room, window.innerWidth - box.width - room)}px`;
    tree_tooltip.style.top = `${Math.min(event.clientY + room, window.innerHeight - box.height - room)}px`;
}
function hideTooltip() { tree_tooltip.hidden = true; }
// text: a string, or a function of the data of the node
function withTooltip(selection, text) {
    return selection
        .on('mouseover.tooltip', (event, d) => {
            tree_tooltip.textContent = typeof text === 'function' ? text(d) : text;
            tree_tooltip.hidden = false;
            moveTooltip(event);
        })
        .on('mousemove.tooltip', moveTooltip)
        .on('mouseout.tooltip', hideTooltip);
}

// A Bootstrap icon in the SVG of the tree (sprite of render_icon)
function appendIcon(parent, name, size, x, y) {
    const icon = parent.append('svg')
        .attr('class', 'lk-node-bi')
        .attr('x', x).attr('y', y)
        .attr('width', size).attr('height', size)
        .attr('viewBox', '0 0 16 16')
        .attr('aria-hidden', 'true');
    icon.append('use').attr('href', `${ICON_SPRITE}#${name}`);
    return icon;
}

// ---- Bookmarks: highlighted cards (css/tree.css, .is-bookmarked) ----
function setBookmark(hostnode_uuid, bookmarked) {
    const node = document.getElementById(`node_${hostnode_uuid}`);
    if (!node) return;
    node.classList.toggle('is-bookmarked', bookmarked);
    const button = d3.select(node).select('.lk-node-bookmark');
    button.attr('aria-pressed', bookmarked ? 'true' : 'false')
          .attr('aria-label', bookmarked ? 'Remove the bookmark' : 'Bookmark this node');
    button.select('use').attr('href', `${ICON_SPRITE}#${bookmarked ? 'flag-fill' : 'flag'}`);
    if (bookmarked) node.scrollIntoView({behavior: "smooth", block: "center", inline: "nearest"});
}
function NodeHighlight(hostnode_uuid) { setBookmark(hostnode_uuid, true); }
function UnbookmarkHostNode(hostnode_uuid) { setBookmark(hostnode_uuid, false); }
function UnbookmarkAllNodes() {
    document.querySelectorAll('g.node.is-bookmarked').forEach(node => setBookmark(node.id.replace('node_', ''), false));
}

function MarkAsKnown(capture_uuid, hostnode_uuid=null, urlnode_uuid=null) {
  let data = {};
  if (hostnode_uuid != null) { data['hostnode_uuid'] = hostnode_uuid; };
  if (urlnode_uuid != null) { data['urlnode_uuid'] = urlnode_uuid; };
  $.post(`/tree/${capture_uuid}/mark_as_legitimate`, data);
};

// Name shown on the card: the Unicode name, the end of a very long one
function nodeLabel(d) {
    if (d.data.idna) return d.data.idna;
    return d.data.name.length > 50 ? `…${d.data.name.substring(d.data.name.length - 50)}` : d.data.name;
}

// ---- Chips of a card: signals and kinds of content ----
// The signals of a node, the most serious first. The IDs of the former badges are kept
// (#malicious_image, #insecure_image, #known_image, #icons_<key>)
function nodeSignals(d) {
    const out = [];
    if (d.data.malicious) out.push({id: 'malicious_image', icon: 'radioactive', word: 'Malicious', kind: 'is-danger',
                                    tooltip: 'This node contains known malicious content'});
    Object.entries(NODE_SIGNAL_KEYS).forEach(([key, signal]) => {
        const {has, count} = nodeValue(d, key);
        if (has) out.push({...signal, id: `icons_${key}`, count, tooltip: count ? `${count} ${NODE_ICONS.get(key).tooltip}` : NODE_ICONS.get(key).tooltip});
    });
    if (d.data.http_content) out.push({id: 'insecure_image', icon: 'unlock-fill', word: 'HTTP', kind: 'is-warning',
                                       tooltip: 'This node contains insecure (HTTP) requests'});
    if (!d.data.malicious && d.data.legitimate) out.push({id: 'known_image', icon: 'patch-check-fill', word: 'Known', kind: 'is-success',
                                                         tooltip: 'This node has only known content'});
    const rank = {'is-danger': 0, 'is-warning': 1, 'is-info': 2, 'is-success': 3};
    return out.sort((a, b) => rank[a.kind] - rank[b.kind]);
}
// A chip at (x, y): an icon (a Bootstrap icon or an image), a word, a count; returns its width
function drawChip(parent, x, y, {id, icon, image, word, count, kind, tooltip}) {
    const chip = parent.append('g')
        .attr('class', `lk-node-icon${kind ? ` is-signal ${kind}` : ''}`)
        .attr('id', id)
        .attr('transform', `translate(${x}, ${y})`);
    const box = chip.append('rect').attr('height', 18).attr('rx', 9);
    if (icon) appendIcon(chip, icon, 12, 5, 3);
    else chip.append('image').attr('x', 3).attr('y', 2).attr('width', 14).attr('height', 14).attr('href', image);
    let text_x = icon ? 21 : 20;
    if (word) {
        const text = chip.append('text').attr('class', 'lk-node-icon-word').attr('x', text_x).attr('y', 13).text(word);
        text_x += text.node().getBBox().width + 3;
    }
    if (count > 0) {
        const text = chip.append('text').attr('class', 'lk-node-icon-count').attr('x', text_x).attr('y', 13).text(count);
        text_x += text.node().getBBox().width + 3;
    }
    const width = Math.max(20, text_x + 4);
    box.attr('width', width);
    withTooltip(chip, tooltip);
    return width;
}

// ---- Favicon of the final page in large (same dialog as the pivot pages,
// .lk-zoom-dialog, css/components/pivot.css), with buttons to the side panel ----
function showFavicon(src, tone) {
    const dialog = document.createElement('dialog');
    dialog.className = 'lk-zoom-dialog lk-favicon-dialog';
    dialog.setAttribute('aria-label', 'Favicon of the page');
    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'btn-close';
    close.setAttribute('aria-label', 'Close');
    close.addEventListener('click', () => dialog.close());
    const title = document.createElement('h2');
    title.className = 'lk-favicon-dialog-title';
    title.textContent = 'Favicon of the page';
    const image = document.createElement('img');
    image.src = src;
    image.alt = 'Favicon of the page, in large';
    if (tone) image.classList.add(`lk-favicon-${tone}`);
    const actions = document.createElement('div');
    actions.className = 'lk-favicon-dialog-actions';
    // A button that closes the dialog, then opens a panel on the right
    const action = (icon, label, title_text, run) => {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-sm btn-outline-primary';
        button.title = title_text;
        const use = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        use.setAttribute('class', 'bi');
        use.setAttribute('width', '14'); use.setAttribute('height', '14');
        use.setAttribute('fill', 'currentColor');
        use.setAttribute('aria-hidden', 'true');
        const ref = document.createElementNS('http://www.w3.org/2000/svg', 'use');
        ref.setAttribute('href', `${ICON_SPRITE}#${icon}`);
        use.appendChild(ref);
        const text = document.createElement('span');
        text.textContent = label;
        button.append(use, text);
        button.addEventListener('click', () => { dialog.close(); run(); });
        actions.appendChild(button);
    };
    if (favicon_detail_url && window.lkSidePanel) {
        action('collection', 'Other captures with it', 'The other captures with this favicon, in the side panel',
               () => window.lkSidePanel.openRemote('faviconDetailsModal', favicon_detail_url, 'Favicon: other captures'));
    }
    action('star', 'All the favicons of the page', 'The favicons found on the page, in the side panel',
           () => document.querySelector('a.dropdown-item[data-bs-target="#faviconsModal"]')?.click());
    const download = document.createElement('a');
    download.className = 'btn btn-sm btn-outline-secondary';
    download.href = src;
    download.download = `${treeUUID}_favicon`;
    download.title = 'Download the favicon';
    download.textContent = 'Download';
    actions.appendChild(download);
    dialog.append(close, title, image, actions);
    // A click on the backdrop closes it, not a click inside
    dialog.addEventListener('click', (event) => { if (event.target === dialog) dialog.close(); });
    dialog.addEventListener('close', () => dialog.remove());
    document.body.appendChild(dialog);
    dialog.showModal();
}

// ---- The tree as a PNG (Download > Tree as an image): the SVG is copied with the
// styles the page gives it (classes, theme tokens), its icons (sprite) and images
// inlined, drawn on a canvas, downloaded. What is shown: the folded branches stay folded.
const EXPORT_STYLES = ['fill', 'fill-opacity', 'stroke', 'stroke-width', 'stroke-opacity', 'stroke-dasharray',
                       'stroke-linecap', 'opacity', 'filter', 'font-family', 'font-size', 'font-weight',
                       'letter-spacing', 'text-transform', 'visibility', 'display'];
const toDataURL = (url) => fetch(url).then(r => r.blob()).then(blob => new Promise(resolve => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.readAsDataURL(blob);
}));
async function exportTreePNG() {
    const source = main_svg.node();
    const copy = source.cloneNode(true);
    // Styles: the computed ones, element by element (same order in both trees)
    const originals = [source, ...source.querySelectorAll('*')];
    const copies = [copy, ...copy.querySelectorAll('*')];
    originals.forEach((element, index) => {
        const style = getComputedStyle(element);
        copies[index].setAttribute('style', EXPORT_STYLES.map(name => `${name}:${style.getPropertyValue(name)}`).join(';'));
    });
    // Icons of the sprite: their shapes in place of the <use>
    const sprite_text = await fetch(ICON_SPRITE).then(r => r.text()).catch(() => '');
    const sprite = new DOMParser().parseFromString(sprite_text, 'image/svg+xml');
    copy.querySelectorAll('use').forEach(use => {
        const id = (use.getAttribute('href') || use.getAttribute('xlink:href') || '').split('#')[1];
        const symbol = id && sprite.getElementById(id);
        if (!symbol) { use.remove(); return; }
        const group = document.createElementNS('http://www.w3.org/2000/svg', 'g');
        [...symbol.childNodes].forEach(child => group.appendChild(document.importNode(child, true)));
        use.replaceWith(group);
    });
    // Images (icons of the content): as data: URIs, an SVG drawn as an image loads nothing
    const cache = new Map();
    for (const image of copy.querySelectorAll('image')) {
        const href = image.getAttribute('href');
        if (!href || href.startsWith('data:')) continue;
        if (!cache.has(href)) cache.set(href, await toDataURL(href).catch(() => ''));
        image.setAttribute('href', cache.get(href));
    }
    // Only the tree, with a margin, on the background of the page
    const box = node_container.node().getBBox();
    const pad = 24;
    const view = {x: box.x + margin.left - pad, y: box.y + margin.top - pad, width: box.width + pad * 2, height: box.height + pad * 2};
    copy.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    copy.setAttribute('viewBox', `${view.x} ${view.y} ${view.width} ${view.height}`);
    copy.querySelector('#tree-background-rect')?.remove();
    const background = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    background.setAttribute('x', view.x); background.setAttribute('y', view.y);
    background.setAttribute('width', view.width); background.setAttribute('height', view.height);
    background.setAttribute('fill', getComputedStyle(document.body).backgroundColor);
    copy.insertBefore(background, copy.firstChild);
    // Twice the size, within what a canvas can hold
    const scale = Math.min(2, 16000 / Math.max(view.width, view.height));
    const width = Math.round(view.width * scale), height = Math.round(view.height * scale);
    copy.setAttribute('width', width);
    copy.setAttribute('height', height);
    const url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(copy)], {type: 'image/svg+xml'}));
    try {
        const img = new Image();
        await new Promise((resolve, reject) => { img.onload = resolve; img.onerror = reject; img.src = url; });
        const canvas = document.createElement('canvas');
        canvas.width = width;
        canvas.height = height;
        canvas.getContext('2d').drawImage(img, 0, 0, width, height);
        const png = await new Promise(resolve => canvas.toBlob(resolve, 'image/png'));
        const link = document.createElement('a');
        link.href = URL.createObjectURL(png);
        link.download = `${treeUUID}_tree.png`;
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    } finally {
        URL.revokeObjectURL(url);
    }
}
window.lkTree.exportPNG = exportTreePNG;
// A node shown in the tree (Locate, the nodes of the cookies...): its folded branch
// unfolded, then centred in the room left of the side panel (scrollToNode), whatever
// the width of the panel (or above it on a phone)
window.lkTree.reveal = (hostnode_uuid) => {
    const d = everyNode().find(node => node.data.uuid === hostnode_uuid);
    if (d) reveal([d]);
    const node = document.getElementById(`node_${hostnode_uuid}`);
    if (node) scrollToNode(node);
    return node;
};
document.getElementById('download-tree-png')?.addEventListener('click', async (event) => {
    event.preventDefault();
    const item = event.currentTarget;
    if (item.getAttribute('aria-disabled') === 'true') return;
    item.setAttribute('aria-disabled', 'true');
    const label = item.querySelector('span');
    const text = label?.textContent;
    if (label) label.textContent = 'Drawing the tree…';
    try {
        await exportTreePNG();
    } catch (error) {
        console.error(`Unable to draw the tree as an image: ${error}`);
    } finally {
        item.removeAttribute('aria-disabled');
        if (label) label.textContent = text;
    }
});

// ---- Path to a node: on hover or focus, the nodes and links from the first page
// to it are highlighted, the others dimmed (css/tree.css, .is-tracing / .is-path) ----
function tracePath(d) {
    const path = new Set(d.ancestors().map(node => node.data.uuid));
    node_container.classed('is-tracing', true);
    node_container.selectAll('g.node').classed('is-path', node => path.has(node.data.uuid));
    node_container.selectAll('path.link').classed('is-path', node => path.has(node.data.uuid));
}
function clearPath() {
    node_container.classed('is-tracing', false);
    node_container.selectAll('.is-path').classed('is-path', false);
}
// Path on hover: an option of the Display menu (#tree-path-hover), off by default,
// remembered in this browser
const PATH_HOVER_KEY = 'lk-tree-path-hover';
let path_hover = false;
try { path_hover = localStorage.getItem(PATH_HOVER_KEY) === '1'; } catch (e) { /* default */ }
function setPathHover(on) {
    path_hover = on;
    if (!on) clearPath();
    try { localStorage.setItem(PATH_HOVER_KEY, on ? '1' : '0'); } catch (e) { /* not remembered */ }
}
const path_switch = document.getElementById('tree-path-hover');
if (path_switch) {
    path_switch.checked = path_hover;
    path_switch.addEventListener('change', () => setPathHover(path_switch.checked));
}

// Draw the card of a node (once, when it enters the tree). toggle: folds / unfolds its children
function drawNode(group, d, toggle) {
    const card = group.append('svg')
        .attr('class', 'node_data')
        .attr('x', 0)
        .attr('y', -30);
    // First child of .node_data: the legend filter and the selection outline it (css/tree.css)
    const rect = card.append('rect')
        .attr('class', 'lk-node-card')
        .attr('rx', 12).attr('ry', 12)
        .attr('x', 1).attr('y', 1)
        .attr('height', CARD_HEIGHT - 2)
        .attr('width', 10);

    // The card opens the details of the node, by mouse or keyboard
    const open = () => open_hostnode_popup(d.data.uuid, d.data.idna || d.data.name);
    card.attr('tabindex', 0)
        .attr('role', 'button')
        .attr('aria-label', `Details of ${d.data.idna || d.data.name}`)
        .on('click', (event) => {
            if (event.target.closest('.lk-node-control')) return;
            // Ctrl, ⌘ or Shift + click: select the node (several at once), see setupSelection
            if (event.ctrlKey || event.metaKey || event.shiftKey) {
                event.preventDefault();
                toggleSelected(d.data.uuid);
                return;
            }
            open();
        })
        .on('keydown', (event) => {
            if ((event.key === 'Enter' || event.key === ' ') && event.target === card.node()) {
                event.preventDefault();
                open();
            }
        });
    withTooltip(rect, 'Open the details of this node (Ctrl, ⌘ or Shift + click: select it)');
    // The path taken from the first page to this node, the rest dimmed
    // (option of the Display menu, off by default: setPathHover)
    group.on('mouseenter.path focusin.path', () => { if (path_hover) tracePath(d); })
         .on('mouseleave.path focusout.path', clearPath);

    // Round host mark at the start of the card (a lock when every request is HTTPS)
    const mark = card.append('g')
        .attr('class', `lk-node-mark${d.data.http_content ? ' is-insecure' : ''}`)
        .attr('transform', `translate(${NODE_PAD}, ${(CARD_HEIGHT - 26) / 2})`);
    mark.append('circle').attr('cx', 13).attr('cy', 13).attr('r', 13);
    appendIcon(mark, d.data.http_content ? 'globe2' : 'lock-fill', 14, 6, 6);
    withTooltip(mark, d.data.http_content
        ? 'Some requests to this host are not encrypted (plain HTTP)'
        : 'All requests to this host are encrypted (HTTPS)');

    // Hostname, number of URLs, punycode
    const name = card.append('text')
        .attr('class', 'lk-node-name')
        .attr('x', NODE_PAD + NODE_LEAD).attr('y', 20)
        .text(nodeLabel(d));
    withTooltip(name, `${d.data.name}: open the details`);
    let right = NODE_PAD + NODE_LEAD + name.node().getBBox().width;
    if (d.data.urls_count > 1) {
        const pill = card.append('g').attr('class', 'lk-node-count').attr('transform', `translate(${right + 8}, 7)`);
        const label = pill.append('text').attr('x', 7).attr('y', 12).text(d.data.urls_count);
        const width = label.node().getBBox().width + 14;
        pill.insert('rect', 'text').attr('rx', 8).attr('height', 17).attr('width', width);
        withTooltip(pill, `This node contains ${d.data.urls_count} URLs`);
        right += 8 + width;
    }
    if (d.data.idna) {
        const sub = card.append('text')
            .attr('class', 'lk-node-sub')
            .attr('x', NODE_PAD + NODE_LEAD).attr('y', 33)
            .text(d.data.name);
        right = Math.max(right, NODE_PAD + NODE_LEAD + sub.node().getBBox().width);
    }

    // One row of chips (drawChip): first the signals, what is worth a look, each with
    // its icon, a word and its colour (nodeSignals); then the kinds of content with
    // their icon and count (NODE_ICONS, the keys of the legend)
    let x = NODE_PAD + NODE_LEAD;
    const chips_y = (d.data.idna ? 39 : 32) - 1;
    nodeSignals(d).forEach(signal => {
        x += drawChip(card, x, chips_y, signal) + 4;
    });
    NODE_ICONS.forEach((info, key) => {
        if (key in NODE_SIGNAL_KEYS) return;   // shown as a signal
        const {has, count} = nodeValue(d, key);
        if (!has) return;
        x += drawChip(card, x, chips_y, {
            id: `icons_${key}`, image: info.path, count,
            tooltip: count ? `${count} ${info.tooltip}` : info.tooltip,
        }) + 4;
    });
    right = Math.max(right, x - 4);
    let badge_x = right + 12;

    // View the tree from this node: only it and what it loaded (a node with children,
    // not the first node of the view)
    if ((d.children || d._children) && d.parent) {
        const view = card.append('g')
            .attr('class', 'lk-node-view lk-node-control')
            .attr('role', 'link')
            .attr('tabindex', 0)
            .attr('aria-label', 'View the tree from this node')
            .attr('transform', `translate(${badge_x}, ${(CARD_HEIGHT - 24) / 2})`);
        view.append('rect').attr('width', 24).attr('height', 24).attr('rx', 6);
        appendIcon(view, 'diagram-3', 14, 5, 5);
        const go = () => { location.href = viewURL(d.data.uuid); };
        view.on('click', go)
            .on('keydown', (event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); go(); } });
        withTooltip(view, 'View the tree from this node: only it and what it loaded');
        badge_x += 28;
    }

    // Bookmark (instance setting enable_bookmark)
    if (enable_bookmark) {
        const bookmark = card.append('g')
            .attr('class', 'lk-node-bookmark lk-node-control')
            .attr('role', 'button')
            .attr('tabindex', 0)
            .attr('aria-pressed', 'false')
            .attr('aria-label', 'Bookmark this node')
            .attr('transform', `translate(${badge_x}, ${(CARD_HEIGHT - 24) / 2})`);
        bookmark.append('rect').attr('width', 24).attr('height', 24).attr('rx', 6);
        appendIcon(bookmark, 'flag', 14, 5, 5);
        const flip = () => setBookmark(d.data.uuid, !group.classed('is-bookmarked'));
        bookmark.on('click', flip)
                .on('keydown', (event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); flip(); } });
        withTooltip(bookmark, () => group.classed('is-bookmarked') ? 'Remove the bookmark' : 'Bookmark this node');
        badge_x += 28;
    }

    // Width of the card: the layout of the tree uses the widest one
    const width = (badge_x > right + 12 ? badge_x - 4 : right) + NODE_PAD;
    rect.attr('width', width - 2);
    d.node_width = width;
    node_width = Math.max(node_width, width);

    // Final page: thumbnail of the screenshot (blurred like it, js/tree_modals.js) and favicon
    if (d.data.contains_rendered_urlnode) {
        center_node = d.data.uuid;
        group.classed('is-final-page', true);
        // Under the card (same size as the others), a small attached panel: the
        // thumbnail of the screenshot, the favicon and "Final page", joined to the
        // card by a short line
        const PANEL_TOP = CARD_HEIGHT + 12;
        const panel_w = 8 + THUMBNAIL_SIZE + 10 + 84;
        card.append('line')
            .attr('class', 'lk-node-attach')
            .attr('x1', NODE_PAD + 20).attr('x2', NODE_PAD + 20)
            .attr('y1', CARD_HEIGHT - 1).attr('y2', PANEL_TOP);
        card.append('circle').attr('class', 'lk-node-attach-dot')
            .attr('cx', NODE_PAD + 20).attr('cy', CARD_HEIGHT - 1).attr('r', 3);
        card.append('rect')
            .attr('class', 'lk-node-final-panel')
            .attr('x', NODE_PAD - 8).attr('y', PANEL_TOP)
            .attr('width', panel_w).attr('height', THUMBNAIL_SIZE + 16)
            .attr('rx', 12);
        const caption = card.append('text')
            .attr('class', 'lk-node-final-label')
            .attr('x', NODE_PAD + THUMBNAIL_SIZE + 10)
            .attr('y', PANEL_TOP + 8 + THUMBNAIL_SIZE - 6)
            .text('Final page');
        withTooltip(caption, 'The page shown in the browser at the end of the capture');
        const shot = card.append('g')
            .attr('class', 'lk-node-thumbnail lk-node-control')
            .attr('transform', `translate(${NODE_PAD}, ${CARD_HEIGHT + 20})`);
        shot.append('rect').attr('width', THUMBNAIL_SIZE).attr('height', THUMBNAIL_SIZE).attr('rx', 10);
        // Rounded like its frame
        const clip = `lk-thumb-clip-${d.data.uuid}`;
        shot.append('clipPath').attr('id', clip)
            .append('rect').attr('x', 2).attr('y', 2).attr('rx', 8)
            .attr('width', THUMBNAIL_SIZE - 4).attr('height', THUMBNAIL_SIZE - 4);
        shot.append('image')
            .attr('clip-path', `url(#${clip})`)
            .attr('x', 2).attr('y', 2)
            .attr('id', 'screenshot_thumbnail')
            // Blurred like the screenshot (js/tree_modals.js): 3 px at 100 %
            .style('filter', (() => {
                const level = Number(document.getElementById('blurLevel')?.value ?? 100);
                return level ? `blur(${3 * level / 100}px)` : 'none';
            })())
            .attr('width', THUMBNAIL_SIZE - 4).attr('height', THUMBNAIL_SIZE - 4)
            .attr('preserveAspectRatio', 'xMidYMin slice')
            .attr('href', `data:image/png;base64,${screenshot_thumbnail}`)
            .on('click', () => new bootstrap.Modal('#screenshotModal').show(document.getElementById('screenshotModal')));
        withTooltip(shot, d.data.downloaded_filename
            ? 'Final page: the page shown in the browser at the end of the capture. It also downloaded a file. Click for the screenshot.'
            : 'Final page: the page shown in the browser at the end of the capture. Click for the screenshot.');
        if (favicon) {
            // The favicon on a small tile; a dark one behind an (almost) white favicon,
            // a light one behind a black one in dark mode (window.lkFaviconTone,
            // js/components/favicon_contrast.js)
            const src = `data:${mime_favicon};base64,${favicon}`;
            const tile = card.append('g')
                .attr('class', 'lk-node-favicon lk-node-control')
                .attr('role', 'button')
                .attr('tabindex', 0)
                .attr('aria-label', 'Favicons of the page')
                .attr('transform', `translate(${NODE_PAD + THUMBNAIL_SIZE + 10}, ${CARD_HEIGHT + 20})`);
            tile.append('rect').attr('width', 32).attr('height', 32).attr('rx', 8);
            tile.append('image')
                .attr('id', 'favicon')
                .attr('x', 6).attr('y', 6)
                .attr('width', 20).attr('height', 20)
                .attr('href', src);
            window.lkFaviconTone?.(src).then(tone => { if (tone) tile.classed(`is-${tone}`, true); });
            // A click opens the favicon in large, with links to the panels (showFavicon)
            const show = () => showFavicon(src, tile.classed('is-light') ? 'light' : tile.classed('is-dark') ? 'dark' : null);
            tile.on('click', show)
                .on('keydown', (event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); show(); } });
            withTooltip(tile, 'Favicon of the page: click to see it in large');
        }
    }

    // Fold / unfold the children: a button on the right edge, + and the count when folded
    if (d.children || d._children) {
        const fold = card.append('g')
            .attr('class', 'lk-node-toggle lk-node-control')
            .attr('role', 'button')
            .attr('tabindex', 0)
            .attr('transform', `translate(${width - 1}, ${CARD_HEIGHT / 2})`);
        fold.append('circle').attr('r', 10);
        fold.append('text').attr('class', 'lk-node-toggle-sign').attr('y', 4);
        fold.on('click', (event) => toggle(event, d))
            .on('keydown', (event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); toggle(event, d); } });
        withTooltip(fold, () => d.children ? 'Fold the URLs loaded by this node' : `Unfold the ${d._children.length} node(s) loaded by this node`);
    }
}

// State of the fold button of a node (after each update)
function updateToggle(selection) {
    selection.each(function(d) {
        const fold = d3.select(this).select('.lk-node-toggle');
        if (fold.empty()) return;
        const folded = Boolean(d._children);
        fold.classed('is-folded', folded)
            .attr('aria-expanded', folded ? 'false' : 'true')
            .attr('aria-label', folded ? 'Unfold the children of this node' : 'Fold the children of this node');
        fold.select('text').text(folded ? `+${d._children.length}` : '−');
    });
}

// Recursively generate the tree
function update(root, computed_node_width=0) {

  // Current height of the tree (cannot use height because it isn't recomputed when we rename children -> _children)
  let max_depth = 0
  root.each(d => {
    if (d.children){
      max_depth = d.depth > max_depth ? d.depth : max_depth;
    }
  });

  if (computed_node_width != 0) {
    computed_node_width += 30;
    // Re-compute SVG size depending on the generated tree
    let svgWidth = Math.max((max_depth + 1) * computed_node_width, node_width);
    // Update height
    // node_height is the height of a node, menuHeight * 3 is the minimum so the root node isn't behind the menu
    let svgHeight = Math.max(root.descendants().reverse().length * node_height, min_height);
    tree.size([svgHeight, svgWidth])

    // Set background based on the computed width and height
    main_svg.select('#tree-background-rect').remove();
    let background = main_svg.insert('rect', ':first-child')
      .attr('id', 'tree-background-rect')
      .attr('y', 0)
      // Note: We want the background width with an extra computed_node_width
      // in order to make sure the last node is completely covered
      .attr('width', svgWidth + (margin.right + margin.left + computed_node_width))
      .attr('height', svgHeight + margin.top + margin.bottom)
      .style('fill', BACKGROUNDS[tree_background]);
    setBackground(tree_background);

    // Update size
    svg_size = {width: svgWidth + (margin.right + margin.left)*2, height: svgHeight + margin.top + margin.bottom};
    applyZoom();

    // One column per depth of the tree, as wide as a node
    column_width = computed_node_width;
    updateColumns();
    // Update pattern
    pattern
      .attr('width', `${computed_node_width * 2}px`)
    pattern.selectAll('rect')
      .attr('width', `${computed_node_width}px`)

    let tree_bbox = main_svg.node().getBBox()
    document.getElementById('tree_svg').style.width = Math.max(tree_bbox.width, min_width);
    document.getElementById('tree_svg').style.height = Math.max(tree_bbox.height, min_height);
  }

  // Assigns the x and y position for the nodes
  let treemap = tree(root);

  // Compute the new tree layout. => Note: Need d.x & d.y
  let nodes = treemap.descendants(),
      links = treemap.descendants().slice(1);

  // ****************** Nodes section ***************************

  // Toggle children on click.
  let toggle_children_collapse = (event, d) => {
    if (d.children) {
        d._children = d.children;
        d.children = null;
    }
    else {
        d.children = d._children;
        d._children = null;
    }
    // Call update on the whole Tree
    update(d.ancestors().reverse()[0]);
  };

  // Update the nodes...
  const tree_nodes = node_container.selectAll('g.node')
      .data(nodes, node => node.data.uuid);

  tree_nodes.join(
        // Enter any new modes at the parent's previous position.
        enter => {
            let node_group = enter.append('g')
                .attr('class', 'node')
                .attr("id", d => `node_${d.data.uuid}`)
                .attr("transform", `translate(${root.y0}, ${root.x0})`);
            node_group.each(function(d) { drawNode(d3.select(this), d, toggle_children_collapse); });
            return node_group;
        },
        update => update,
        exit => exit
            .transition()
              // Remove any exiting nodes
              .attr("transform", node => `translate(${node.y0}, ${node.x0})`)
              // On exit reduce the node circles size to 0
              .attr('r', 1e-6)
              // On exit reduce the opacity of text labels
              .style('fill-opacity', 1e-6)
              .remove()
    ).call(node => {
      node
        // Transition to the proper position for the node
        .attr("transform", node => `translate(${node.y}, ${node.x})`)
        .call(updateToggle);
    });

  nodes.forEach(d => {
    // Store the old positions for transition.
    d.x0 = d.x;
    d.y0 = d.y;
  });

  // ****************** links section ***************************

  // Update the links...
  const link = node_container.selectAll('path.link').data(links, d => d.id);

  // Creates a curved (diagonal) path from parent to the child nodes
  let diagonal = d3.linkHorizontal()
                        .source(d => {return [d.y, d.x]})
                        .target(d => {return [d.parent.y + d.parent.node_width, d.parent.x]});

  link.join(
    enter => enter
        // Enter any new links at the parent's previous position.
        .insert('path', "g")
        .attr("class", "link")   // css/tree.css
        .attr('d', diagonal),
    update => update,
    exit => exit.call(exit => exit.attr('d', diagonal).remove())
  ).call(link => link.attr('d', diagonal));

  if (computed_node_width === 0) {
    update(root, node_width)
  }
  // Nodes shown again after an expand keep the legend filter, the search and the selection
  if (active_filters.size > 0) applyLegendFilter();
  applyMarks();
}


// ****************** View from a node, depth, search, selection ******************
// Doc: doc/ui/tree.md, "Exploring the tree"

// Link to the tree seen from a node (route tree, /tree/<capture>/node/<node>), seed kept
function viewURL(hostnode_uuid=null) {
    const seed = new URLSearchParams(location.search).get('seed');
    const path = hostnode_uuid ? `/tree/${treeUUID}/node/${hostnode_uuid}` : `/tree/${treeUUID}`;
    return `${path}${seed ? `?seed=${encodeURIComponent(seed)}` : ''}`;
}

// Raw nodes of the tree dump from the first page to the node (null when absent)
function findPath(node, uuid) {
    const stack = [[node, [node]]];
    while (stack.length) {
        const [current, path] = stack.pop();
        if (current.uuid === uuid) return path;
        (current.children || []).forEach(child => stack.push([child, [...path, child]]));
    }
    return null;
}

// Every node of the drawn tree, folded ones included
function everyNode() {
    const out = [];
    const walk = d => { out.push(d); (d.children || d._children || []).forEach(walk); };
    if (tree_root) walk(tree_root);
    return out;
}
const nodeName = d => d.data.idna || d.data.name;

// Unfold the branches hiding these nodes, then draw again
function reveal(nodes) {
    let changed = false;
    nodes.forEach(d => d.ancestors().slice(1).forEach(a => {
        if (a._children) { a.children = a._children; a._children = null; changed = true; }
    }));
    if (changed) update(tree_root);
}

// Crumbs of a view from a node: All the tree › … › the node shown
function setupViewCrumbs(path) {
    const nav = document.getElementById('tree-crumbs');
    if (!nav || path.length <= 1) return;
    const list = document.getElementById('tree-crumbs-list');
    const item = (label, href, title) => {
        const li = document.createElement('li');
        const step = document.createElement(href ? 'a' : 'span');
        if (href) step.href = href; else step.setAttribute('aria-current', 'page');
        step.textContent = label;
        step.title = title;
        li.appendChild(step);
        list.appendChild(li);
    };
    item('Whole tree', viewURL(), 'Back to the whole tree');
    path.slice(0, -1).forEach((node, index) => {
        if (index === 0) return;   // the first page: "Whole tree"
        item(node.idna || node.name, viewURL(node.uuid), `View the tree from ${node.idna || node.name}`);
    });
    const shown = path[path.length - 1];
    item(shown.idna || shown.name, null, `The tree from ${shown.idna || shown.name}`);
    nav.hidden = false;
}

// Levels shown: the nodes at that depth are folded (0: every level)
function setDepth(levels) {
    const walk = d => {
        const kids = d.children || d._children;
        if (kids) {
            if (levels && d.depth >= levels - 1) { d._children = kids; d.children = null; }
            else { d.children = kids; d._children = null; }
            kids.forEach(walk);
        }
    };
    walk(tree_root);
    update(tree_root);
    document.querySelectorAll('#tree-depth [data-depth]').forEach(button => {
        button.setAttribute('aria-pressed', Number(button.dataset.depth) === levels ? 'true' : 'false');
    });
}
function setupDepth() {
    document.querySelectorAll('#tree-depth [data-depth]').forEach(button => {
        button.addEventListener('click', () => setDepth(Number(button.dataset.depth)));
    });
}

// ---- Search: hostname (or punycode), IPs, name servers ----
function nodeMatches(d, query) {
    const data = d.data;
    const values = [data.name, data.idna, ...(data.ns || [])];
    Object.values(data.resolved_ips || {}).forEach(ips => { if (Array.isArray(ips)) values.push(...ips); });
    return values.some(value => typeof value === 'string' && value.toLowerCase().includes(query));
}
function runSearch(query) {
    query = query.trim().toLowerCase();
    search_matches = query ? everyNode().filter(d => nodeMatches(d, query)) : [];
    search_index = -1;
    reveal(search_matches);
    applyMarks();
    const count = document.getElementById('tree-search-count');
    count.textContent = query ? `${search_matches.length} node${search_matches.length === 1 ? '' : 's'}` : '';
    ['tree-search-prev', 'tree-search-next', 'tree-search-select'].forEach(id => {
        document.getElementById(id).hidden = search_matches.length === 0;
    });
    if (search_matches.length) stepSearch(1);
}
function stepSearch(step) {
    if (!search_matches.length) return;
    search_index = (search_index + step + search_matches.length) % search_matches.length;
    const node = document.getElementById(`node_${search_matches[search_index].data.uuid}`);
    document.getElementById('tree-search-count').textContent = `${search_index + 1} / ${search_matches.length}`;
    if (!node) return;
    document.querySelectorAll('g.node.is-search-current').forEach(n => n.classList.remove('is-search-current'));
    node.classList.add('is-search-current');
    scrollToNode(node);
}
function setupTreeSearch() {
    const form = document.getElementById('tree-search');
    const input = document.getElementById('tree-search-input');
    if (!form || !input) return;
    let timer = null;
    const clear = document.getElementById('tree-search-clear');
    input.addEventListener('input', () => {
        clear.hidden = !input.value;
        clearTimeout(timer);
        timer = setTimeout(() => runSearch(input.value), 200);
    });
    // The cross: empty the field, every node shown again
    clear.addEventListener('click', () => {
        input.value = '';
        clear.hidden = true;
        clearTimeout(timer);
        runSearch('');
        document.querySelectorAll('g.node.is-search-current').forEach(n => n.classList.remove('is-search-current'));
        input.focus();
    });
    input.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && input.value) { event.preventDefault(); clear.click(); }
    });
    form.addEventListener('submit', (event) => { event.preventDefault(); stepSearch(1); });
    input.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' && event.shiftKey) { event.preventDefault(); stepSearch(-1); }
    });
    document.getElementById('tree-search-prev').addEventListener('click', () => stepSearch(-1));
    document.getElementById('tree-search-next').addEventListener('click', () => stepSearch(1));
    document.getElementById('tree-search-select').addEventListener('click', () => {
        search_matches.forEach(d => selected_nodes.add(d.data.uuid));
        applyMarks();
    });
}

// ---- Selection of several nodes, and what to do with them ----
function toggleSelected(uuid) {
    if (selected_nodes.has(uuid)) selected_nodes.delete(uuid);
    else selected_nodes.add(uuid);
    applyMarks();
}
function selectedData() {
    return everyNode().filter(d => selected_nodes.has(d.data.uuid));
}
// Classes of the search and the selection on the drawn nodes, and the selection bar
function applyMarks() {
    const searching = search_matches.length > 0;
    const matches = new Set(search_matches.map(d => d.data.uuid));
    node_container.selectAll('g.node')
        .classed('is-search-match', d => matches.has(d.data.uuid))
        .classed('is-search-dimmed', d => searching && !matches.has(d.data.uuid))
        .classed('is-multi-selected', d => selected_nodes.has(d.data.uuid));
    const bar = document.getElementById('tree-selection');
    if (!bar) return;
    bar.hidden = selected_nodes.size === 0;
    document.getElementById('tree-selection-count').textContent =
        `${selected_nodes.size} node${selected_nodes.size === 1 ? '' : 's'} selected`;
    const view = bar.querySelector('[data-action="view"]');
    view.disabled = selected_nodes.size !== 1;
    view.title = selected_nodes.size === 1 ? 'Show the tree from this node only' : 'Select one node to view the tree from it';
}
const PANEL_MAX = 8;   // tabs opened at once in the side panel
function selectionAction(action) {
    const nodes = selectedData();
    if (action === 'clear') {
        selected_nodes.clear();
        applyMarks();
    } else if (action === 'view' && nodes.length === 1) {
        location.href = viewURL(nodes[0].data.uuid);
    } else if (action === 'open') {
        nodes.slice(0, PANEL_MAX).forEach(d => open_hostnode_popup(d.data.uuid, nodeName(d)));
    } else if (action === 'pivot') {
        [...new Set(nodes.map(d => d.data.name))].slice(0, PANEL_MAX).forEach(name => {
            const url = `/hostnames/${encodeURIComponent(name)}?from_popup=True`;
            if (window.lkSidePanel) window.lkSidePanel.openPage(url, `Hostname: ${name}`, 'hostname');
            else window.open(url, '_blank', 'noopener');
        });
    } else if (action === 'copy') {
        const text = [...new Set(nodes.map(d => d.data.name))].join('\n');
        navigator.clipboard?.writeText(text);
    } else if (action === 'export') {
        // The data of each node as in the tree dump, without its children
        const rows = nodes.map(d => {
            const {children, ...data} = d.data;   // eslint-disable-line no-unused-vars
            return data;
        });
        const blob = new Blob([JSON.stringify(rows, null, 2)], {type: 'application/json'});
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = `${treeUUID}_nodes.json`;
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    }
}
function setupSelection() {
    const bar = document.getElementById('tree-selection');
    if (!bar) return;
    bar.querySelectorAll('[data-action]').forEach(button => {
        button.addEventListener('click', () => selectionAction(button.dataset.action));
    });
    document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && selected_nodes.size && !event.target.closest('input, textarea, .modal')) {
            selected_nodes.clear();
            applyMarks();
        }
    });
}

// ---- Tutorial (js/components/tour.js, the steps at the end of tree/tree.html) ----
// 'final-node': the details of the node of the final page (else the first node) opened
// in the side panel, its first URL open, awaited until drawn; closed again when the
// tour stops, if the tour opened them
(() => {
    let opened_url = null;
    const pageUrl = (uuid) => {
        const seed = new URLSearchParams(document.location.search).get('seed');
        return `/tree/${treeUUID}/host/${uuid}${seed ? `?seed=${encodeURIComponent(seed)}` : ''}`;
    };
    const isShown = (url) => [...document.querySelectorAll('#lk-side-panel iframe')].some(frame => {
        try { const u = new URL(frame.src); return u.pathname + u.search === url; } catch (e) { return false; }
    });
    const ready = (frame) => {
        try { return frame?.contentDocument?.readyState === 'complete' && frame.contentDocument.querySelector('.lk-node .lk-node-url'); } catch (e) { return false; }
    };

    window.lkTourPrepare = {
        'final-node': async () => {
            if (!window.lkSidePanel) return;
            let uuid = center_node;
            let name = null;
            if (!uuid) {
                const root = node_container.selectAll('g.node').filter(d => !d.parent).datum();
                if (!root) return;
                uuid = root.data.uuid;
                name = root.data.idna || root.data.name;
            } else {
                const node = document.getElementById(`node_${uuid}`);
                const data = node ? d3.select(node).datum()?.data : null;
                name = data ? (data.idna || data.name) : null;
            }
            const url = pageUrl(uuid);
            if (!isShown(url)) opened_url = url;
            open_hostnode_popup(uuid, name);
            // The page of the node loads in its frame (the tree of the capture is cached)
            const until = Date.now() + 30000;
            let frame = window.lkSidePanel.currentFrame?.();
            while (!ready(frame) && Date.now() < until) {
                await new Promise(resolve => setTimeout(resolve, 150));
                frame = window.lkSidePanel.currentFrame?.();
            }
            if (!ready(frame)) return;
            // The URLs tab, its first URL open (its Exchange, Body, Cookies)
            const doc = frame.contentDocument;
            doc.getElementById('lk-node-tab-urls')?.click();
            const card = doc.querySelector('.lk-node-url');
            if (card && !card.open) card.open = true;
            frame.contentWindow.scrollTo(0, 0);
            await new Promise(resolve => setTimeout(resolve, 300));
        },
    };
    document.addEventListener('lk-tour:stop', () => {
        if (opened_url) window.lkSidePanel?.closePage?.(opened_url);
        opened_url = null;
    });
})();
