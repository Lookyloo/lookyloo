"use strict";
// Capture list: one row per capture (preview, title, URL, redirect trail, time)
// for the recent captures tables (#IndexTable, home/index.html and home/home.html)
// and the pivot tables (templates/investigate/*).
//
// The cells are rendered on the server (templates/macros/capture_row.html, through
// _capture_rows() in website/web/__init__.py) and come in the JSON of
// POST /tables/<table>/ as row.html.capture and row.html.time: they are inserted as
// they are, nothing is read back from them. Here: the DataTables columns, and the
// "2 hours ago" of the time cells (the time zone of the browser).
// Doc: doc/ui/capture-list.md

// Bootstrap Icons sprite (served by bootstrap-flask), set on the table: data-lk-icons
function lkIcon(sprite, name) {
    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('class', 'bi');
    svg.setAttribute('width', '1em');
    svg.setAttribute('height', '1em');
    svg.setAttribute('fill', 'currentColor');
    svg.setAttribute('aria-hidden', 'true');
    const use = document.createElementNS(svgNS, 'use');
    use.setAttribute('href', `${sprite}#${name}`);
    svg.appendChild(use);
    return svg;
}

function lkElement(tag, className, text) {
    const element = document.createElement(tag);
    if (className) {
        element.className = className;
    }
    if (text !== undefined) {
        element.textContent = text;
    }
    return element;
}

// "2 hours ago" over the full date and time (local time zone)
const lkRelativeFormat = new Intl.RelativeTimeFormat('en', {numeric: 'auto'});
function lkRelativeTime(date) {
    const seconds = (date.getTime() - Date.now()) / 1000;
    const units = [['year', 31536000], ['month', 2592000], ['week', 604800],
                   ['day', 86400], ['hour', 3600], ['minute', 60]];
    for (const [unit, size] of units) {
        if (Math.abs(seconds) >= size) {
            return lkRelativeFormat.format(Math.round(seconds / size), unit);
        }
    }
    return 'just now';
}

// The <time> of a time cell: "2 hours ago", then the date and time in the time zone
// of the browser (the server gives them in UTC)
function lkLocalTime(time) {
    const date = new Date(time.dateTime);
    if (isNaN(date)) {
        return;
    }
    const pad = value => String(value).padStart(2, '0');
    time.title = date.toString();
    time.firstElementChild.textContent = lkRelativeTime(date);
    time.lastElementChild.textContent = `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

// DataTables columns of the capture lists: [capture, time]. The render gives the text
// for search / sort, createdCell inserts the cells rendered by the server.
function lkCaptureColumns(filterOf) {
    return [
        {
            data: null,
            render: (data, type, row) => type === 'display' ? '' : filterOf(row),
            createdCell: (cell, data, row) => { cell.innerHTML = row.html.capture; },
        },
        {
            data: 'capture_time',
            className: 'lk-capture-time',
            render: (data, type) => type === 'display' ? '' : data,
            createdCell: (cell, data, row) => {
                cell.innerHTML = row.html.time;
                cell.querySelectorAll('time[datetime]').forEach(lkLocalTime);
            },
        },
    ];
}

// #IndexTable
function lkIndexColumns() {
    return lkCaptureColumns(row => row.page.filter);
}

// The pivot tables (captures_section() in macros/investigate.html)
function lkPivotColumns() {
    return lkCaptureColumns(row => row.capture_info.filter || '');
}
