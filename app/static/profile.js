"use strict";
// How a profile looks, on both pages. Everything about it comes from the server.

const esc = text => String(text ?? "").replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const art = profile => profile.picture ? `<img class="art" src="${esc(profile.picture)}" alt="">` : "";

function brightness(hex) {
  const [r, g, b] = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map(v => v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4);
  return .2126 * r + .7152 * g + .0722 * b;
}
// The value of a style attribute, for elements with the class "tint": the
// profile's colour, white or dark text on it, and a shade for a button on it.
function tint({color}) {
  const white = 1.05 / (brightness(color) + .05) >= 4.5;
  return `--c:${color};--t:${white ? "#fff" : `color-mix(in srgb,${color} 12%,#000)`};--s:color-mix(in srgb,${color} ${white ? "80%,#000" : "62%,#fff"})`;
}
