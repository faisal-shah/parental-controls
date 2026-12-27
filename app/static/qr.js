"use strict";
// A QR code as SVG, for up to 106 bytes: ISO/IEC 18004, versions 1 to 5, error
// correction level L, always mask 0. lab/app_test.py reads one with OpenCV.
function qr(text) {
  const bytes = [...new TextEncoder().encode(text)];
  const version = [17, 32, 53, 78, 106].findIndex(most => bytes.length <= most) + 1;
  const total = [26, 44, 70, 100, 134][version - 1], check = [7, 10, 15, 20, 26][version - 1], size = 17 + 4 * version;

  const bits = `0100${[bytes.length, ...bytes].map(b => b.toString(2).padStart(8, "0")).join("")}0000`;
  const data = bits.match(/.{8}/g).map(b => parseInt(b, 2));
  for (let pad = 0xec; data.length < total - check; pad ^= 0xfd) data.push(pad);

  // Reed-Solomon, in the field of 256 elements
  const times = (a, b) => {
    let product = 0;
    for (; b; b >>= 1) {
      if (b & 1) product ^= a;
      a = a << 1 ^ (a >> 7) * 0x11d;
    }
    return product;
  };
  let divisor = [1];
  for (let i = 0, root = 1; i < check; i++, root = times(root, 2)) divisor = [...divisor, 0].map((c, j) => c ^ times(j ? divisor[j - 1] : 0, root));
  const words = [...data, ...Array(check).fill(0)];
  data.forEach((_, i) => {
    const lead = words[i];
    divisor.forEach((c, j) => { words[i + j] ^= times(c, lead); });
  });
  const stream = [...data, ...words.slice(data.length)].map(b => b.toString(2).padStart(8, "0")).join("");

  const cells = Array.from({length: size}, () => []);
  const square = (x, y, reach, light) => {  // rings around a centre
    for (let i = -reach; i <= reach; i++) for (let j = -reach; j <= reach; j++)
      if (cells[y + i] && x + j >= 0 && x + j < size) cells[y + i][x + j] = !light.includes(Math.max(Math.abs(i), Math.abs(j)));
  };
  for (let i = 8; i < size - 8; i++) cells[6][i] = cells[i][6] = i % 2 === 0;
  square(3, 3, 4, [2, 4]);
  square(size - 4, 3, 4, [2, 4]);
  square(3, size - 4, 4, [2, 4]);
  if (version > 1) square(size - 7, size - 7, 2, [1]);
  const format = i => "111011111000100"[14 - i] === "1";  // level L, mask 0
  for (let i = 0; i < 15; i++) {
    cells[i < 6 ? i : i < 8 ? i + 1 : 8][i < 8 ? 8 : i === 8 ? 7 : 14 - i] = format(i);
    cells[i < 8 ? 8 : size - 15 + i][i < 8 ? size - 1 - i : 8] = format(i);
  }
  cells[size - 8][8] = true;

  let next = 0;
  for (let right = size - 1; right > 0; right -= 2) {
    if (right === 6) right = 5;
    for (let i = 0; i < size; i++) for (const x of [right, right - 1]) {
      const y = right + 1 & 2 ? i : size - 1 - i;
      if (cells[y][x] === undefined) cells[y][x] = (stream[next++] === "1") !== ((x + y) % 2 === 0);
    }
  }
  const dark = cells.flatMap((row, y) => row.flatMap((on, x) => on ? `M${x + 4} ${y + 4}h1v1h-1z` : [])).join("");
  return `<svg class="qr" viewBox="0 0 ${size + 8} ${size + 8}" role="img" aria-label="QR code" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h${size + 8}v${size + 8}H0z"/><path d="${dark}"/></svg>`;
}
