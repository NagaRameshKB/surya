// Renders one SVG to PNG with Playwright Chromium: node render.js IN.svg OUT.png [scale]
const { chromium } = require('playwright');
(async () => {
  const [,, svg, png, scale] = process.argv;
  const b = await chromium.launch();
  const p = await b.newPage({ deviceScaleFactor: Number(scale || 1) });
  const fs = require('fs');
  const src = fs.readFileSync(svg, 'utf8');
  const m = src.match(/viewBox="0 0 (\d+) (\d+)"/);
  await p.setViewportSize({ width: +m[1], height: +m[2] });
  await p.setContent(`<html><body style="margin:0;background:#0A0D14">${src}</body></html>`);
  await p.waitForTimeout(300);
  await p.screenshot({ path: png, clip: { x: 0, y: 0, width: +m[1], height: +m[2] } });
  await b.close();
})();
