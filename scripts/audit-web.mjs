#!/usr/bin/env node
/**
 * Headless Playwright QA Audit for web/index.html at Desktop (1440x900) and Mobile (390x844).
 * Verifies: 0 console errors, 0 page errors, 0 network failures, 0px horizontal overflow,
 * interactive scenarios work cleanly, and saves full-page screenshots for visual inspection.
 */

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const HTML_PATH = path.join(ROOT, "web", "index.html");
const OUT_DIR = "/Users/dustinstudio/.gemini/antigravity/brain/c2bd10df-d5c3-4ac0-8278-f49f0017e25d/scratch";
fs.mkdirSync(OUT_DIR, { recursive: true });

function startServer() {
  const html = fs.readFileSync(HTML_PATH, "utf8");
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(html);
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, url: `http://127.0.0.1:${port}/` });
    });
  });
}

async function auditViewport(browser, url, { name, width, height, screenshotPath }) {
  const context = await browser.newContext({ viewport: { width, height } });
  const page = await context.newPage();

  const consoleErrors = [];
  const pageErrors = [];
  const networkErrors = [];

  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => pageErrors.push(err.message));
  page.on("requestfailed", (req) => networkErrors.push(`${req.url()} (${req.failure()?.errorText})`));

  await page.goto(url, { waitUntil: "networkidle" });

  // Verify Scenario 1 (Safe settlement)
  await page.click('button[data-scenario="safe"]');
  const safeVerdict = await page.textContent("#verdictTitle");
  if (!safeVerdict.includes("APPROVED") || !safeVerdict.includes("REASON_OK")) {
    throw new Error(`[${name}] Scenario 1 failed: ${safeVerdict}`);
  }

  // Verify Scenario 2 (Replay + Prompt-Injection blocked)
  await page.click('button[data-scenario="attack"]');
  const atkVerdict = await page.textContent("#verdictTitle");
  if (!atkVerdict.includes("BLOCKED") || !atkVerdict.includes("105")) {
    throw new Error(`[${name}] Scenario 2 failed: ${atkVerdict}`);
  }

  // Verify Scenario 3 (Rolling 24h exhaustion + +24h warp reset)
  await page.click('button[data-scenario="rolling"]');
  const rollVerdict = await page.textContent("#verdictTitle");
  if (!rollVerdict.includes("111")) {
    throw new Error(`[${name}] Scenario 3 exhaustion failed: ${rollVerdict}`);
  }
  await page.click("#btnWarp24h");
  const warpVerdict = await page.textContent("#verdictTitle");
  if (!warpVerdict.includes("APPROVED")) {
    throw new Error(`[${name}] Scenario 3 +24h warp reset failed: ${warpVerdict}`);
  }

  // Verify Scenario 4 (Guardian freeze + Owner cold evacuate)
  await page.click('button[data-scenario="guardian"]');
  const guardVerdict = await page.textContent("#verdictTitle");
  if (!guardVerdict.includes("100")) {
    throw new Error(`[${name}] Scenario 4 failed: ${guardVerdict}`);
  }

  // Reset to Scenario 1 for clean screenshot showcasing live Warp receipt + EIP-712 digest
  await page.click('button[data-scenario="safe"]');
  // Also test switching tabs
  await page.click('button[data-tab="ledger"]');
  await page.click('button[data-tab="solidity"]');
  await page.click('button[data-tab="sdk"]');
  await page.click('button[data-tab="eip712"]');

  const overflow = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
    overflowPx: Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth),
    usdcDomain: document.getElementById("inspUsdcDomain")?.textContent?.trim(),
  }));

  await page.screenshot({ path: screenshotPath, fullPage: true });
  await context.close();

  if (consoleErrors.length || pageErrors.length || networkErrors.length || overflow.overflowPx > 0) {
    throw new Error(
      `[${name}] Audit failed: console=${JSON.stringify(consoleErrors)} page=${JSON.stringify(pageErrors)} net=${JSON.stringify(networkErrors)} overflow=${overflow.overflowPx}px`
    );
  }

  return {
    viewport: `${width}x${height}`,
    consoleErrors: consoleErrors.length,
    pageErrors: pageErrors.length,
    networkErrors: networkErrors.length,
    overflowPx: overflow.overflowPx,
    usdcDomainSeparatorVerified:
      overflow.usdcDomain === "0xbbea200329a938bc3438984a49cb0732e66d66d7bd59c127abacc1710e77f7b3",
    screenshotPath,
  };
}

async function main() {
  const { server, url } = await startServer();
  const browser = await chromium.launch({ headless: true });
  try {
    const desktop = await auditViewport(browser, url, {
      name: "desktop",
      width: 1440,
      height: 900,
      screenshotPath: path.join(OUT_DIR, "avaxguard-desktop-1440x900.png"),
    });
    const mobile = await auditViewport(browser, url, {
      name: "mobile",
      width: 390,
      height: 844,
      screenshotPath: path.join(OUT_DIR, "avaxguard-mobile-390x844.png"),
    });
    console.log(JSON.stringify({ status: "PASS", desktop, mobile }, null, 2));
  } finally {
    await browser.close();
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
