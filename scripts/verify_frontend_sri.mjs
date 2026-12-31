import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";

const html = await readFile("app/templates/dashboard.html", "utf8");
const allowedHosts = new Set(["cdn.jsdelivr.net", "cdn.socket.io"]);
const tagPattern = /<(script|link)\b[^>]*>/gi;
const attribute = (tag, name) => {
  const match = tag.match(new RegExp(name + "=['\\\"]([^'\\\"]+)['\\\"]", "i"));
  return match ? match[1] : null;
};

let checked = 0;
for (const match of html.matchAll(tagPattern)) {
  const tag = match[0];
  const url = attribute(tag, "src") || attribute(tag, "href");
  if (!url || !url.startsWith("https://")) continue;

  const integrity = attribute(tag, "integrity");
  const crossorigin = attribute(tag, "crossorigin");
  if (!integrity || !crossorigin || crossorigin.toLowerCase() !== "anonymous") {
    throw new Error("External asset is missing SRI/crossorigin: " + url);
  }

  const parsed = new URL(url);
  if (parsed.protocol !== "https:" || !allowedHosts.has(parsed.hostname)) {
    throw new Error("Unapproved external asset host: " + url);
  }

  const separator = integrity.indexOf("-");
  if (separator <= 0) throw new Error("Malformed SRI value for " + url);
  const algorithm = integrity.slice(0, separator).toLowerCase();
  if (!["sha256", "sha384", "sha512"].includes(algorithm)) {
    throw new Error("Unsupported SRI algorithm for " + url);
  }

  const response = await fetch(url, { redirect: "follow", signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error("Asset fetch failed (" + response.status + "): " + url);
  const finalUrl = new URL(response.url);
  if (finalUrl.protocol !== "https:" || !allowedHosts.has(finalUrl.hostname)) {
    throw new Error("External asset redirected to an unapproved host: " + response.url);
  }

  const bytes = Buffer.from(await response.arrayBuffer());
  if (bytes.length === 0 || bytes.length > 2 * 1024 * 1024) {
    throw new Error("External asset size is outside the allowed range: " + url);
  }
  const actual = algorithm + "-" + createHash(algorithm).update(bytes).digest("base64");
  if (actual !== integrity) {
    throw new Error("SRI mismatch for " + url + "\nexpected: " + integrity + "\nactual:   " + actual);
  }
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  checked += 1;
  process.stdout.write("ASSET_EVIDENCE " + JSON.stringify({
    url,
    finalUrl: response.url,
    sizeBytes: bytes.length,
    sri: integrity,
    sha256
  }) + "\n");
  process.stdout.write("SRI verified: " + url + "\n");

  if (url.includes("bootstrap-icons.min.css")) {
    const css = bytes.toString("utf8");
    const fontMatch = css.match(/url\(["']?([^"')]+\.woff2(?:\?[^"')]+)?)/i);
    if (!fontMatch) throw new Error("Bootstrap Icons WOFF2 font URL was not found.");
    const fontUrl = new URL(fontMatch[1], response.url).href;
    const fontResponse = await fetch(fontUrl, {
      redirect: "follow",
      signal: AbortSignal.timeout(15000)
    });
    if (!fontResponse.ok) {
      throw new Error("Bootstrap Icons font fetch failed (" + fontResponse.status + "): " + fontUrl);
    }
    const finalFontUrl = new URL(fontResponse.url);
    if (finalFontUrl.protocol !== "https:" || !allowedHosts.has(finalFontUrl.hostname)) {
      throw new Error("Bootstrap Icons font redirected to an unapproved host: " + fontResponse.url);
    }
    const fontBytes = Buffer.from(await fontResponse.arrayBuffer());
    if (fontBytes.length === 0 || fontBytes.length > 2 * 1024 * 1024) {
      throw new Error("Bootstrap Icons font size is outside the allowed range: " + fontUrl);
    }
    process.stdout.write("FONT_EVIDENCE " + JSON.stringify({
      url: fontUrl,
      finalUrl: fontResponse.url,
      sizeBytes: fontBytes.length,
      sha256: createHash("sha256").update(fontBytes).digest("hex"),
      sha384: createHash("sha384").update(fontBytes).digest("base64")
    }) + "\n");
  }
}

if (checked < 5) throw new Error("Expected at least five external assets with SRI; checked " + checked);
process.stdout.write("Verified " + checked + " external assets.\n");
