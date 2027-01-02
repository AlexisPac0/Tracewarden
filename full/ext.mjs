// node ext.mjs EXE PROFILES SECS [add FOLDER | remove ID] : a browser with these profiles, headless, for SECS seconds
import puppeteer from "puppeteer-core"; import fs from "node:fs"; import path from "node:path"; import os from "node:os";
const [exe, dir, secs, what, which] = process.argv.slice(2); const sleep = (s) => new Promise((done) => setTimeout(done, s * 1000));
if (what === "add" && !fs.existsSync(path.join(which, "manifest.json"))) { fs.mkdirSync(which, { recursive: true });
  fs.writeFileSync(path.join(which, "manifest.json"), JSON.stringify({ manifest_version: 3, name: `Tracewarden ${path.basename(which)}`, version: "1.0", content_scripts: [{ matches: ["<all_urls>"], js: ["x.js"] }] })); fs.writeFileSync(path.join(which, "x.js"), ""); }
const b = await puppeteer.launch({ executablePath: exe, headless: true, userDataDir: dir, pipe: true, enableExtensions: true, args: ["--no-sandbox", "--no-first-run"], ignoreDefaultArgs: ["--disable-extensions", "--disable-component-extensions-with-background-pages", "--disable-default-apps"] });
await sleep(6); const at = path.join(os.tmpdir(), "tw-at");
if (what === "add") console.log("  added", await b.installExtension(path.resolve(which))); if (what === "remove") console.log("  removed", which, await b.uninstallExtension(which));
fs.writeFileSync(at, String(Date.now())); await sleep(Number(secs)); await b.close();
