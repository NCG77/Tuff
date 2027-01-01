import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";

const APP_DIR = path.resolve(__dirname, "../..");

function collectCssFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectCssFiles(fullPath));
    } else if (entry.isFile() && entry.name.endsWith(".css")) {
      results.push(fullPath);
    }
  }
  return results;
}

describe("keyboard focus visibility and scroll-padding stylesheets", () => {
  it("contains zero bare outline: none declarations across app/ CSS files", () => {
    const cssFiles = collectCssFiles(APP_DIR);
    expect(cssFiles.length).toBeGreaterThan(0);

    const violations: string[] = [];
    for (const file of cssFiles) {
      const content = fs.readFileSync(file, "utf8");
      const lines = content.split("\n");
      lines.forEach((line, idx) => {
        if (/\boutline\s*:\s*(?:none|0)\b/i.test(line)) {
          const prevLine = idx > 0 ? lines[idx - 1] : "";
          // Allow programmatic skip-link target focus suppression when paired with :focus-visible
          if (/:not\(:focus-visible\)/.test(prevLine) && /focus-visible/.test(content)) {
            return;
          }
          violations.push(`${path.relative(APP_DIR, file)}:${idx + 1}: ${line.trim()}`);
        }
      });
    }

    expect(violations).toEqual([]);
  });

  it("defines global :focus-visible two-color ring, forced-colors fallback, and html scroll-padding-top in globals.css", () => {
    const globalsCss = fs.readFileSync(path.join(APP_DIR, "globals.css"), "utf8");

    expect(globalsCss).toMatch(/--header-scroll-offset\s*:\s*80px/);
    expect(globalsCss).toMatch(/html\s*\{[^}]*scroll-padding-top\s*:\s*var\(--header-scroll-offset/);
    expect(globalsCss).toMatch(/@layer\s+base\s*\{[\s\S]*:focus-visible\s*\{[\s\S]*outline\s*:\s*2px\s+solid\s+var\(--focus-ring-color\)/);
    expect(globalsCss).toMatch(/outline-offset\s*:\s*2px/);
    expect(globalsCss).toMatch(/box-shadow\s*:\s*0\s+0\s+0\s+2px\s+var\(--focus-ring-offset\)/);
    expect(globalsCss).toMatch(/@media\s*\(forced-colors\s*:\s*active\)[\s\S]*outline\s*:\s*2px\s+solid\s+transparent/);
    expect(globalsCss).toMatch(/\.tuff-theme-toggle--overlay:focus-visible\s*\{/);
  });

  it("adds scroll-padding to dashboard panels with sticky headers/actions", () => {
    const mainCss = fs.readFileSync(path.join(APP_DIR, "src/(auth)/main_page/page.module.css"), "utf8");

    expect(mainCss).toMatch(/\.detailPanel\s*\{[^}]*scroll-padding-top\s*:\s*\d+px/);
    expect(mainCss).toMatch(/\.detailPanel\s*\{[^}]*scroll-padding-bottom\s*:\s*\d+px/);
    expect(mainCss).toMatch(/\.logsContainer\s*\{[^}]*scroll-padding-top\s*:\s*\d+px/);
  });

  it("provides accessible :focus-visible and forced-colors rules on login and signup inputs", () => {
    for (const relPath of ["src/(auth)/login_page/login.module.css", "src/(auth)/signup_page/index.module.css"]) {
      const css = fs.readFileSync(path.join(APP_DIR, relPath), "utf8");
      expect(css).toMatch(/\.input:focus-visible\s*\{[^}]*outline\s*:\s*2px\s+solid\s+var\(--focus-ring-color\)/);
      expect(css).toMatch(/@media\s*\(forced-colors\s*:\s*active\)[\s\S]*\.input:focus-visible[\s\S]*outline\s*:\s*2px\s+solid\s+transparent/);
    }
  });
});
