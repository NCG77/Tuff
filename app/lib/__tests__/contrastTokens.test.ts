import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

type RGB = [number, number, number];
type RGBA = [number, number, number, number];

function parseColor(value: string): RGBA {
  const trimmed = value.trim();
  if (trimmed.startsWith("#")) {
    const hex = trimmed.slice(1);
    const full =
      hex.length === 3
        ? hex
            .split("")
            .map((c) => c + c)
            .join("")
        : hex;
    return [
      parseInt(full.slice(0, 2), 16),
      parseInt(full.slice(2, 4), 16),
      parseInt(full.slice(4, 6), 16),
      1,
    ];
  }
  const rgbaMatch = trimmed.match(
    /^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)$/i
  );
  if (!rgbaMatch) {
    throw new Error(`Unsupported color format: ${value}`);
  }
  return [
    Number(rgbaMatch[1]),
    Number(rgbaMatch[2]),
    Number(rgbaMatch[3]),
    rgbaMatch[4] !== undefined ? Number(rgbaMatch[4]) : 1,
  ];
}

function compositeOver(fg: RGBA, bg: RGB): RGB {
  const a = fg[3];
  return [
    fg[0] * a + bg[0] * (1 - a),
    fg[1] * a + bg[1] * (1 - a),
    fg[2] * a + bg[2] * (1 - a),
  ];
}

function relativeLuminance([r, g, b]: RGB): number {
  const toLinear = (channel: number) => {
    const s = channel / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

function contrastRatio(fg: RGB, bg: RGB): number {
  const l1 = relativeLuminance(fg);
  const l2 = relativeLuminance(bg);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function extractTokens(block: string): Record<string, string> {
  const tokens: Record<string, string> = {};
  const regex = /(--[a-z0-9-]+)\s*:\s*([^;]+);/gi;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(block)) !== null) {
    tokens[match[1]] = match[2].trim();
  }
  return tokens;
}

const repoRoot = path.resolve(process.cwd());
const globalsCss = readFileSync(path.join(repoRoot, "app/globals.css"), "utf8").replace(/\r\n/g, "\n");

function getThemeBlock(marker: string): string {
  const start = globalsCss.indexOf(marker);
  expect(start, `Missing CSS block for ${marker}`).toBeGreaterThanOrEqual(0);
  const openBrace = globalsCss.indexOf("{", start);
  let depth = 0;
  for (let i = openBrace; i < globalsCss.length; i++) {
    if (globalsCss[i] === "{") depth++;
    if (globalsCss[i] === "}") {
      depth--;
      if (depth === 0) {
        return globalsCss.slice(openBrace + 1, i);
      }
    }
  }
  throw new Error(`Unclosed CSS block for ${marker}`);
}

describe("semantic contrast and control border tokens", () => {
  const lightTokens = extractTokens(getThemeBlock(':root,\n[data-theme="light"]'));
  const mediaDarkTokens = extractTokens(getThemeBlock("@media (prefers-color-scheme: dark)"));
  const explicitDarkTokens = extractTokens(getThemeBlock('[data-theme="dark"]'));

  it("defines --success-contrast, --danger-contrast, --info-contrast, and --border-control across all theme blocks", () => {
    expect(lightTokens["--success-contrast"]).toBe("#ffffff");
    expect(lightTokens["--danger-contrast"]).toBe("#ffffff");
    expect(lightTokens["--info-contrast"]).toBe("#ffffff");
    expect(lightTokens["--border-control"]).toBe("rgba(110, 82, 54, 0.72)");

    for (const darkTokens of [mediaDarkTokens, explicitDarkTokens]) {
      expect(darkTokens["--success-contrast"]).toBe("#140e09");
      expect(darkTokens["--danger-contrast"]).toBe("#140e09");
      expect(darkTokens["--info-contrast"]).toBe("#140e09");
      expect(darkTokens["--border-control"]).toBe("rgba(214, 188, 154, 0.55)");
    }
  });

  it("meets WCAG 2.2 SC 1.4.3 (>= 4.5:1) for semantic on-fill foreground tokens in light and dark themes", () => {
    for (const tokens of [lightTokens, explicitDarkTokens]) {
      const pairs: Array<[string, string]> = [
        ["--success-contrast", "--success"],
        ["--danger-contrast", "--danger"],
        ["--info-contrast", "--info"],
      ];
      for (const [fgToken, bgToken] of pairs) {
        const fg = parseColor(tokens[fgToken]).slice(0, 3) as RGB;
        const bg = parseColor(tokens[bgToken]).slice(0, 3) as RGB;
        expect(contrastRatio(fg, bg)).toBeGreaterThanOrEqual(4.5);
      }
    }
  });

  it("meets WCAG 2.2 SC 1.4.11 (>= 3.0:1) for --border-control over light and dark surfaces", () => {
    const lightBorder = parseColor(lightTokens["--border-control"]);
    for (const bgToken of ["--bg-input", "--bg-surface", "--bg-page"]) {
      const bg = parseColor(lightTokens[bgToken]).slice(0, 3) as RGB;
      const blended = compositeOver(lightBorder, bg);
      expect(contrastRatio(blended, bg)).toBeGreaterThanOrEqual(3.0);
    }

    const darkBorder = parseColor(explicitDarkTokens["--border-control"]);
    for (const bgToken of ["--bg-input", "--bg-surface", "--bg-surface-elevated"]) {
      const bg = parseColor(explicitDarkTokens[bgToken]).slice(0, 3) as RGB;
      const blended = compositeOver(darkBorder, bg);
      expect(contrastRatio(blended, bg)).toBeGreaterThanOrEqual(3.0);
    }
  });

  it("meets WCAG 2.2 SC 1.4.3 large text (>= 3.0:1) for --text-faint on --bg-surface-translucent", () => {
    for (const tokens of [lightTokens, explicitDarkTokens]) {
      const pageBg = parseColor(tokens["--bg-page"]).slice(0, 3) as RGB;
      const translucentSurface = compositeOver(
        parseColor(tokens["--bg-surface-translucent"]),
        pageBg
      );
      const textFaint = parseColor(tokens["--text-faint"]).slice(0, 3) as RGB;
      expect(contrastRatio(textFaint, translucentSurface)).toBeGreaterThanOrEqual(3.0);
    }
  });

  it("wires semantic contrast tokens and --border-control into target component stylesheets", () => {
    const mainCss = readFileSync(
      path.join(repoRoot, "app/src/(auth)/main_page/page.module.css"),
      "utf8"
    );
    expect(mainCss).toMatch(/\.confirmProceedBtn\s*\{[^}]*color:\s*var\(--danger-contrast\);/);
    expect(mainCss).toMatch(/\.awsSubmitBtn\s*\{[^}]*color:\s*var\(--success-contrast\);/);
    expect(mainCss).toMatch(/\.awsPolicyBtn\s*\{[^}]*color:\s*var\(--info-contrast\);/);
    expect(mainCss).toMatch(/\.confirmCancelBtn\s*\{[^}]*border:\s*1px solid var\(--border-control\);/);
    expect(mainCss).toMatch(/\.awsInput\s*\{[^}]*border:\s*1px solid var\(--border-control\);/);

    const loginCss = readFileSync(
      path.join(repoRoot, "app/src/(auth)/login_page/login.module.css"),
      "utf8"
    );
    expect(loginCss).toMatch(/\.input\s*\{[^}]*border:\s*1\.5px solid var\(--border-control\);/);

    const signupCss = readFileSync(
      path.join(repoRoot, "app/src/(auth)/signup_page/index.module.css"),
      "utf8"
    );
    expect(signupCss).toMatch(/\.input\s*\{[^}]*border:\s*1\.5px solid var\(--border-control\);/);

    const landingCss = readFileSync(
      path.join(repoRoot, "app/src/landing_page/index.css"),
      "utf8"
    );
    expect(landingCss).toMatch(
      /nav\.nav-bar\.nav-scrolled \.pill\s*\{[^}]*border-color:\s*var\(--border-control\);/
    );
    expect(landingCss).toMatch(/\.phase-n\s*\{[^}]*color:\s*var\(--text-faint\);/);

    const landingTsx = readFileSync(
      path.join(repoRoot, "app/src/landing_page/page.tsx"),
      "utf8"
    );
    expect(landingTsx).toContain("border: '1px solid var(--border-control)'");
  });
});
