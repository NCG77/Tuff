import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const REPO_ROOT = path.resolve(__dirname, "../../..");

const FIREBASE_CHUNK_MARKER =
  /__FIREBASE_DEFAULTS__|FirebaseError|identitytoolkit\.googleapis\.com|@firebase\/auth|@firebase\/app|useAuth must be used within an AuthProvider|Missing Firebase config:/;

function extractChunkNames(html: string): string[] {
  const matches = html.matchAll(/\/_next\/static\/chunks\/([^"'\s<>]+\.js)/g);
  return [...new Set([...matches].map((match) => match[1]))];
}

describe("AuthProvider route group boundary", () => {
  it("keeps AuthProvider out of the root layout", () => {
    const rootLayout = fs.readFileSync(path.join(REPO_ROOT, "app/layout.tsx"), "utf8");
    expect(rootLayout).not.toMatch(/AuthProvider|AuthContext/);
    expect(rootLayout).toMatch(
      /<ThemeProvider>\s*<LiveAnnouncerProvider>\{children\}<\/LiveAnnouncerProvider>\s*<\/ThemeProvider>/,
    );
  });

  it("scopes AuthProvider to app/src/(auth)/layout.tsx", () => {
    const authLayoutPath = path.join(REPO_ROOT, "app/src/(auth)/layout.tsx");
    expect(fs.existsSync(authLayoutPath)).toBe(true);

    const authLayout = fs.readFileSync(authLayoutPath, "utf8");
    expect(authLayout).toMatch(/from\s+["']@\/app\/context\/AuthContext["']/);
    expect(authLayout).toMatch(/<AuthProvider>\{children\}<\/AuthProvider>/);
  });

  it("places authenticated pages inside (auth) and keeps landing_page outside", () => {
    expect(fs.existsSync(path.join(REPO_ROOT, "app/src/landing_page/page.tsx"))).toBe(true);
    expect(fs.existsSync(path.join(REPO_ROOT, "app/src/(auth)/login_page/page.tsx"))).toBe(true);
    expect(fs.existsSync(path.join(REPO_ROOT, "app/src/(auth)/signup_page/page.tsx"))).toBe(true);
    expect(fs.existsSync(path.join(REPO_ROOT, "app/src/(auth)/main_page/page.tsx"))).toBe(true);
    expect(fs.existsSync(path.join(REPO_ROOT, "app/src/layout.tsx"))).toBe(false);
  });

  it("excludes Firebase chunks from built public route HTML manifests when .next exists", () => {
    const serverAppDir = path.join(REPO_ROOT, ".next/server/app");
    const staticChunksDir = path.join(REPO_ROOT, ".next/static/chunks");
    const indexHtmlPath = path.join(serverAppDir, "index.html");

    if (!fs.existsSync(indexHtmlPath)) {
      return;
    }

    const inspectRoute = (relativeHtmlPath: string): string[] => {
      const html = fs.readFileSync(path.join(serverAppDir, relativeHtmlPath), "utf8");
      const chunkNames = extractChunkNames(html);
      return chunkNames.filter((chunkName) => {
        const chunkPath = path.join(staticChunksDir, chunkName);
        if (!fs.existsSync(chunkPath)) return false;
        return FIREBASE_CHUNK_MARKER.test(fs.readFileSync(chunkPath, "utf8"));
      });
    };

    expect(inspectRoute("index.html")).toEqual([]);
    expect(inspectRoute("security.html")).toEqual([]);
    expect(inspectRoute("src/landing_page.html")).toEqual([]);
    expect(inspectRoute("src/main_page.html").length).toBeGreaterThan(0);
  });
});
