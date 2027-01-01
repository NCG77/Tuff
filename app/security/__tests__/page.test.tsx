import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { ThemeProvider } from "@/app/context/ThemeContext";
import SecurityPage from "../page";

describe("SecurityPage", () => {
  it("exposes an accessible name on the header Home link without hiding it from assistive technology", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <SecurityPage />
      </ThemeProvider>,
    );

    const headerMatch = html.match(/<header[\s\S]*?<\/header>/);
    expect(headerMatch).not.toBeNull();
    const headerHtml = headerMatch![0];

    const anchorMatches = Array.from(headerHtml.matchAll(/<a\b[^>]*>[\s\S]*?<\/a>/g)).map(
      (match) => match[0],
    );

    const homeAnchor = anchorMatches.find(
      (anchor) => anchor.includes('href="/"') && anchor.includes("Home"),
    );

    expect(homeAnchor).toBeDefined();
    expect(homeAnchor).toContain('aria-hidden="true"');
    expect(homeAnchor).toContain('class="sr-only sm:not-sr-only"');
    expect(homeAnchor).not.toMatch(/class="[^"]*\bhidden\b[^"]*"/);
    expect(homeAnchor).not.toContain("xs:");

    // Strip HTML tags to ensure the anchor exposes non-empty text content.
    const accessibleText = homeAnchor!.replace(/<[^>]+>/g, "").trim();
    expect(accessibleText).toBe("Home");
  });

  it("hides the redundant Security & Trust Pack header subtitle below the sm breakpoint", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <SecurityPage />
      </ThemeProvider>,
    );

    const headerMatch = html.match(/<header[\s\S]*?<\/header>/);
    expect(headerMatch).not.toBeNull();
    const headerHtml = headerMatch![0];

    expect(headerHtml).toMatch(
      /<span[^>]*class="[^"]*\bhidden\b[^"]*\bsm:inline\b[^"]*"[^>]*>Security &amp; Trust Pack<\/span>/,
    );
  });
});
