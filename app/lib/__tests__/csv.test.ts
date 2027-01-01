import { describe, expect, it } from "vitest";
import { buildCsvContent, neutralizeCsvCell } from "@/app/lib/csv";

describe("CSV CWE-1236 formula neutralization", () => {
  it("prefixes cells starting with =, +, -, @, tab, or carriage return with a single quote", () => {
    expect(neutralizeCsvCell("=SUM(A1:A2)")).toBe(`"'=SUM(A1:A2)"`);
    expect(neutralizeCsvCell("+cmd|' /C calc'!A0")).toBe(`"'+cmd|' /C calc'!A0"`);
    expect(neutralizeCsvCell("-2+3+cmd|' /C calc'!A0")).toBe(`"'-2+3+cmd|' /C calc'!A0"`);
    expect(neutralizeCsvCell("@SUM(1+1)*cmd")).toBe(`"'@SUM(1+1)*cmd"`);
    expect(neutralizeCsvCell("\t=1+1")).toBe(`"'\t=1+1"`);
    expect(neutralizeCsvCell("\r=1+1")).toBe(`"'\r=1+1"`);
  });

  it("leaves safe values unprefixed and escapes embedded double quotes", () => {
    expect(neutralizeCsvCell("i-0123456789abcdef0")).toBe(`"i-0123456789abcdef0"`);
    expect(neutralizeCsvCell('$174.50/mo')).toBe(`"$174.50/mo"`);
    expect(neutralizeCsvCell('Bucket "prod-public"')).toBe(`"Bucket ""prod-public"""`);
    expect(neutralizeCsvCell(null)).toBe(`""`);
    expect(neutralizeCsvCell(undefined)).toBe(`""`);
  });

  it("builds multi-line CSV content with neutralization applied to headers and rows", () => {
    const csv = buildCsvContent(
      ["Resource ID", "Savings", "Explanation"],
      [
        ["i-123", "$120/mo", "=HYPERLINK(\"http://evil.example\")"],
        ["vol-456", "$15/mo", "Unattached volume"],
      ],
    );

    const lines = csv.split("\n");
    expect(lines).toHaveLength(3);
    expect(lines[0]).toBe(`"Resource ID","Savings","Explanation"`);
    expect(lines[1]).toBe(`"i-123","$120/mo","'=HYPERLINK(""http://evil.example"")"`);
    expect(lines[2]).toBe(`"vol-456","$15/mo","Unattached volume"`);
  });
});
