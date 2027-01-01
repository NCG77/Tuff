/**
 * Shared client-side CSV export utilities with CWE-1236 formula neutralization.
 */

/**
 * Neutralize spreadsheet formula injection (CWE-1236) before CSV quoting.
 * Prefixes cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r` with `'`.
 */
export function neutralizeCsvCell(value: unknown): string {
  const raw = value === null || value === undefined ? "" : String(value);
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

/**
 * Build a UTF-8 CSV string with CWE-1236 neutralization applied to every header and data cell.
 */
export function buildCsvContent(headers: readonly string[], rows: readonly (readonly unknown[])[]): string {
  const lines = [
    headers.map(neutralizeCsvCell).join(","),
    ...rows.map((row) => row.map(neutralizeCsvCell).join(",")),
  ];
  return lines.join("\n");
}

/**
 * Trigger a browser download of a UTF-8 CSV file with CWE-1236 formula neutralization.
 */
export function downloadCsv(
  filename: string,
  headers: readonly string[],
  rows: readonly (readonly unknown[])[],
): void {
  const content = buildCsvContent(headers, rows);
  const blob = new Blob([content], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
