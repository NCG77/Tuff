"""Zero-dependency PDF 1.4 receipt/invoice generator for Tuff billing."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Optional


def _pdf_escape(text: str) -> str:
    """Escape text for a PDF literal string using WinAnsi/ASCII-safe bytes."""
    # Replace common Unicode currency/punctuation characters with ASCII equivalents
    # so standard Type1 Helvetica renders cleanly without custom font embedding.
    replacements = {
        "\u20b9": "INR ",
        "\u20ac": "EUR ",
        "\u00a3": "GBP ",
        "\u2014": "-",
        "\u2013": "-",
        "\u2022": "-",
        "\u00b7": "-",
    }
    cleaned = text or ""
    for src, dst in replacements.items():
        cleaned = cleaned.replace(src, dst)
    ascii_safe = cleaned.encode("ascii", errors="replace").decode("ascii")
    return (
        ascii_safe.replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def format_minor_amount(amount_minor: int, currency: str) -> str:
    """Format an integer minor-unit amount (cents/paise) for display."""
    code = (currency or "USD").upper()
    major = Decimal(int(amount_minor or 0)) / Decimal(100)
    if code == "USD":
        return f"${major:,.2f} USD"
    if code == "INR":
        return f"INR {major:,.2f}"
    return f"{code} {major:,.2f}"


def _format_date(dt: Optional[datetime]) -> str:
    if dt is None:
        return "-"
    return dt.strftime("%Y-%m-%d")


def _wrap_text(text: str, max_chars: int = 72) -> list[str]:
    words = (text or "").split()
    if not words:
        return []
    lines: list[str] = []
    current = words[0]
    for word in words[1:]:
        if len(current) + 1 + len(word) <= max_chars:
            current += " " + word
        else:
            lines.append(current)
            current = word
    lines.append(current)
    return lines


def render_invoice_pdf(
    *,
    invoice_number: str,
    issued_at: Optional[datetime],
    status: str,
    provider: str,
    provider_payment_id: Optional[str],
    tier: str,
    billing_cycle: str,
    amount_minor: int,
    currency: str,
    period_start: Optional[datetime] = None,
    period_end: Optional[datetime] = None,
    billing_name: Optional[str] = None,
    billing_email: Optional[str] = None,
    address_lines: Optional[list[str]] = None,
    tax_id: Optional[str] = None,
) -> bytes:
    """Build a valid single-page PDF 1.4 receipt/invoice document."""
    ops: list[str] = []

    def draw_text(x: int, y: int, text: str, *, font: str = "F1", size: int = 10) -> None:
        ops.append(f"BT /{font} {size} Tf {x} {y} Td ({_pdf_escape(text)}) Tj ET")

    def draw_rule(y: int, *, x1: int = 54, x2: int = 558, width: float = 0.75) -> None:
        ops.append(f"0.82 0.80 0.76 RG {width:.2f} w {x1} {y} m {x2} {y} l S 0 0 0 RG")

    # Header
    draw_text(54, 742, "TUFF", font="F2", size=20)
    draw_text(54, 724, "Zero-Custody Cloud FinOps & Infrastructure Analysis", font="F1", size=9)
    draw_text(400, 742, "TAX RECEIPT / INVOICE", font="F2", size=13)
    draw_text(400, 724, f"Invoice #: {invoice_number}", font="F1", size=10)
    draw_rule(710, width=1.2)

    # Metadata block
    y = 688
    draw_text(54, y, "Invoice Details", font="F2", size=11)
    draw_text(320, y, "Billed To", font="F2", size=11)
    y -= 18

    left_rows = [
        f"Issue Date: {_format_date(issued_at)}",
        f"Status: {(status or 'paid').upper()}",
        f"Payment Provider: {(provider or 'unknown').title()}",
        f"Reference: {provider_payment_id or '-'}",
    ]
    right_rows: list[str] = []
    if billing_name:
        right_rows.append(billing_name)
    if billing_email:
        right_rows.append(billing_email)
    for line in address_lines or []:
        if line and line.strip():
            right_rows.extend(_wrap_text(line.strip(), max_chars=40))
    if tax_id:
        right_rows.append(f"Tax / VAT / GST ID: {tax_id}")
    if not right_rows:
        right_rows.append("Tuff Customer")

    max_meta = max(len(left_rows), len(right_rows))
    for idx in range(max_meta):
        if idx < len(left_rows):
            draw_text(54, y, left_rows[idx], font="F1", size=10)
        if idx < len(right_rows):
            draw_text(320, y, right_rows[idx], font="F1", size=10)
        y -= 15

    y -= 14
    draw_rule(y)
    y -= 20

    # Table header
    draw_text(54, y, "Description", font="F2", size=10)
    draw_text(310, y, "Billing Period", font="F2", size=10)
    draw_text(465, y, "Amount", font="F2", size=10)
    y -= 10
    draw_rule(y)
    y -= 20

    plan_desc = f"Tuff {(tier or 'paid').title()} Plan ({(billing_cycle or 'monthly').title()})"
    if period_start and period_end:
        period_str = f"{_format_date(period_start)} to {_format_date(period_end)}"
    elif period_end:
        period_str = f"Through {_format_date(period_end)}"
    else:
        period_str = _format_date(issued_at)

    formatted_amount = format_minor_amount(amount_minor, currency)
    draw_text(54, y, plan_desc, font="F1", size=10)
    draw_text(310, y, period_str, font="F1", size=10)
    draw_text(465, y, formatted_amount, font="F1", size=10)

    y -= 28
    draw_rule(y)
    y -= 22

    # Totals
    draw_text(360, y, "Total Paid:", font="F2", size=11)
    draw_text(465, y, formatted_amount, font="F2", size=11)

    # Footer
    draw_rule(96)
    draw_text(
        54,
        78,
        "Thank you for using Tuff. This receipt confirms payment recorded via your selected provider.",
        font="F1",
        size=8,
    )
    draw_text(
        54,
        64,
        "Manage your subscription, billing profile, and tax ID anytime inside Tuff -> Manage billing.",
        font="F1",
        size=8,
    )

    stream_bytes = ("\n".join(ops) + "\n").encode("latin-1")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n"
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> "
            b"/Contents 6 0 R >>\n"
            b"endobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
        (
            f"6 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"endstream\nendobj\n"
        ),
    ]

    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(output))
        output.extend(obj)

    xref_pos = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))

    output.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(output)
