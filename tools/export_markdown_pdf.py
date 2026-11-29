"""Export a project Markdown document as a simple, printable PDF."""

from __future__ import annotations

import re
import sys
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.pdfbase.pdfmetrics import stringWidth
from xml.sax.saxutils import escape


def paragraph(text: str, style: ParagraphStyle) -> Paragraph:
    """Render lightweight Markdown emphasis without allowing PDF markup injection."""
    value = escape(text.strip())
    value = re.sub(r"`([^`]+)`", r"<font name='Courier'>\1</font>", value)
    value = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", value)
    return Paragraph(value, style)


def table_rows(lines: list[str]) -> list[list[str]]:
    rows = []
    for line in lines:
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if cells and not all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
            rows.append(cells)
    return rows


def build(source: Path, destination: Path) -> None:
    styles = getSampleStyleSheet()
    title = ParagraphStyle("CapabilityTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=22, leading=27, textColor=colors.HexColor("#172D48"), alignment=TA_CENTER, spaceAfter=13)
    h1 = ParagraphStyle("CapabilityH1", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=15, leading=19, textColor=colors.HexColor("#172D48"), spaceBefore=13, spaceAfter=7)
    h2 = ParagraphStyle("CapabilityH2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=12, leading=15, textColor=colors.HexColor("#26649F"), spaceBefore=10, spaceAfter=5)
    body = ParagraphStyle("CapabilityBody", parent=styles["BodyText"], fontName="Helvetica", fontSize=9.3, leading=13, textColor=colors.HexColor("#24384E"), spaceAfter=5)
    bullet = ParagraphStyle("CapabilityBullet", parent=body, leftIndent=13, firstLineIndent=-8, bulletIndent=4, spaceAfter=3)
    quote = ParagraphStyle("CapabilityQuote", parent=body, leftIndent=11, borderColor=colors.HexColor("#9BB4CC"), borderWidth=2, borderPadding=7, backColor=colors.HexColor("#F0F6FC"), spaceBefore=5, spaceAfter=8)
    code = ParagraphStyle("CapabilityCode", parent=styles["Code"], fontName="Courier", fontSize=8.2, leading=11, leftIndent=9, rightIndent=9, borderColor=colors.HexColor("#D8E2EA"), borderWidth=.5, borderPadding=7, backColor=colors.HexColor("#F6F8FA"), spaceAfter=8)
    story = []
    lines = source.read_text(encoding="utf-8").splitlines()
    index = 0
    in_code = False
    code_lines: list[str] = []

    while index < len(lines):
        line = lines[index]
        if line.startswith("```"):
            if in_code:
                story.append(Preformatted("\n".join(code_lines), code))
                code_lines = []
            in_code = not in_code
            index += 1
            continue
        if in_code:
            code_lines.append(line)
            index += 1
            continue
        if not line.strip():
            index += 1
            continue
        if line.startswith("|") and "|" in line[1:]:
            table_lines = []
            while index < len(lines) and lines[index].startswith("|"):
                table_lines.append(lines[index]); index += 1
            rows = table_rows(table_lines)
            if rows:
                formatted = [[Paragraph(escape(cell), body) for cell in row] for row in rows]
                widths = [47 * mm, 40 * mm, 83 * mm] if len(rows[0]) == 3 else None
                table = Table(formatted, colWidths=widths, repeatRows=1, hAlign="LEFT")
                table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172D48")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), .35, colors.HexColor("#D8E2EA")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F7FAFD")),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]))
                story.append(KeepTogether(table)); story.append(Spacer(1, 6))
            continue
        if line.startswith("# "):
            story.append(Paragraph(escape(line[2:]), title))
        elif line.startswith("## "):
            story.append(Paragraph(escape(line[3:]), h1))
        elif line.startswith("### "):
            story.append(Paragraph(escape(line[4:]), h2))
        elif line.startswith("> "):
            story.append(paragraph(line[2:], quote))
        elif line.startswith("- "):
            story.append(Paragraph("• " + escape(line[2:]), bullet))
        elif re.match(r"\d+\. ", line):
            number, text = line.split(". ", 1)
            story.append(Paragraph(f"{number}. {escape(text)}", bullet))
        else:
            story.append(paragraph(line, body))
        index += 1

    document = SimpleDocTemplate(
        str(destination), pagesize=A4,
        rightMargin=17 * mm, leftMargin=17 * mm,
        topMargin=16 * mm, bottomMargin=16 * mm,
        title="UGNAY Current System Capabilities",
        author="UGNAY Network Health Checker",
    )
    document.build(story)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: export_markdown_pdf.py SOURCE.md DESTINATION.pdf")
    build(Path(sys.argv[1]), Path(sys.argv[2]))
