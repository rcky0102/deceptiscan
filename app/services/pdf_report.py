"""PDF report generation for assessments and risk insights."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

__all__ = ["assessment_pdf", "insights_pdf"]

_INK = colors.HexColor("#0B1B33")
_MUTED = colors.HexColor("#5A6B82")
_ACCENT = colors.HexColor("#0B6E99")
_LINE = colors.HexColor("#D5E3EE")
_SOFT = colors.HexColor("#F2F7FB")
_HIGH = colors.HexColor("#C0392B")
_MEDIUM = colors.HexColor("#B7791F")
_LOW = colors.HexColor("#1E8E5A")

_LEVEL_COLORS = {"high": _HIGH, "medium": _MEDIUM, "low": _LOW}
_SEVERITY_LABELS = {"high": "High", "medium": "Medium", "low": "Low", "safe": "Passed"}

_REGULAR = "Helvetica"
_BOLD = "Helvetica-Bold"
_FONTS_READY = False


def _register_fonts() -> None:
    global _REGULAR, _BOLD, _FONTS_READY
    if _FONTS_READY:
        return

    candidates = [
        ("Arial", r"C:\Windows\Fonts\arial.ttf", r"C:\Windows\Fonts\arialbd.ttf"),
        ("DejaVuSans", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ]

    for name, regular_path, bold_path in candidates:
        if os.path.exists(regular_path) and os.path.exists(bold_path):
            try:
                pdfmetrics.registerFont(TTFont(name, regular_path))
                pdfmetrics.registerFont(TTFont(name + "-Bold", bold_path))
                _REGULAR, _BOLD = name, name + "-Bold"
                break
            except Exception:
                continue

    _FONTS_READY = True


def _styles() -> dict[str, ParagraphStyle]:
    _register_fonts()
    base = getSampleStyleSheet()

    return {
        "title": ParagraphStyle(
            "ReportTitle", parent=base["Title"], fontName=_BOLD,
            fontSize=20, leading=24, textColor=_INK, alignment=TA_LEFT,
            spaceAfter=2,
        ),
        "subtitle": ParagraphStyle(
            "ReportSubtitle", fontName=_REGULAR, fontSize=9.5, leading=13,
            textColor=_MUTED, spaceAfter=10,
        ),
        "h2": ParagraphStyle(
            "ReportH2", fontName=_BOLD, fontSize=12.5, leading=16,
            textColor=_INK, spaceBefore=14, spaceAfter=6,
        ),
        "body": ParagraphStyle(
            "ReportBody", fontName=_REGULAR, fontSize=9.5, leading=13.5,
            textColor=_INK, wordWrap="CJK",
        ),
        "muted": ParagraphStyle(
            "ReportMuted", fontName=_REGULAR, fontSize=8.5, leading=12,
            textColor=_MUTED, wordWrap="CJK",
        ),
        "cell": ParagraphStyle(
            "ReportCell", fontName=_REGULAR, fontSize=8.5, leading=11.5,
            textColor=_INK, wordWrap="CJK",
        ),
        "cell_bold": ParagraphStyle(
            "ReportCellBold", fontName=_BOLD, fontSize=8.5, leading=11.5,
            textColor=_INK, wordWrap="CJK",
        ),
        "head": ParagraphStyle(
            "ReportHead", fontName=_BOLD, fontSize=8, leading=10.5,
            textColor=colors.white,
        ),
    }


def _text(value, default: str = "—") -> str:
    if value is None or value == "":
        return default
    return escape(str(value))


def _paragraph(value, style: ParagraphStyle) -> Paragraph:
    return Paragraph(_text(value), style)


def _format_time(value: str | None) -> str:
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return str(value)


def _level_label(level: str | None) -> str:
    return {"high": "High risk", "medium": "Medium risk", "low": "Low risk"}.get(
        level or "", "Unknown"
    )


def _table(data, col_widths, *, header: bool = True) -> Table:
    table = Table(data, colWidths=col_widths, repeatRows=1 if header else 0)
    commands = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, _LINE),
    ]
    if header:
        commands += [
            ("BACKGROUND", (0, 0), (-1, 0), _ACCENT),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("LINEBELOW", (0, 0), (-1, 0), 0.6, _ACCENT),
        ]
    else:
        commands.append(("BACKGROUND", (0, 0), (-1, -1), _SOFT))
    table.setStyle(TableStyle(commands))
    return table


def _kv_table(rows, styles) -> Table:
    data = [
        [_paragraph(label, styles["cell_bold"]), _paragraph(value, styles["cell"])]
        for label, value in rows
    ]
    return _table(data, [42 * mm, 118 * mm], header=False)


def _build(story, buffer: BytesIO, title: str) -> bytes:
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=title,
        author="DeceptiScan",
        subject="URL risk assessment",
    )
    document.build(story)
    return buffer.getvalue()


def _footer(styles) -> Paragraph:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return Paragraph(
        f"Generated by DeceptiScan on {stamp}. Heuristic analysis only — "
        "verify findings before taking action.",
        styles["muted"],
    )


def assessment_pdf(assessment: dict, *, user_name: str = "") -> bytes:
    """Render a single assessment as a PDF report."""
    styles = _styles()
    url_info = assessment.get("url") or {}
    dns = assessment.get("dns") or {}
    http = assessment.get("http") or {}
    vt = assessment.get("virustotal") or {}
    signals = assessment.get("signals") or []
    checks = assessment.get("checks") or []
    level = assessment.get("level") or "low"

    story = [
        Paragraph("DeceptiScan Assessment Report", styles["title"]),
        Paragraph(
            f"{_text(url_info.get('normalized') or assessment.get('url'))}"
            + (f" &nbsp;·&nbsp; Prepared for {_text(user_name)}" if user_name else ""),
            styles["subtitle"],
        ),
    ]

    summary = Table(
        [
            [
                _paragraph("Risk score", styles["cell_bold"]),
                _paragraph(f"{int(assessment.get('score') or 0)} / 100", styles["cell"]),
                _paragraph("Risk level", styles["cell_bold"]),
                _paragraph(_level_label(level), styles["cell"]),
            ],
            [
                _paragraph("Signals", styles["cell_bold"]),
                _paragraph(str(assessment.get("risk_count") or 0), styles["cell"]),
                _paragraph("Assessed", styles["cell_bold"]),
                _paragraph(_format_time(assessment.get("created_at")), styles["cell"]),
            ],
            [
                _paragraph("Registered domain", styles["cell_bold"]),
                _paragraph(url_info.get("registered_domain"), styles["cell"]),
                _paragraph("Subdomain", styles["cell_bold"]),
                _paragraph(url_info.get("subdomain"), styles["cell"]),
            ],
        ],
        colWidths=[30 * mm, 50 * mm, 30 * mm, 50 * mm],
    )
    summary.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _SOFT),
                ("BOX", (0, 0), (-1, -1), 0.5, _LINE),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, _LINE),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.append(summary)

    story.append(Paragraph("Risk signals", styles["h2"]))
    if signals:
        data = [[
            _paragraph("Severity", styles["head"]),
            _paragraph("Signal", styles["head"]),
            _paragraph("Detail", styles["head"]),
        ]]
        for signal in signals:
            severity = signal.get("severity") or "low"
            data.append(
                [
                    _paragraph(_SEVERITY_LABELS.get(severity, "Info"), styles["cell"]),
                    _paragraph(signal.get("title"), styles["cell_bold"]),
                    _paragraph(signal.get("detail"), styles["cell"]),
                ]
            )
        table = _table(data, [22 * mm, 52 * mm, 86 * mm])
        for index, signal in enumerate(signals, start=1):
            color = _LEVEL_COLORS.get(signal.get("severity") or "low", _MUTED)
            table.setStyle(TableStyle([("TEXTCOLOR", (0, index), (0, index), color)]))
        story.append(table)
    else:
        story.append(Paragraph("No risk signals were detected for this URL.", styles["body"]))

    story.append(Paragraph("DNS records", styles["h2"]))
    story.append(
        _kv_table(
            [
                ("Resolved", "Yes" if dns.get("resolved") else "No"),
                ("A", ", ".join(dns.get("a") or [])),
                ("AAAA", ", ".join(dns.get("aaaa") or [])),
                ("NS", ", ".join(dns.get("ns") or [])),
                ("MX", ", ".join(dns.get("mx") or [])),
                ("TXT", f"{dns.get('txt_count', 0)} record(s)"),
            ],
            styles,
        )
    )

    story.append(Paragraph("HTTP response", styles["h2"]))
    redirects = http.get("redirects") or []
    story.append(
        _kv_table(
            [
                ("Reachable", "Yes" if http.get("reachable") else "No"),
                ("Status", http.get("status")),
                ("Final URL", http.get("final_url")),
                ("Server", http.get("server")),
                ("Redirects", f"{len(redirects)} hop(s)"),
                ("Password form", "Detected" if http.get("has_password_field") else "Not found"),
                ("Error", http.get("error")),
            ],
            styles,
        )
    )

    story.append(Paragraph("VirusTotal", styles["h2"]))
    if not vt.get("configured"):
        story.append(Paragraph("VirusTotal is not configured (VIRUSTOTAL_API_KEY missing).", styles["body"]))
    elif not vt.get("available"):
        story.append(Paragraph(_text(vt.get("error") or "No report found."), styles["body"]))
    else:
        story.append(
            _kv_table(
                [
                    ("Target", vt.get("target")),
                    ("Malicious", vt.get("malicious")),
                    ("Suspicious", vt.get("suspicious")),
                    ("Harmless", vt.get("harmless")),
                    ("Undetected", vt.get("undetected")),
                    ("Reputation", vt.get("reputation")),
                    ("Categories", ", ".join(vt.get("categories") or [])),
                ],
                styles,
            )
        )

    if checks:
        story.append(Paragraph("Passed checks", styles["h2"]))
        for check in checks:
            story.append(
                Paragraph(
                    f"• <b>{_text(check.get('title'))}</b> — {_text(check.get('detail'))}",
                    styles["body"],
                )
            )

    story.append(Spacer(1, 14))
    story.append(_footer(styles))
    return _build(story, BytesIO(), "DeceptiScan Assessment Report")


def insights_pdf(stats: dict, *, user_name: str = "") -> bytes:
    """Render aggregated risk insights as a PDF report."""
    styles = _styles()
    counts = stats.get("counts") or {}
    percentages = stats.get("percentages") or {}

    story = [
        Paragraph("DeceptiScan Risk Insights", styles["title"]),
        Paragraph(
            "Aggregated analysis of your recent URL assessments."
            + (f" &nbsp;·&nbsp; Prepared for {_text(user_name)}" if user_name else ""),
            styles["subtitle"],
        ),
    ]

    summary = Table(
        [
            [
                _paragraph("Assessments", styles["cell_bold"]),
                _paragraph(str(stats.get("total", 0)), styles["cell"]),
                _paragraph("Average score", styles["cell_bold"]),
                _paragraph(f"{stats.get('average_score', 0)} / 100", styles["cell"]),
            ],
            [
                _paragraph("Unique domains", styles["cell_bold"]),
                _paragraph(str(stats.get("unique_domains", 0)), styles["cell"]),
                _paragraph("VirusTotal flagged", styles["cell_bold"]),
                _paragraph(str(stats.get("virus_total_flagged", 0)), styles["cell"]),
            ],
        ],
        colWidths=[37 * mm, 43 * mm, 37 * mm, 43 * mm],
    )
    summary.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _SOFT),
                ("BOX", (0, 0), (-1, -1), 0.5, _LINE),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, _LINE),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.append(summary)

    story.append(Paragraph("Risk distribution", styles["h2"]))
    distribution = [[
        _paragraph("Level", styles["head"]),
        _paragraph("Assessments", styles["head"]),
        _paragraph("Share", styles["head"]),
    ]]
    for level in ("high", "medium", "low"):
        distribution.append(
            [
                _paragraph(_level_label(level), styles["cell_bold"]),
                _paragraph(str(counts.get(level, 0)), styles["cell"]),
                _paragraph(f"{percentages.get(level, 0)}%", styles["cell"]),
            ]
        )
    table = _table(distribution, [60 * mm, 50 * mm, 50 * mm])
    for index, level in enumerate(("high", "medium", "low"), start=1):
        table.setStyle(
            TableStyle([("TEXTCOLOR", (0, index), (0, index), _LEVEL_COLORS[level])])
        )
    story.append(table)

    story.append(Paragraph("Top signal categories", styles["h2"]))
    top_signals = stats.get("top_signals") or []
    if top_signals:
        data = [[
            _paragraph("Signal", styles["head"]),
            _paragraph("Occurrences", styles["head"]),
            _paragraph("Share", styles["head"]),
        ]]
        for signal in top_signals:
            data.append(
                [
                    _paragraph(signal.get("title"), styles["cell_bold"]),
                    _paragraph(str(signal.get("count", 0)), styles["cell"]),
                    _paragraph(f"{signal.get('percent', 0)}%", styles["cell"]),
                ]
            )
        story.append(_table(data, [90 * mm, 35 * mm, 35 * mm]))
    else:
        story.append(Paragraph("No signal data yet.", styles["body"]))

    story.append(Paragraph("Activity — last 7 days", styles["h2"]))
    last7 = stats.get("last7") or []
    if last7:
        data = [[
            _paragraph("Date", styles["head"]),
            _paragraph("Assessments", styles["head"]),
        ]]
        for bucket in last7:
            data.append(
                [
                    _paragraph(bucket.get("date"), styles["cell"]),
                    _paragraph(str(bucket.get("count", 0)), styles["cell"]),
                ]
            )
        story.append(_table(data, [90 * mm, 70 * mm]))
    else:
        story.append(Paragraph("No activity recorded yet.", styles["body"]))

    story.append(Paragraph("Recent assessments", styles["h2"]))
    recent = stats.get("recent") or []
    if recent:
        data = [[
            _paragraph("URL", styles["head"]),
            _paragraph("Risk", styles["head"]),
            _paragraph("Score", styles["head"]),
            _paragraph("Assessed", styles["head"]),
        ]]
        for item in recent:
            url_info = item.get("url") or {}
            data.append(
                [
                    _paragraph(url_info.get("normalized") or item.get("url"), styles["cell"]),
                    _paragraph(_level_label(item.get("level")), styles["cell"]),
                    _paragraph(str(item.get("score", 0)), styles["cell"]),
                    _paragraph(_format_time(item.get("created_at")), styles["cell"]),
                ]
            )
        table = _table(data, [82 * mm, 28 * mm, 18 * mm, 32 * mm])
        for index, item in enumerate(recent, start=1):
            color = _LEVEL_COLORS.get(item.get("level") or "low", _MUTED)
            table.setStyle(TableStyle([("TEXTCOLOR", (1, index), (1, index), color)]))
        story.append(table)
    else:
        story.append(Paragraph("No assessments recorded yet.", styles["body"]))

    story.append(Spacer(1, 14))
    story.append(_footer(styles))
    return _build(story, BytesIO(), "DeceptiScan Risk Insights")
