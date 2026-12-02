"""Pure-Python .xlsx reader/writer (no openpyxl, no C extensions).

Only what the portal needs: one sheet, inline strings, numbers and dates as
text.  The generated file opens in Excel, LibreOffice and Google Sheets.
"""

from __future__ import annotations

import io
import re
import zipfile
from datetime import date, datetime
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

_CONTENT_TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
</Types>"""

_ROOT_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"""

_WORKBOOK_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>"""

_STYLES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>
  <fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>
  <borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>
  <cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>
</styleSheet>"""

_COL_RE = re.compile(r"([A-Z]+)(\d+)")


def col_letter(index: int) -> str:
    letters = ""
    index += 1
    while index > 0:
        index, rem = divmod(index - 1, 26)
        letters = chr(65 + rem) + letters
    return letters


def _cell(ref: str, value) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, bool):
        return f'<c r="{ref}" t="b"><v>{1 if value else 0}</v></c>'
    if isinstance(value, (int, float)):
        return f'<c r="{ref}"><v>{value}</v></c>'
    if isinstance(value, (datetime, date)):
        value = value.isoformat()
    return (f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">'
            f'{escape(str(value))}</t></is></c>')


def write_xlsx(rows: list[list], sheet_name: str = "Sheet1", header: bool = True) -> bytes:
    sheet_name = re.sub(r"[\\/*?:\[\]]", "_", sheet_name or "Sheet1")[:31]
    xml_rows = []
    for r_idx, row in enumerate(rows, start=1):
        cells = "".join(_cell(f"{col_letter(c_idx)}{r_idx}", value)
                        for c_idx, value in enumerate(row))
        style = ' s="1"' if header and r_idx == 1 else ""
        xml_rows.append(f'<row r="{r_idx}"{style}>{cells}</row>')
    sheet = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<worksheet xmlns="{NS_MAIN}"><sheetData>{"".join(xml_rows)}</sheetData></worksheet>'
    )
    workbook = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<workbook xmlns="{NS_MAIN}" xmlns:r="{NS_REL}">'
        f'<sheets><sheet name="{escape(sheet_name)}" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", _CONTENT_TYPES)
        zf.writestr("_rels/.rels", _ROOT_RELS)
        zf.writestr("xl/workbook.xml", workbook)
        zf.writestr("xl/_rels/workbook.xml.rels", _WORKBOOK_RELS)
        zf.writestr("xl/styles.xml", _STYLES)
        zf.writestr("xl/worksheets/sheet1.xml", sheet)
    return buffer.getvalue()


def _text(node) -> str:
    return "".join(node.itertext()) if node is not None else ""


def read_xlsx(data: bytes) -> list[list[str]]:
    """Read the first worksheet. Strings/numbers become str; blanks stay ''."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError("فایل xlsx معتبر نیست.") from exc
    with zf:
        names = set(zf.namelist())
        shared: list[str] = []
        if "xl/sharedStrings.xml" in names:
            root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in root.findall(f"{{{NS_MAIN}}}si"):
                shared.append(_text(si))
        sheet_name = "xl/worksheets/sheet1.xml"
        if sheet_name not in names:
            candidates = sorted(n for n in names if n.startswith("xl/worksheets/sheet"))
            if not candidates:
                raise ValueError("شیت در فایل xlsx پیدا نشد.")
            sheet_name = candidates[0]
        root = ET.fromstring(zf.read(sheet_name))
        rows: dict[int, dict[int, str]] = {}
        for row in root.iter(f"{{{NS_MAIN}}}row"):
            r_num = int(row.get("r") or (max(rows) + 1 if rows else 1))
            cells = rows.setdefault(r_num, {})
            next_col = 0
            for cell in row.findall(f"{{{NS_MAIN}}}c"):
                ref = cell.get("r") or ""
                match = _COL_RE.match(ref)
                col_idx = _col_index(match.group(1)) if match else next_col
                next_col = col_idx + 1
                ctype = cell.get("t")
                value = ""
                if ctype == "inlineStr":
                    value = _text(cell.find(f"{{{NS_MAIN}}}is"))
                elif ctype == "s":
                    v = cell.find(f"{{{NS_MAIN}}}v")
                    idx = int(_text(v) or 0)
                    value = shared[idx] if 0 <= idx < len(shared) else ""
                elif ctype == "b":
                    value = "1" if _text(cell.find(f"{{{NS_MAIN}}}v")) == "1" else "0"
                elif ctype == "str":
                    value = _text(cell.find(f"{{{NS_MAIN}}}v"))
                else:
                    raw = _text(cell.find(f"{{{NS_MAIN}}}v"))
                    if raw.endswith(".0"):
                        raw = raw[:-2]
                    value = raw
                cells[col_idx] = value
        if not rows:
            return []
        width = max(max(c) for c in rows.values()) + 1
        return [[cells.get(i, "") for i in range(width)] for _, cells in sorted(rows.items())]


def _col_index(letters: str) -> int:
    index = 0
    for ch in letters:
        index = index * 26 + (ord(ch) - 64)
    return index - 1


# ------------------------------------------------------------------ CSV (BOM)
def write_csv(rows: list[list]) -> bytes:
    import csv

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    for row in rows:
        writer.writerow(row)
    return ("\ufeff" + buffer.getvalue()).encode("utf-8")


def read_csv(data: bytes) -> list[list[str]]:
    import csv

    text = data.decode("utf-8-sig", "replace")
    return [list(row) for row in csv.reader(io.StringIO(text)) if any(cell.strip() for cell in row)]
