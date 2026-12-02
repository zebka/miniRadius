"""Pure-Python .xlsx reader/writer (no openpyxl, no C extensions).

Only what the portal needs: one sheet, inline strings, numbers and dates as
text. Uploads are hardened against Zip/XML bombs; every exported text cell is
neutralised against spreadsheet formula injection.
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

DEFAULT_LIMITS = {
    "xlsx_max_entries": 200,
    "xlsx_max_decompressed": 32 * 1024 * 1024,
    "xlsx_compression_ratio": 100,
    "xlsx_max_rows": 5000,
    "xlsx_max_cols": 30,
    "xlsx_max_cell_chars": 200,
}
ALLOWED_PARTS = ("[Content_Types].xml", "_rels/.rels", "docProps/",
                 "xl/workbook.xml", "xl/_rels/workbook.xml.rels",
                 "xl/styles.xml", "xl/sharedStrings.xml", "xl/worksheets/",
                 "xl/theme/")
_DANGEROUS_XML = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.I)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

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


def _limit(limits, name: str) -> int:
    if limits is None:
        return DEFAULT_LIMITS[name]
    if isinstance(limits, dict):
        return int(limits.get(name, DEFAULT_LIMITS[name]))
    return int(getattr(limits, name, DEFAULT_LIMITS[name]))


def safe_cell(value) -> str | None | int | float | bool:
    """Prefix formula-looking text with an apostrophe before any export."""
    if isinstance(value, bool) or isinstance(value, (int, float)) or value is None:
        return value
    text = str(value)
    if not text:
        return text
    stripped = text.lstrip(" \u00a0")
    if stripped and stripped[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def col_letter(index: int) -> str:
    letters = ""
    index += 1
    while index > 0:
        index, rem = divmod(index - 1, 26)
        letters = chr(65 + rem) + letters
    return letters


def _cell(ref: str, value) -> str:
    value = safe_cell(value)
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


def _check_zip(zf: zipfile.ZipFile, limits) -> None:
    infos = zf.infolist()
    if len(infos) > _limit(limits, "xlsx_max_entries"):
        raise ValueError("فایل xlsx دارای.entryهای بیش از حد مجاز است.")
    total = 0
    for info in infos:
        name = info.filename
        if (name.startswith("/") or "\\" in name or ".." in name.split("/")
                or not name.startswith(ALLOWED_PARTS)):
            raise ValueError("ساختار فایل xlsx نامعتبر است.")
        total += info.file_size
        if total > _limit(limits, "xlsx_max_decompressed"):
            raise ValueError("حجم بازشدهٔ فایل xlsx بیش از حد مجاز است.")
        ratio = _limit(limits, "xlsx_compression_ratio")
        if ratio > 0 and info.compress_size > 0 and info.file_size > info.compress_size * ratio:
            raise ValueError("فایل xlsx مشکوک به حملهٔ فشردهسازی است.")


def _safe_xml(data: bytes) -> bytes:
    if _DANGEROUS_XML.search(data):
        raise ValueError("فایل xlsx حاوی موجودیت XML خطرناک است.")
    return data


def read_xlsx(data: bytes, limits=None, max_bytes: int | None = None) -> list[list[str]]:
    """Read the first worksheet with strict Zip/XML bomb guards."""
    if max_bytes and len(data) > max_bytes:
        raise ValueError("حجم فایل بیش از حد مجاز است.")
    if len(data) > _limit(limits or DEFAULT_LIMITS, "xlsx_max_decompressed"):
        raise ValueError("حجم فایل بیش از حد مجاز است.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError("فایل xlsx معتبر نیست.") from exc
    with zf:
        _check_zip(zf, limits)
        names = set(zf.namelist())
        shared: list[str] = []
        if "xl/sharedStrings.xml" in names:
            root = ET.fromstring(_safe_xml(zf.read("xl/sharedStrings.xml")))
            for si in root.findall(f"{{{NS_MAIN}}}si"):
                shared.append(_text(si))
            if len(shared) > _limit(limits, "xlsx_max_rows") * _limit(limits, "xlsx_max_cols"):
                raise ValueError("تعداد سلولهای فایل xlsx بیش از حد مجاز است.")
        sheet_name = "xl/worksheets/sheet1.xml"
        if sheet_name not in names:
            candidates = sorted(n for n in names if n.startswith("xl/worksheets/sheet"))
            if not candidates:
                raise ValueError("شیت در فایل xlsx پیدا نشد.")
            sheet_name = candidates[0]
        root = ET.fromstring(_safe_xml(zf.read(sheet_name)))
        rows: dict[int, dict[int, str]] = {}
        max_rows = _limit(limits, "xlsx_max_rows")
        max_cols = _limit(limits, "xlsx_max_cols")
        max_chars = _limit(limits, "xlsx_max_cell_chars")
        for row in root.iter(f"{{{NS_MAIN}}}row"):
            r_num = int(row.get("r") or (len(rows) + 1))
            if r_num > max_rows:
                raise ValueError("تعداد ردیفهای فایل xlsx بیش از حد مجاز است.")
            cells = rows.setdefault(r_num, {})
            next_col = 0
            for cell in row.findall(f"{{{NS_MAIN}}}c"):
                ref = cell.get("r") or ""
                match = _COL_RE.match(ref)
                col_idx = _col_index(match.group(1)) if match else next_col
                next_col = col_idx + 1
                if col_idx >= max_cols:
                    raise ValueError("تعداد ستونهای فایل xlsx بیش از حد مجاز است.")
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
                if len(value) > max_chars:
                    raise ValueError("متن یک سلول بیش از حد مجاز است.")
                cells[col_idx] = value
        if not rows:
            return []
        width = min(max_cols, max(max(c) for c in rows.values()) + 1)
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
        writer.writerow([safe_cell(value) for value in row])
    return ("\ufeff" + buffer.getvalue()).encode("utf-8")


def read_csv(data: bytes, max_bytes: int | None = None) -> list[list[str]]:
    import csv

    if max_bytes and len(data) > max_bytes:
        raise ValueError("حجم فایل بیش از حد مجاز است.")
    text = data.decode("utf-8-sig", "replace")
    return [list(row) for row in csv.reader(io.StringIO(text)) if any(cell.strip() for cell in row)]
