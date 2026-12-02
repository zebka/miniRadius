import io
import unittest
import zipfile

from app import xlsx


def zip_with_sheet(sheet_xml: str, extra: dict[str, bytes] | None = None) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    return buffer.getvalue()


class XlsxSafetyTest(unittest.TestCase):
    def test_formula_injection_neutralised_in_both_formats(self):
        payload = [["name", "note"], ["ali", "=HYPERLINK(\"http://evil\")"],
                   ["bob", "+1+1"], ["carol", "@SUM(A1)"], ["dave", "\tcmd"]]
        csv_data = xlsx.write_csv(payload)
        self.assertIn("'=HYPERLINK".encode(), csv_data)
        self.assertIn("'+1+1".encode(), csv_data)
        xlsx_data = xlsx.write_xlsx(payload)
        parsed = xlsx.read_xlsx(xlsx_data)
        self.assertTrue(parsed[1][1].startswith("'"))
        self.assertTrue(parsed[2][1].startswith("'"))
        self.assertTrue(parsed[3][1].startswith("'"))

    def test_file_size_cap(self):
        with self.assertRaises(ValueError):
            xlsx.read_xlsx(b"x" * 1025, max_bytes=1024)

    def test_zip_bomb_ratio_and_decompressed_cap(self):
        bomb = zip_with_sheet(
            '<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>'
            + "A" * 200000 + "</t></is></c></row></sheetData></worksheet>")
        with self.assertRaises(ValueError):
            xlsx.read_xlsx(bomb, {"xlsx_compression_ratio": 50})
        big = zip_with_sheet(
            '<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>'
            + "B" * 5000 + "</t></is></c></row></sheetData></worksheet>")
        with self.assertRaises(ValueError):
            xlsx.read_xlsx(big, {"xlsx_max_decompressed": 1000})

    def test_dangerous_xml_doctype_rejected(self):
        data = zip_with_sheet(
            '<?xml version="1.0"?><!DOCTYPE worksheet [<!ENTITY x "boom">]>'
            '<worksheet><sheetData/></worksheet>')
        with self.assertRaises(ValueError):
            xlsx.read_xlsx(data)

    def test_entry_count_path_and_row_caps(self):
        many = zip_with_sheet("<worksheet><sheetData/></worksheet>",
                              {f"xl/extra{i}.xml": b"x" for i in range(10)})
        with self.assertRaises(ValueError):
            xlsx.read_xlsx(many, {"xlsx_max_entries": 5})
        traversal = zip_with_sheet("<worksheet><sheetData/></worksheet>",
                                   {"xl/../../evil.xml": b"x"})
        with self.assertRaises(ValueError):
            xlsx.read_xlsx(traversal)
        far_row = zip_with_sheet(
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData><row r="5001"><c r="A5001" t="inlineStr">'
            '<is><t>x</t></is></c></row></sheetData></worksheet>')
        with self.assertRaises(ValueError):
            xlsx.read_xlsx(far_row, {"xlsx_max_rows": 5000})

    def test_normal_roundtrip_still_works(self):
        rows = [["username", "base_gb"], ["ali", "30"]]
        self.assertEqual(xlsx.read_xlsx(xlsx.write_xlsx(rows)), rows)


if __name__ == "__main__":
    unittest.main()
