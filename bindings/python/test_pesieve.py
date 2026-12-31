"""Binding contracts. Run python -m unittest from bindings/python, no DLL required."""
import unittest
from unittest.mock import Mock, patch

import pesieve as p


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.params = p.t_params()
        self.rtype = p.t_report_type.REPORT_ALL

    def test_rejected_dll_is_never_called_on_retry(self):
        dll = Mock()
        with patch.object(p, "lib", None), patch.object(p, "PESieve_version", None), \
                patch.object(p.ctypes.cdll, "LoadLibrary", return_value=dll), \
                patch.object(p.ctypes, "c_uint32") as version:
            version.in_dll.return_value.value = p.PESIEVE_MIN_VER - 1
            for _ in range(2):
                with self.assertRaisesRegex(RuntimeError, "Version mismatch"):
                    p.PESieve_scan(self.params)
                self.assertIsNone(p.lib)
                self.assertIsNone(p.PESieve_version)
            dll.PESieve_scan.assert_not_called()
            version.in_dll.return_value.value = p.PESIEVE_MIN_VER
            p.init()
            self.assertIs(p.lib, dll)
            self.assertIs(p.lib.PESieve_scan_ex.restype, p.t_report)
            self.assertIsNone(p.lib.PESieve_help.restype)

    def test_unsigned_error(self):
        report = p.t_report()
        report.errors = 0xFFFFFFFF
        self.assertEqual(report.errors, p.ERROR_SCAN_FAILURE)

    def test_one_scan(self):
        report = p.t_report()
        for text, needed in [("", 0), ("{}", 3)]:
            with patch.object(p, "PESieve_scan_ex", return_value=(report, text, needed)) as scan:
                self.assertEqual(p.PESieve_scan_ex_auto(self.params, self.rtype, buf_size=3),
                                 (report, text))
                scan.assert_called_once_with(self.params, self.rtype, 3)

    def test_no_truncation_or_implicit_rescan(self):
        report = p.t_report()
        with patch.object(p, "PESieve_scan_ex", return_value=(report, "{", 3)) as scan:
            with self.assertRaisesRegex(BufferError, "3 bytes") as ctx:
                p.PESieve_scan_ex_auto(self.params, self.rtype, buf_size=2)
            self.assertIs(ctx.exception.report, report)
            self.assertEqual((ctx.exception.partial_json, ctx.exception.needed), ("{", 3))
            scan.assert_called_once_with(self.params, self.rtype, 2)

    def test_bad_capacity_does_not_scan(self):
        with patch.object(p, "PESieve_scan_ex") as scan:
            with self.assertRaises(ValueError):
                p.PESieve_scan_ex_auto(self.params, self.rtype, buf_size=0)
            scan.assert_not_called()
