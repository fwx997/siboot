"""Localization at display boundaries, including formatted failure details."""

import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from siboot import i18n


class ChinesePresentation(unittest.TestCase):
    def test_english_mode_keeps_messages_and_page(self):
        with patch.dict(os.environ, {"SIBOOT_TRIPLE": "0"}):
            self.assertEqual(i18n.text("Install"), "Install")
            self.assertEqual(i18n.page(b"const labels = /*__ZH_CN__*/ {};"), b"const labels = {};" )

    def test_templates_preserve_values_and_translate_nested_failures(self):
        with patch.dict(os.environ, {"SIBOOT_TRIPLE": "1"}):
            self.assertEqual(i18n.text("The download stopped at 1024 of 2048 bytes."),
                             "下载在 1024 / 2048 字节处中断。")
            self.assertEqual(i18n.text("task: failed: connection refused"), "任务失败：连接被拒绝")
            self.assertEqual(i18n.text("Signing 2 of 7"), "正在签名 2 / 7")
            self.assertEqual(i18n.text("\x1b[1mInstall\x1b[0m\nCancel"), "\x1b[1m安装\x1b[0m\n取消")

    def test_all_translations_keep_their_placeholder_count(self):
        for source, target in i18n.MESSAGES.items():
            with self.subTest(source=source):
                self.assertEqual(len(i18n.TOKEN.findall(source)), len(i18n.TOKEN.findall(target)))

    def test_json_catalog_is_safe_to_embed_and_has_no_actions(self):
        with patch.dict(os.environ, {"SIBOOT_TRIPLE": "1"}):
            data = i18n.page(b"/*__ZH_CN__*/ {}")
            self.assertEqual(i18n.page(b'<html lang="en">'), b'<html lang="zh-CN">')
        self.assertNotIn(b"</", data)
        self.assertEqual(json.loads(data)["Install"], "安装")
        self.assertNotIn("install", json.loads(data))


if __name__ == "__main__":
    unittest.main()
