"""Chinese presentation text; protocol values and answers keep their originals."""

import json
import os
import pkgutil
import re

MESSAGES = json.loads(pkgutil.get_data(__package__, "zh_CN.json"))
TOKEN = re.compile(r"%(?:[-+ #0]*\d*(?:\.\d+)?)[diouxXeEfFgGcrs]")
ANSI = re.compile(r"(\x1b\[[0-9;]*m)")


def pattern(source):
    pieces, offset = [], 0
    for match in TOKEN.finditer(source):
        pieces.extend((re.escape(source[offset:match.start()]), r"([\s\S]*?)"))
        offset = match.end()
    pieces.append(re.escape(source[offset:]))
    return re.compile("^" + "".join(pieces) + "$")


TEMPLATES = sorted(((key, value) for key, value in MESSAGES.items() if TOKEN.search(key)),
                   key=lambda entry: len(TOKEN.sub("", entry[0])), reverse=True)
PATTERNS = [(pattern(key), value) for key, value in TEMPLATES]


def translate(text, depth=0):
    if not isinstance(text, str) or not text or depth > 3:
        return text
    if text in MESSAGES:
        return MESSAGES[text]
    for regex, target in PATTERNS:
        match = regex.fullmatch(text)
        if match is None:
            continue
        values = iter(translate(value, depth + 1) for value in match.groups())
        return TOKEN.sub(lambda token: next(values), target)
    return text


def text(value):
    if os.environ.get("SIBOOT_TRIPLE") != "1":
        return value
    return "".join(part if ANSI.fullmatch(part) else translate_lines(part) for part in ANSI.split(str(value)))


def translate_lines(value):
    translated = translate(value)
    if translated != value:
        return translated
    return "\n".join(translate(line) for line in value.split("\n"))


def page(data):
    catalog = MESSAGES if os.environ.get("SIBOOT_TRIPLE") == "1" else {}
    if catalog:
        data = data.replace(b'<html lang="en">', b'<html lang="zh-CN">')
    encoded = json.dumps(catalog, ensure_ascii=False).replace("</", "<\\/").encode("utf8")
    return data.replace(b"/*__ZH_CN__*/ {}", encoded)
