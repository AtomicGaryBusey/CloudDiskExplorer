"""How the GUI's file viewer reads text (frontend/src/text.ts), run as it is by Node. Skipped where Node cannot run TypeScript."""

import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest

MODULE = Path(__file__).resolve().parent.parent / "frontend" / "src" / "text.ts"
RUN = """
import { readFileSync } from "node:fs";
const { decodeText, ENCODINGS } = await import(process.argv[1]);
const asked = JSON.parse(readFileSync(0, "utf-8"));
console.log(JSON.stringify(asked.map(([data, cut, chosen]) => decodeText(new Uint8Array(Buffer.from(data, "base64")), cut, chosen))
  .concat(ENCODINGS.map(([id]) => new TextDecoder(id).encoding))));
"""


def _node(asked: list) -> list:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is not installed")
    version = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=60).stdout
    if tuple(int(part) for part in version.strip().lstrip("v").split(".")[:2]) < (22, 18):
        pytest.skip(f"Node {version.strip()} does not run TypeScript")
    data = json.dumps([[base64.b64encode(raw).decode(), cut, chosen] for raw, cut, chosen in asked])
    done = subprocess.run([node, "--input-type=module", "-e", RUN, MODULE.as_uri()], input=data, capture_output=True, text=True,
                          encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_text_is_read_in_the_encoding_that_its_bytes_tell_or_that_was_chosen():
    latin, korean = "Report of 3 May:\r\n\tcafé", "안녕하세요, 보고서"
    cases = [
        (latin.encode(), False, "", latin, "UTF-8"),
        (latin.encode("utf-8-sig"), False, "", latin, "UTF-8 (with a byte order mark)"),
        (b"\xff\xfe" + korean.encode("utf-16-le"), False, "", korean, "UTF-16 LE (with a byte order mark)"),
        (b"\xfe\xff" + korean.encode("utf-16-be"), False, "", korean, "UTF-16 BE (with a byte order mark)"),
        (latin.encode("cp1252"), False, "", latin, "Windows-1252 (not valid UTF-8)"),
        (latin.encode("utf-16-le"), False, "", latin, "UTF-16 LE (no byte order mark: told from its zero bytes)"),
        (latin.encode("utf-16-be"), False, "", latin, "UTF-16 BE (no byte order mark: told from its zero bytes)"),
        (korean.encode("utf-16-le"), False, "utf-16le", korean, "UTF-16 LE, as chosen"),
        ("Привет".encode("cp1251"), False, "windows-1251", "Привет", "Windows-1251 (Cyrillic), as chosen"),
        (b"", False, "", "", "UTF-8"),
        # numbers of two bytes, and text with zeros in it, are not taken for UTF-16
        (bytes((1, 0, 2, 0, 3, 0)), False, "", "\x01\0\x02\0\x03\0", "UTF-8"),
        (b"a\0\0b", False, "", "a\0\0b", "UTF-8"),
        # cut at the viewer's limit, in the middle of a character: what is there is still UTF-8
        ("éé".encode()[:-1], True, "", "é", "UTF-8"),
        ("éé".encode()[:-1], False, "", "Ã©Ã", "Windows-1252 (not valid UTF-8)"),
        (latin.encode("utf-16-le")[:-1], True, "", latin[:-1], "UTF-16 LE (no byte order mark: told from its zero bytes)"),
    ]
    answers = _node([case[:3] for case in cases] + [(b"ab\xff", False, "utf-8")])
    for (raw, cut, chosen, text, encoding), answer in zip(cases, answers):
        assert answer == {"text": text, "encoding": encoding}, (raw, cut, chosen)
    wrong = answers[len(cases)]
    assert wrong["text"] == "ab\ufffd" and "some of its bytes are not valid" in wrong["encoding"]
    names = answers[len(cases) + 1:]
    assert len(names) == len(set(names)) == 17                  # each is one that the browser knows, and another
