"""Builds web/js/lang-*.js from strings.py (the dashboard's own text) and
explanations.py (text NattoWok writes: findings, Internet doctor results,
router steps…), after checking them:
every row has all languages, placeholders match the English, and an
English string isn't given two different translations.

    python3 web/i18n/build.py
"""
import json
import os
import re
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from strings import LANGS, S  # noqa: E402
from explanations import S as EXPLANATIONS  # noqa: E402

NAMES = {"ms": "Bahasa Melayu", "zh-CN": "简体中文", "id": "Bahasa Indonesia", "ta": "தமிழ்"}
placeholders = lambda s: sorted(re.findall(r"\{[a-z0-9_]+\}", s, re.I))

errors = []
seen = {}
for row in S + EXPLANATIONS:
    if len(row) != 1 + len(LANGS):
        errors.append(f"wrong number of columns: {row[0]!r}")
        continue
    en, *tr = row
    for lang, text in zip(LANGS, tr):
        if not text.strip():
            errors.append(f"{lang}: empty translation for {en!r}")
        if placeholders(text) != placeholders(en):
            errors.append(f"{lang}: placeholders differ for {en!r}: {text!r}")
    if en in seen and seen[en] != tuple(tr):
        errors.append(f"two different translations for {en!r}")
    seen[en] = tuple(tr)
if errors:
    print("\n".join(errors))
    sys.exit(1)

out_dir = os.path.join(here, "..", "js")
for i, lang in enumerate(LANGS):
    entries = {en: tr[i] for en, tr in seen.items()}
    body = ",\n".join(f"  {json.dumps(k, ensure_ascii=False)}: {json.dumps(v, ensure_ascii=False)}" for k, v in entries.items())
    text = (
        '"use strict";\n'
        f"// {NAMES[lang]} translations of the dashboard. Generated from web/i18n/strings.py\n"
        "// by web/i18n/build.py; edit those, not this file.\n\n"
        f"registerLanguage({json.dumps(lang)}, {json.dumps(NAMES[lang], ensure_ascii=False)}, {{\n{body},\n}});\n"
    )
    with open(os.path.join(out_dir, f"lang-{lang}.js"), "w", encoding="utf-8") as f:
        f.write(text)
print(f"{len(seen)} strings in {len(LANGS)} languages")
