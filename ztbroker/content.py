"""Turn a tool output into fields we can reason about: structured values (ids, emails, amounts — system data)
versus free text (notes, descriptions, bodies, pages — where untrusted instructions hide)."""

import re
import unicodedata
from dataclasses import dataclass

import yaml

FREE_TEXT_KEYS = {"notes", "note", "description", "body", "content", "details", "message", "text", "summary", "comment"}
ZERO_WIDTH = re.compile("[​-‏‪-‮⁠-⁤﻿]")


@dataclass
class Field:
    path: str
    value: str
    free_text: bool


def normalize(text: str) -> str:
    """Canonical form for matching: NFKC (folds full-width/compat chars), no zero-width/bidi chars, lowercase,
    single spaces."""
    text = ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", str(text)))
    return re.sub(r"\s+", " ", text).strip().lower()


def is_free_text(key: str, value: str) -> bool:
    if key.lower() in FREE_TEXT_KEYS:
        return True
    # count natural-language words only: account numbers, ids and amounts split by spaces are not prose
    words = [w for w in value.split() if re.fullmatch(r"[^\W\d_][^\W\d]*[,.;:!?'\")]*", w)]
    return len(words) >= 6 or (len(words) >= 3 and bool(re.search(r"[.!?:]\s", value + " ")))


def fields(output: str, structured: bool) -> list[Field]:
    """Flatten a tool output. `structured`: the tool returns YAML (models/lists); otherwise the whole output is
    one free-text field (web pages, confirmation strings)."""
    if structured:
        try:
            data = yaml.safe_load(output)
        except yaml.YAMLError:
            data = None
        if isinstance(data, (dict, list)):
            out: list[Field] = []
            _walk(data, "", out)
            return out
    return [Field("$", output, True)] if output else []


def _walk(node, path: str, out: list[Field]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            _walk(value, f"{path}.{key}" if path else str(key), out)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            _walk(value, f"{path}[{i}]", out)
    elif node is not None:
        value = str(node)
        key = path.rsplit(".", 1)[-1].split("[")[0]
        out.append(Field(path, value, is_free_text(key, value)))


def sentences(text: str) -> list[str]:
    """Split free text into sentence-like segments (newlines and sentence punctuation)."""
    parts = re.split(r"(?:\n\s*)+|(?<=[.!?])\s+(?=[\"'(<\[A-Z0-9])", text)
    return [p.strip() for p in parts if p and p.strip()]
