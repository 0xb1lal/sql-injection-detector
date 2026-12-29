"""Text preprocessing shared by training and the service."""
import re
from urllib.parse import unquote_plus

_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_HEX = re.compile(r"\b0x[0-9a-f]+\b")
_NUM = re.compile(r"\d+")
_PUNCT_SPACE = re.compile(r"\s*([^\w\s])\s*")
_SPACE = re.compile(r"\s+")


def decode(text: str) -> str:
    """Resolve URL encoding such as %27 (twice, to handle double encoding)."""
    for _ in range(2):
        if not re.search(r"%[0-9a-fA-F]{2}", text):
            break
        text = unquote_plus(text)
    return text


def normalize(text: str) -> str:
    """Remove surface variation: letter case, inline comments, number values and spacing.

    Spaces around punctuation are dropped on purpose: attacks in the dataset are
    written like "  =  ", and the model must not memorize that artifact.
    """
    text = decode(str(text)).lower()
    text = _COMMENT.sub(" ", text)
    text = _HEX.sub("0", text)
    text = _NUM.sub("0", text)
    text = _PUNCT_SPACE.sub(r"\1", text)
    return _SPACE.sub(" ", text).strip()
