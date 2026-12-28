"""Base64 helpers, the single implementation for the whole project."""

import base64
import binascii

__all__ = ["b64decodes", "b64decodes_safe", "b64encodes", "b64encodes_safe"]


def b64encodes(s: str) -> str:
    return base64.b64encode(s.encode("utf-8")).decode("utf-8")


def b64encodes_safe(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode("utf-8")).decode("utf-8")


def b64decodes(s: str) -> str:
    # Accept both alphabets: normalize urlsafe '-'/'_' to '+'/'/' first.
    normalized = s.replace("-", "+").replace("_", "/")
    ss = normalized + "=" * ((4 - len(normalized) % 4) % 4)
    try:
        return base64.b64decode(ss.encode("utf-8")).decode("utf-8")
    except UnicodeDecodeError:
        raise
    except binascii.Error:
        raise


def b64decodes_safe(s: str) -> str:
    ss = s + "=" * ((4 - len(s) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(ss.encode("utf-8")).decode("utf-8")
    except UnicodeDecodeError:
        raise
    except binascii.Error:
        raise
