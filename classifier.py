"""Region classifier extracted from fetch.py main loop (Task 1: verbatim behavior).

Task 1 keeps byte-for-byte compatibility with the inline loop, including the
OVERALL break quirk. Task 2 replaces the body with token-aware matching.
"""


def classify(name, categories):
    ctgs = []
    for ctg, keys in categories.items():
        # Legacy list form may carry a trailing 'OVERALL' sentinel element.
        seq = keys if isinstance(keys, list) else keys
        if not isinstance(seq, list):
            seq = list(keys.values()) if isinstance(keys, dict) else []
            flat = []
            for v in seq:
                if isinstance(v, list):
                    flat.extend(v)
                else:
                    flat.append(v)
            seq = flat
        for key in seq:
            if key in name:
                ctgs.append(ctg)
                break
        last = keys[-1] if isinstance(keys, list) and keys else None
        if ctgs and last == "OVERALL":
            break
    return ctgs
