"""CWE families: which weakness ids count as "the same kind of bug"."""

from __future__ import annotations

# CWE families. A CWE may sit in several; two CWEs match if they share a family.
CWE_FAMILIES: dict[str, set[int]] = {
    "query-injection": {89, 564, 943, 74, 20},
    "command-injection": {78, 77, 88, 74, 20},
    "code-injection": {94, 95, 917, 1336, 74},
    "xss": {79, 80, 83, 116, 74},
    "access-control": {284, 285, 639, 862, 863, 566, 269, 306, 287, 425, 1220},
    "authentication": {287, 306, 288, 290, 1390, 307, 347, 345},
    "session": {613, 384, 1004, 614, 539},
    "path-traversal": {22, 23, 35, 36, 73, 98},
    "hardcoded-secret": {798, 259, 321, 547, 522},
    "weak-crypto": {326, 327, 328, 916, 759, 760},
    "weak-randomness": {330, 331, 334, 335, 338, 340},
    "info-exposure": {200, 201, 209, 212, 312, 319, 359, 532, 538},
    "ssrf": {918},
    "open-redirect": {601},
    "deserialization": {502},
    "mass-assignment": {915},
    "xxe": {611, 776},
    "prototype-pollution": {1321, 915},
    "resource-exhaustion": {400, 770, 1333, 407},
    "timing": {208, 385},
    "file-upload": {434, 351},
    "tls": {295, 297, 599},
    "cors": {942, 346},
}


def families(cwe: int) -> set[str]:
    found = {name for name, ids in CWE_FAMILIES.items() if cwe in ids}
    return found or {f"cwe-{cwe}"}


def primary_family(cwe: int) -> str:
    """One family name per CWE for reporting: the most specific (smallest) family wins."""
    names = families(cwe)
    return min(names, key=lambda n: (len(CWE_FAMILIES.get(n, ())), n))


def same_family(a: int, b: int) -> bool:
    return a == b or bool(families(a) & families(b))
