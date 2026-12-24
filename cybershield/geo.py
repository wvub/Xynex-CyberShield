"""Which country an IPv4 address is registered in, from geo.xz (see tools/build_world.py).

That is where the network is registered, not who is behind an attack: attackers use rented and
hacked machines everywhere.
"""
import array
import ipaddress
import json
import lzma
import sys
from bisect import bisect_right
from functools import cache
from pathlib import Path


@cache
def _load():
    head, _, body = lzma.decompress((Path(__file__).parent / "geo.xz").read_bytes()).partition(b"\n")
    head = json.loads(head)
    n = head["ranges"]
    raw = bytearray(4 * n)
    for i in range(4):
        raw[i::4] = body[i * n:(i + 1) * n]
    starts = array.array("I", bytes(raw))
    if sys.byteorder == "big":
        starts.byteswap()
    return head["date"], head["codes"], starts, body[4 * n:]


def data_date() -> str:
    return _load()[0]


def country(host: str) -> str:
    """Two-letter country code, or "" for unknown, IPv6 and anything that is not an address."""
    try:
        number = int(ipaddress.IPv4Address(host))
    except ValueError:
        return ""
    _, codes, starts, index = _load()
    return codes[index[bisect_right(starts, number) - 1]]


@cache
def address_counts() -> dict[str, int]:
    """How many IPv4 addresses each country has in total."""
    _, codes, starts, index = _load()
    counts = dict.fromkeys(codes, 0)
    for i, start in enumerate(starts):
        counts[codes[index[i]]] += (starts[i + 1] if i + 1 < len(starts) else 2 ** 32) - start
    del counts[""]
    return counts
