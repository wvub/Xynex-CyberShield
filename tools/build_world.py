"""Rebuilds the two files behind the world map. Run it now and then to pick up address changes:

    python tools/build_world.py

- cybershield/geo.xz: which country each IPv4 range is registered in.
- cybershield/static/world.json: the map itself, as rows of cells that each belong to a country.
"""
import array
import csv
import io
import json
import lzma
import math
import sys
import tarfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent / "cybershield"
COLUMNS, LAT_TOP, LAT_BOTTOM, CENTRE = 400, 83.7, -56.0, 11.0  # centred so that no country is cut in two

# Territories the map draws as part of another country: (drawn as, west, south, east, north, code)
SPLIT = [("FR", -55, 2, -51, 6, "GF"), ("FR", -62, 15.7, -61, 16.6, "GP"), ("FR", -61.3, 14.3, -60.7, 15, "MQ"),
         ("FR", 55, -21.5, 56, -20.8, "RE"), ("FR", 44.9, -13.1, 45.4, -12.5, "YT"),
         ("NL", -69, 11.9, -62, 18, "BQ")]
NO_CODE = {"Somaliland": "SO", "N. Cyprus": "CY", "Kosovo": "XK"}
# Places too small for the map data: (longitude, latitude)
POINTS = {"GI": (-5.35, 36.14), "TV": (179.2, -8.5), "TK": (-171.8, -9.2), "CC": (96.8, -12.2), "CX": (105.6, -10.5),
          "GF": (-53, 4), "GP": (-61.5, 16.2), "MQ": (-61, 14.6), "RE": (55.5, -21.1), "YT": (45.1, -12.8),
          "BQ": (-68.3, 12.2), "SJ": (16, 78.5), "BV": (3.4, -54.4), "UM": (-176.6, 0.2)}


def package(name: str, member: str) -> tuple[bytes, str]:
    info = httpx.get(f"https://registry.npmjs.org/{name}/latest").raise_for_status().json()
    body = httpx.get(info["dist"]["tarball"], timeout=120).raise_for_status().content
    with tarfile.open(fileobj=io.BytesIO(body)) as tar:
        return tar.extractfile(f"package/{member}").read(), info["version"]


def flatten(ranges) -> tuple[list[int], list[str]]:
    """Turn ranges that may nest into plain starts, each running up to the next. The narrowest range wins."""
    edges = []
    for number, (first, last, code) in enumerate(ranges):
        edges += [(first, 1, number, last - first, code), (last + 1, 0, number, last - first, code)]
    starts, countries, open_ranges = [0], [""], {}
    edges.sort()
    for i, (at, opens, number, size, code) in enumerate(edges):
        if opens:
            open_ranges[number] = (size, number, code)
        else:
            del open_ranges[number]
        if i + 1 < len(edges) and edges[i + 1][0] == at:
            continue
        country = min(open_ranges.values())[2] if open_ranges else ""
        if country != countries[-1] and at < 2 ** 32:
            starts.append(at)
            countries.append(country)
    return starts, countries


def build_ranges() -> None:
    body, version = package("@ip-location-db/geo-whois-asn-country", "geo-whois-asn-country-ipv4-num.csv")
    starts, countries = flatten((int(first), int(last), code) for first, last, code in csv.reader(io.StringIO(body.decode())))
    codes = sorted(set(countries))
    index = {code: i for i, code in enumerate(codes)}
    date = version.split(".")[-1][:8]
    head = json.dumps({"date": f"{date[:4]}-{date[4:6]}-{date[6:]}", "codes": codes, "ranges": len(starts)})
    packed = array.array("I", starts)
    if sys.byteorder == "big":
        packed.byteswap()
    raw = packed.tobytes()
    planes = b"".join(raw[i::4] for i in range(4))  # like bytes together compress far better
    data = head.encode() + b"\n" + planes + bytes(index[c] for c in countries)
    (ROOT / "geo.xz").write_bytes(lzma.compress(data, preset=9 | lzma.PRESET_EXTREME))
    print(f"geo.xz: {len(starts):,} ranges, {len(codes) - 1} countries, dated {date}")


def equal_earth(lon: float, lat: float) -> tuple[float, float]:
    """Equal Earth projection, so a country's size on the map is its real size."""
    t = math.asin(math.sqrt(3) / 2 * math.sin(math.radians(lat)))
    a1, a2, a3, a4 = 1.340264, -0.081106, 0.000893, 0.003796
    slope = 9 * a4 * t ** 8 + 7 * a3 * t ** 6 + 3 * a2 * t ** 2 + a1
    return (2 * math.sqrt(3) * math.radians(lon) * math.cos(t) / (3 * slope),
            a4 * t ** 9 + a3 * t ** 7 + a2 * t ** 3 + a1 * t)


def build_map() -> None:
    topology = json.loads(package("world-atlas", "countries-50m.json")[0])
    alpha2 = {row[2]: row[0] for row in json.loads(package("i18n-iso-countries", "codes.json")[0])}
    (sx, sy), (tx, ty) = topology["transform"]["scale"], topology["transform"]["translate"]
    arcs = []
    for arc in topology["arcs"]:
        x = y = 0
        points = []
        for dx, dy in arc:
            x, y = x + dx, y + dy
            points.append((x * sx + tx, y * sy + ty))
        arcs.append(points)

    def ring(indexes):
        points = []
        for i in indexes:
            points += (arcs[i] if i >= 0 else arcs[~i][::-1])[1 if points else 0:]
        # Shapes that cross the date line jump by 360 degrees there. Let them run past 180 instead.
        turns, out = 0, points[:1]
        for (before, _), (lon, lat) in zip(points, points[1:]):
            turns += (lon - before < -180) - (lon - before > 180)
            out.append((lon + 360 * turns, lat))
        return out

    width = 2 * equal_earth(180, 0)[0]
    top, bottom = equal_earth(0, LAT_TOP)[1], equal_earth(0, LAT_BOTTOM)[1]
    rows = round(COLUMNS * (top - bottom) / width)

    def latitude(row):
        target, low, high = top - (row + .5) / rows * (top - bottom), LAT_BOTTOM, LAT_TOP
        for _ in range(40):
            middle = (low + high) / 2
            low, high = (middle, high) if equal_earth(0, middle)[1] < target else (low, middle)
        return low

    lats = [latitude(row) for row in range(rows)]
    grid = [[""] * COLUMNS for _ in range(rows)]

    def cell(lon, lat):
        x, y = equal_earth((lon - CENTRE + 180) % 360 - 180, lat)
        return min(rows - 1, int((top - y) / (top - bottom) * rows)), int((x / width + .5) * COLUMNS)

    drawn = set()
    centres = dict(POINTS)
    for shape in topology["objects"]["countries"]["geometries"]:
        name = shape["properties"]["name"]
        country = alpha2.get(shape.get("id", "")) or NO_CODE.get(name)
        if not country or country == "AQ":
            continue
        polygons = shape["arcs"] if shape["type"] == "MultiPolygon" else [shape["arcs"]]
        largest = 0
        for polygon in polygons:
            rings = [ring(r) for r in polygon]
            outer = rings[0]
            west, east = min(p[0] for p in outer), max(p[0] for p in outer)
            south, north = min(p[1] for p in outer), max(p[1] for p in outer)
            code = next((s[5] for s in SPLIT if s[0] == country and s[1] <= west and east <= s[3]
                         and s[2] <= south and north <= s[4]), country)
            size = (east - west) * (north - south)
            if code == country and size > largest:
                largest = size
                centres[country] = ((west + east) / 2, (south + north) / 2)
            for row, lat in enumerate(lats):
                if not south <= lat <= north:
                    continue
                crossings = sorted(
                    a[0] + (lat - a[1]) / (b[1] - a[1]) * (b[0] - a[0])
                    for r in rings for a, b in zip(r, r[1:] + r[:1]) if (a[1] > lat) != (b[1] > lat))
                half = equal_earth(180, lat)[0]
                for column in range(COLUMNS):
                    lon = ((column + .5) / COLUMNS - .5) * width / half * 180
                    if abs(lon) > 180:
                        continue
                    lon = (lon + CENTRE + 180) % 360 - 180
                    if any(sum(c <= lon + turn for c in crossings) % 2 for turn in (-360, 0, 360)):
                        grid[row][column] = code
                        drawn.add(code)
    # Everywhere else gets one cell, on the nearest spot that would not wipe out another tiny place.
    taken = set()
    for code, place in sorted(centres.items()):
        if code in drawn:
            continue
        row, column = cell(*place)
        count = {c: sum(r.count(c) for r in grid) for c in {grid[y][x] for y in range(max(0, row - 2), min(rows, row + 3))
                                                         for x in range(max(0, column - 2), min(COLUMNS, column + 3))}}
        spots = sorted((dy * dy + dx * dx, row + dy, column + dx) for dy in range(-2, 3) for dx in range(-2, 3)
                       if 0 <= row + dy < rows and 0 <= column + dx < COLUMNS)
        _, y, x = next(s for s in spots if (s[1], s[2]) not in taken and (not grid[s[1]][s[2]] or count[grid[s[1]][s[2]]] > 3))
        grid[y][x] = code
        taken.add((y, x))

    codes = sorted({c for r in grid for c in r if c})
    index = {code: i for i, code in enumerate(codes)}
    runs = []  # per row: [column, country, length, ...]
    for r in grid:
        line, x = [], 0
        while x < COLUMNS:
            start = x
            while x < COLUMNS and r[x] == r[start]:
                x += 1
            if r[start]:
                line += [start, index[r[start]], x - start]
        runs.append(line)
    text = json.dumps({"columns": COLUMNS, "codes": codes, "rows": runs}, separators=(",", ":"))
    (ROOT / "static" / "world.json").write_text(text, "utf-8")
    print(f"world.json: {COLUMNS} x {rows} cells, {len(codes)} countries, {len(text):,} bytes")


if __name__ == "__main__":
    build_ranges()
    build_map()
