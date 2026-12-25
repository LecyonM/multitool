#!/usr/bin/env python3
"""Génère les données de la carte de Multitool à partir de Natural Earth (domaine public, https://www.naturalearthdata.com).

    pip install shapely
    python3 scripts/build-geomap-data.py [--cache DOSSIER]

Les fichiers GeoJSON (Natural Earth 5.1.2, dépôt nvkelso/natural-earth-vector) sont téléchargés une seule fois dans le dossier de cache
(par défaut `scripts/.geomap-cache`, ignoré par git), puis deux fichiers sont écrits :

- `ui/js/geomap-places.js` : villes (noms français, importance, niveau de zoom d'apparition) et noms de pays. Chargé avec la page.
- `ui/js/geomap-detail.js` : côtes, lacs, frontières et régions au 1:10 m, découpés en tuiles de 10° pour ne dessiner que ce qui est
  visible. Chargé à la demande, quand on zoome (voir `geomap.js`).

Projection de la carte : x = longitude + 180, y = 90 − latitude (équirectangulaire), comme `geomap-data.js` (fond mondial 1:50 m).
"""
import argparse
import json
import pathlib
import sys
import urllib.request

import shapely
from shapely.affinity import affine_transform
from shapely.geometry import LineString, MultiLineString, MultiPolygon, Polygon, box, shape
from shapely.ops import unary_union
from shapely.strtree import STRtree

TAG = "v5.1.2"
URL = "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/%s/geojson/%s.geojson"
ROOT = pathlib.Path(__file__).resolve().parent.parent

TILE = 10.0  # degrés par tuile
UNIT = 0.002  # degré par unité entière dans les chemins du fichier de détail
TOP, BOTTOM = 5.0, 148.0  # y visibles : latitudes 85° N à 58° S
OVERLAP = 0.02  # recouvrement des surfaces de terre voisines, contre les fines coutures d'anti-crénelage
TOLERANCE = {"land": 0.006, "borders": 0.006, "regions": 0.015}  # simplification, en degrés
REGION_KINDS = {"Admin-1 boundary", "Admin-1 region boundary"}  # sans les limites « statistiques »
MIN_ISLAND = 2e-5  # surface minimale d'une île gardée, en degrés carrés (≈ 0,3 km²)


def fetch(name: str, cache: pathlib.Path) -> list:
    path = cache / f"{name}.geojson"
    if not path.exists():
        cache.mkdir(parents=True, exist_ok=True)
        print("téléchargement de", name, file=sys.stderr)
        urllib.request.urlretrieve(URL % (TAG, name), path)
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)["features"]


def to_map(geom):
    return affine_transform(geom, [1, 0, 0, -1, 180, 90])


def parts(geom):
    """Éléments simples (polygones ou lignes) d'une géométrie quelconque, sans les points."""
    if geom.is_empty:
        return
    if hasattr(geom, "geoms"):
        for sub in geom.geoms:
            yield from parts(sub)
    elif geom.geom_type in ("Polygon", "LineString"):
        yield geom


def quantize(coords):
    out = []
    for x, y in coords:
        point = (round(x / UNIT), round(y / UNIT))
        if not out or out[-1] != point:
            out.append(point)
    return out


def encode(points, close):
    """« M x y l dx dy dx dy … » en unités entières ; vide si la forme est dégénérée."""
    if close and len(points) > 1 and points[0] == points[-1]:
        points = points[:-1]
    if len(points) < (3 if close else 2):
        return ""
    deltas = " ".join(f"{b[0] - a[0]} {b[1] - a[1]}" for a, b in zip(points, points[1:]))
    return f"M{points[0][0]} {points[0][1]}l{deltas}" + ("z" if close else "")


def polygon_path(poly):
    out = []
    for ring in [poly.exterior, *poly.interiors]:
        out.append(encode(quantize(ring.coords), True))
    return "".join(out)


def line_path(line):
    return encode(quantize(line.coords), False)


def build_detail(cache):
    land = shapely.make_valid(unary_union([shape(f["geometry"]) for f in fetch("ne_10m_land", cache)]))
    lakes = unary_union([shapely.make_valid(shape(f["geometry"])) for f in fetch("ne_10m_lakes", cache) if f["geometry"]])
    land = to_map(land.difference(lakes)).simplify(TOLERANCE["land"], preserve_topology=True)
    islands = [p for p in parts(land) if p.area >= MIN_ISLAND]
    land = MultiPolygon(islands)
    coast = [line for line in parts(land.boundary)]

    def lines_of(name, tolerance, keep=lambda props: True):
        found = []
        for f in fetch(name, cache):
            if f["geometry"] and keep(f["properties"]):
                found.extend(parts(to_map(shape(f["geometry"])).simplify(tolerance)))
        return found

    borders = lines_of("ne_10m_admin_0_boundary_lines_land", TOLERANCE["borders"])
    regions = lines_of("ne_10m_admin_1_states_provinces_lines", TOLERANCE["regions"], lambda p: p.get("FEATURECLA") in REGION_KINDS)

    land_tree, coast_tree, border_tree, region_tree = STRtree(islands), STRtree(coast), STRtree(borders), STRtree(regions)
    tiles = {}
    for cx in range(int(360 / TILE)):
        for cy in range(int(BOTTOM // TILE) + 1):
            x0, y0, x1, y1 = cx * TILE, max(cy * TILE, TOP), (cx + 1) * TILE, min((cy + 1) * TILE, BOTTOM)
            if y1 <= y0:
                continue
            exact = box(x0, y0, x1, y1)
            wide = box(x0 - OVERLAP, y0 - OVERLAP, x1 + OVERLAP, y1 + OVERLAP).intersection(box(0, TOP, 360, BOTTOM))
            entry = {}
            fills = []
            for index in land_tree.query(wide, predicate="intersects"):
                fills.extend(p for p in parts(islands[index].intersection(wide)) if p.geom_type == "Polygon")
            if fills:
                entry["l"] = "".join(polygon_path(p) for p in fills)
            for key, tree, source in (("c", coast_tree, coast), ("b", border_tree, borders), ("r", region_tree, regions)):
                pieces = []
                for index in tree.query(exact, predicate="intersects"):
                    pieces.extend(p for p in parts(source[index].intersection(exact)) if p.geom_type == "LineString")
                text = "".join(line_path(p) for p in pieces)
                if text:
                    entry[key] = text
            entry = {k: v for k, v in entry.items() if v}
            if entry:
                tiles[f"{cx}_{cy}"] = entry
    header = (
        "/* Relief détaillé de la carte (Natural Earth 1:10 m, domaine public) : côtes, lacs, frontières et régions, en tuiles de %g°.\n"
        "   Chemins en unités de %g° (relatifs, « M x y l dx dy … »), x = longitude + 180, y = 90 - latitude.\n"
        "   Généré par scripts/build-geomap-data.py ; ne pas modifier à la main. */\n" % (TILE, UNIT)
    )
    body = json.dumps({"unit": UNIT, "tile": TILE, "tiles": tiles}, separators=(",", ":"))
    (ROOT / "ui/js/geomap-detail.js").write_text(header + "window.MultitoolGeoDetail = " + body + ";\n", encoding="utf-8")
    print("détail :", len(tiles), "tuiles,", round(len(body) / 1e6, 2), "Mo")


def build_places(cache):
    cities = []
    for f in fetch("ne_10m_populated_places", cache):
        p = f["properties"]
        name = (p.get("NAME_FR") or p.get("NAME") or "").strip()
        if not name or p.get("MIN_ZOOM") is None:
            continue
        lon, lat = f["geometry"]["coordinates"][:2]
        capital = 1 if p.get("ADM0CAP") == 1 else 0
        weight = (p.get("POP_MAX") or 0) * (4 if capital else 1)
        english = (p.get("NAME") or "").strip()
        row = [name, round(lon + 180, 2), round(90 - lat, 2), round(p["MIN_ZOOM"], 1), capital]
        if english and english != name:
            row.append(english)  # nom anglais, seulement quand il diffère du nom français
        cities.append((weight, row))
    cities.sort(key=lambda c: -c[0])
    countries = []
    for f in fetch("ne_50m_admin_0_countries", cache):
        p = f["properties"]
        name = (p.get("NAME_FR") or p.get("NAME") or "").strip()
        if name and p.get("LABEL_X") is not None and p.get("MIN_LABEL") is not None:
            row = [name, round(p["LABEL_X"] + 180, 2), round(90 - p["LABEL_Y"], 2), round(p["MIN_LABEL"], 1), round(p.get("MAX_LABEL") or 99, 1)]
            english = (p.get("NAME") or "").strip()
            if english and english != name:
                row.append(english)
            countries.append(row)
    countries.sort(key=lambda c: c[3])
    header = (
        "/* Villes et pays de la carte (Natural Earth, domaine public) : [nom, x, y, zoom minimal, capitale, nom anglais] des plus importantes aux\n"
        "   moins importantes, et [nom, x, y, zoom minimal, zoom maximal, nom anglais] pour les pays (le nom anglais manque quand il est identique\n"
        "   au nom français). x = longitude + 180, y = 90 - latitude.\n"
        "   Généré par scripts/build-geomap-data.py ; ne pas modifier à la main. */\n"
    )
    body = json.dumps({"cities": [c for _, c in cities], "countries": countries}, ensure_ascii=False, separators=(",", ":"))
    (ROOT / "ui/js/geomap-places.js").write_text(header + "window.MultitoolGeoPlaces = " + body + ";\n", encoding="utf-8")
    print("lieux :", len(cities), "villes,", len(countries), "pays,", round(len(body) / 1e3), "Ko")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--cache", default=str(ROOT / "scripts/.geomap-cache"))
    parser.add_argument("only", nargs="?", choices=["places", "detail"], help="ne produire qu'un des deux fichiers")
    args = parser.parse_args()
    cache = pathlib.Path(args.cache)
    if args.only in (None, "places"):
        build_places(cache)
    if args.only in (None, "detail"):
        build_detail(cache)
