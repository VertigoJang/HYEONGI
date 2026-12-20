"""The icon: assets/hyeongi.svg is the source, the PNG and the ICO are rendered from it."""
import os, struct
import xml.etree.ElementTree as ET

import pytest

ASSETS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets")


def test_the_svg_is_a_square_drawing_qt_can_scale():
    root = ET.parse(os.path.join(ASSETS, "hyeongi.svg")).getroot()
    assert root.tag == "{http://www.w3.org/2000/svg}svg"
    x, y, w, h = map(float, root.get("viewBox").split())
    assert (x, y) == (0, 0) and w == h > 0


def test_the_colours_are_a_hoplites_and_the_eyes_stay_cyan():
    svg = open(os.path.join(ASSETS, "hyeongi.svg"), encoding="utf-8").read()
    heads, shields = svg.split("<g ")[1:4], svg.split("<g ")[4:7]
    for g in heads:
        assert g.count('fill="#A8232B"') == 1 and g.count('fill="#B88A3C"') == 1       # crimson crest, bronze helmet
        assert g.count('<ellipse cx="5.2" cy="0.55" rx="1.1" ry="0.7" fill="#22D3EE"') == 1   # the eye
    for g in shields:
        assert 'fill="#B88A3C"' in g and 'fill="#C79A4A"' in g and "#22D3EE" not in g    # bronze face and rim
    assert svg.count("#22D3EE") == 3 and shields[1].count('stroke="#9E1F26"') == 5       # the H and its four pads
    assert "#FFFFFF" not in svg and "#F6DE9C" not in svg                                 # matte: no highlights


def test_the_ico_holds_every_size_as_a_png(tmp_path):
    pytest.importorskip("PySide6")
    import importlib.util
    spec = importlib.util.spec_from_file_location("make_icons", os.path.join(ASSETS, "make_icons.py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    app = m.QGuiApplication.instance() or m.QGuiApplication([])
    r = m.QSvgRenderer(os.path.join(ASSETS, "hyeongi.svg"))
    assert r.isValid()
    pngs = [(s, m.png(r, s)) for s in m.SIZES]
    data = m.ico(pngs)
    reserved, kind, n = struct.unpack_from("<HHH", data, 0)
    assert (reserved, kind, n) == (0, 1, len(m.SIZES))
    for i, (size, body) in enumerate(pngs):
        w, h, _, _, planes, bpp, length, at = struct.unpack_from("<BBBBHHII", data, 6 + 16 * i)
        assert (w, h) == (size % 256, size % 256) and (planes, bpp) == (1, 32)
        assert data[at:at + length] == body and body[:8] == b"\x89PNG\r\n\x1a\n"
        assert struct.unpack_from(">II", body, 16) == (size, size)
