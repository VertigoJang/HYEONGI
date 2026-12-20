#!/usr/bin/env python3
"""Render assets/hyeongi.svg to the two icon files that are not text:

  assets/hyeongi-256.png   README, Linux desktop entry (install-desktop.sh)
  assets/hyeongi.ico       Windows shortcuts (16, 24, 32, 48, 64, 128, 256 px)

Run it after changing the SVG:
  python3 assets/make_icons.py        (needs PySide6, which the app needs anyway)
"""
import os, struct, sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QRectF, Qt
    from PySide6.QtGui import QGuiApplication, QImage, QPainter
    from PySide6.QtSvg import QSvgRenderer
except ImportError:
    sys.exit("PySide6 is not installed:  python3 -m pip install --user PySide6-Essentials")

HERE = os.path.dirname(os.path.abspath(__file__))
SIZES = (16, 24, 32, 48, 64, 128, 256)


def png(renderer, size):
    img = QImage(size, size, QImage.Format_ARGB32)
    img.fill(Qt.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.Antialiasing); p.setRenderHint(QPainter.SmoothPixmapTransform)
    renderer.render(p, QRectF(0, 0, size, size))
    p.end()
    data = QByteArray(); buf = QBuffer(data); buf.open(QIODevice.WriteOnly)
    img.save(buf, "PNG"); buf.close()
    return bytes(data)


def ico(pngs):
    """An .ico whose entries are PNG files (Windows Vista and later)."""
    head = struct.pack("<HHH", 0, 1, len(pngs))
    table, body, at = b"", b"", 6 + 16 * len(pngs)
    for size, data in pngs:
        table += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), at)
        body += data; at += len(data)
    return head + table + body


def main():
    app = QGuiApplication.instance() or QGuiApplication([])
    r = QSvgRenderer(os.path.join(HERE, "hyeongi.svg"))
    if not r.isValid():
        sys.exit("assets/hyeongi.svg could not be read")
    pngs = [(s, png(r, s)) for s in SIZES]
    for name, data in (("hyeongi-256.png", dict(pngs)[256]), ("hyeongi.ico", ico(pngs))):
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(data)
        print(f"{len(data):>7} bytes  assets/{name}")


if __name__ == "__main__":
    main()
