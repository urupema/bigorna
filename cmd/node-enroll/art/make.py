#!/usr/bin/env python3
"""Draws what the screen of the ISO is made of, in black and white, at its two sizes.

    make.py <directory of the brand, a clone of github.com/urupema/marca>

It takes Pillow, and Chromium ($CHROMIUM) for the SVG of the logo. The results are in
Git: run it again only when the brand or characters.txt change.
"""
import os
import pathlib
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

here = pathlib.Path(__file__).parent
brand = pathlib.Path(sys.argv[1]).resolve()
ZOOM = 8
CODE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"


def smaller(image, width, height, threshold=110):
    image = image.resize((width, height), Image.LANCZOS)
    return image.point(lambda v: 255 if v > threshold else 0).convert("1")


def strip(characters, width, height, size, weight, baseline, threshold=110):
    """The characters side by side, each in a cell."""
    font = ImageFont.truetype(brand / "docs/fontes/JetBrainsMono-Variavel.ttf", size * ZOOM)
    font.set_variation_by_axes([weight])
    image = Image.new("L", (len(characters) * width * ZOOM, height * ZOOM))
    draw = ImageDraw.Draw(image)
    for i, character in enumerate(characters):
        draw.text(((i * width + width / 2) * ZOOM, baseline * ZOOM), character, font=font, fill=255, anchor="ms")
    return smaller(image, len(characters) * width, height, threshold)


def logo(height):
    with tempfile.TemporaryDirectory() as directory:
        page = pathlib.Path(directory, "logo.html")
        page.write_text('<body style="margin:0;background:#000">' + (brand / "docs/logo/forja-assinatura-negativa.svg").read_text())
        subprocess.run([os.environ.get("CHROMIUM", "chromium"), "--headless", "--no-sandbox", "--hide-scrollbars",
                        "--window-size=975,500", f"--force-device-scale-factor={ZOOM}",
                        f"--screenshot={directory}/logo.png", page.as_uri()], check=True, capture_output=True)
        image = Image.open(f"{directory}/logo.png").convert("L")
    image = image.crop(image.point(lambda v: 255 if v > 60 else 0).getbbox())
    return smaller(image, round(image.width / image.height * height), height)


text = (here / "characters.txt").read_text()
for name, image in {
    "text-16x32": strip(text, 16, 32, 26, 450, 24, 120),
    "text-8x16": strip(text, 8, 16, 13, 500, 12),
    "code-16x32": strip(CODE, 96, 160, 150, 500, 135),
    "code-8x16": strip(CODE, 48, 80, 75, 500, 67),
    "logo-16x32": logo(128),
    "logo-8x16": logo(80),
}.items():
    image.save(here / f"{name}.png", optimize=True)
