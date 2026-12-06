from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

Image = pytest.importorskip("PIL.Image")
ims = load_util("imageshrink")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(ims, "DEFAULT_ENV", tmp_path / "none")


def photo(path, size=(400, 200), orientation=6):
    img = Image.new("RGB", size, (200, 30, 30))
    exif = Image.Exif()
    exif[0x0112] = orientation
    exif[0x010F] = "CameraMaker"
    img.save(path, "JPEG", exif=exif.tobytes(), quality=100)
    return path


def go(args, capsys, env=None):
    return run_util(ims, args, env or {}, capsys)


def test_resize_upright_and_strip_exif(tmp_path, capsys):
    src = tmp_path / "in"
    src.mkdir()
    photo(src / "a.jpg")
    out = tmp_path / "out"
    code, data, _ = go([str(src), "-o", str(out), "--max", "100"], capsys)
    assert code == 0
    with Image.open(out / "a.jpg") as img:
        assert img.size == (50, 100)  # turned upright, then fitted
        assert len(img.getexif()) == 0
    assert (src / "a.jpg").exists() and data["result"]["images"][0]["to_size"] == [50, 100]


def test_keep_exif_drops_orientation(tmp_path, capsys):
    photo(tmp_path / "a.jpg")
    out = tmp_path / "out"
    code, _, _ = go([str(tmp_path / "a.jpg"), "-o", str(out), "--keep-exif"], capsys)
    with Image.open(out / "a.jpg") as img:
        exif = img.getexif()
        assert exif[0x010F] == "CameraMaker" and 0x0112 not in exif and img.size == (200, 400)


def test_transparent_png_to_jpeg_on_white(tmp_path, capsys):
    Image.new("RGBA", (20, 20), (0, 0, 0, 0)).save(tmp_path / "t.png")
    code, data, _ = go([str(tmp_path / "t.png"), "-o", str(tmp_path / "o"), "--format", "jpeg"],
                       capsys, {"IMAGESHRINK_QUALITY": "60"})  # fmt: skip
    assert code == 0 and data["result"]["quality"] == 60
    with Image.open(tmp_path / "o" / "t.jpg") as img:
        assert img.getpixel((5, 5))[0] > 240


def test_in_place_and_format_change(tmp_path, capsys):
    photo(tmp_path / "a.jpg", orientation=1)
    code, _, _ = go([str(tmp_path / "a.jpg"), "--in-place", "--format", "webp"], capsys)
    assert code == 0 and not (tmp_path / "a.jpg").exists() and (tmp_path / "a.webp").exists()


def test_recursive_keeps_layout_and_skips_animation(tmp_path, capsys):
    (tmp_path / "in" / "sub").mkdir(parents=True)
    photo(tmp_path / "in" / "sub" / "b.jpg", orientation=1)
    frames = [Image.new("RGB", (10, 10), c) for c in ((255, 0, 0), (0, 0, 255))]
    frames[0].save(tmp_path / "in" / "anim.gif", save_all=True, append_images=frames[1:])
    code, data, _ = go([str(tmp_path / "in"), "-o", str(tmp_path / "o"), "--recursive"], capsys)
    assert code == 0 and (tmp_path / "o" / "sub" / "b.jpg").exists()
    assert any(r.get("skipped") for r in data["result"]["images"])


def test_broken_image_reported(tmp_path, capsys):
    photo(tmp_path / "good.jpg", orientation=1)
    (tmp_path / "bad.jpg").write_bytes(b"not an image")
    code, data, _ = go([str(tmp_path), "-o", str(tmp_path / "o")], capsys)
    assert code == 1 and data["error"]["code"] == "SOME_FAILED"
    assert (tmp_path / "o" / "good.jpg").exists()


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["{tmp}/a.jpg"],
        ["{tmp}/a.jpg", "-o", "{tmp}/o", "--in-place"],
        ["{tmp}/a.jpg", "-o", "{tmp}/o", "--max", "5"],
        ["{tmp}/a.jpg", "-o", "{tmp}/o", "--quality", "99"],
        ["{tmp}/none.jpg", "-o", "{tmp}/o"],
        ["{tmp}/empty", "-o", "{tmp}/o"],
        ["{tmp}/a.jpg", "-o", "{tmp}/taken"],
    ],
)
def test_bad_input(args, tmp_path, capsys):
    photo(tmp_path / "a.jpg", orientation=1)
    (tmp_path / "empty").mkdir()
    (tmp_path / "taken").mkdir()
    (tmp_path / "taken" / "a.jpg").write_bytes(b"keep")
    code, data, _ = go([a.format(tmp=tmp_path) for a in args], capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"
    assert (tmp_path / "taken" / "a.jpg").read_bytes() == b"keep"
