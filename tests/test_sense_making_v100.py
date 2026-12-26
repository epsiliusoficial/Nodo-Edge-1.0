"""Sound, video, exact comparison, real chance, sealed predictions and time, through the whole service."""
from __future__ import annotations

import json
import math
import struct
import sys
import wave

import pytest
from test_sense_tools_v226 import PIL, box, run, tone  # noqa: F401

from nodo_edge.sense_making import MAKING_TOOL_DEFINITIONS, pick


def frames(path):
    with wave.open(str(path)) as wav:
        data = wav.readframes(wav.getnframes())
        return struct.unpack(f"<{len(data) // 2}h", data), wav.getframerate()


def test_every_new_tool_explains_its_limits():
    assert len(MAKING_TOOL_DEFINITIONS) == 10
    assert all(80 < len(d["description"]) < 400 for d in MAKING_TOOL_DEFINITIONS)


def test_music_plays_the_written_notes(box):  # noqa: F811
    made = run(box, "music_generate", path="m.wav", tempo=60, tracks=[{"notes": "A4:1 -:1 A5:1", "instrument": "organ"}])
    assert made["seconds"] == 3 and made["notes"] == 2
    parts = run(box, "audio_spectrogram", path="m.wav")["sections"]
    at = {second: next(p for p in parts if p["start"] <= second < p["end"]) for second in (0.5, 1.5, 2.5)}
    assert abs(at[0.5]["dominant_hz"] - 440) < 5 and at[1.5]["silent"] and abs(at[2.5]["dominant_hz"] - 880) < 8
    for wrong in ("H4:1", "C4:0", "C4:x", "C4:200", "C4+D4+E4+F4+G4+A4+B4:1"):
        with pytest.raises(ValueError):
            run(box, "music_generate", path="x.wav", tracks=[{"notes": wrong}])
    with pytest.raises(ValueError, match="máximo"):
        run(box, "music_generate", path="x.wav", tempo=40, tracks=[{"notes": "C4:64 C4:64"}])


def test_audio_is_cut_joined_and_levelled(box):  # noqa: F811
    tone(box.root / "a.wav", [(440, 2)])
    tone(box.root / "b.wav", [(0, 1)])
    before = (box.root / "a.wav").read_bytes()
    made = run(box, "audio_edit", path="a.wav", output="c.wav", start=0.5, end=1.5, join=["b.wav"], normalize=True)
    samples, rate = frames(box.root / "c.wav")
    assert made["seconds"] == 2 and len(samples) == 2 * rate
    assert 31900 < max(samples[:rate]) <= 32000 and not any(samples[rate:])
    assert (box.root / "a.wav").read_bytes() == before
    run(box, "audio_edit", path="a.wav", output="f.wav", fade=0.5)
    soft, _ = frames(box.root / "f.wav")
    assert soft[0] == 0 and max(map(abs, soft[:400])) < 1300 < max(soft[6000:9000])
    tone(box.root / "d.wav", [(440, 1)], rate=16000)
    with pytest.raises(ValueError, match="frecuencia"):
        run(box, "audio_edit", path="a.wav", output="e.wav", join=["d.wav"])
    with pytest.raises(ValueError, match="vacío"):
        run(box, "audio_edit", path="a.wav", output="e.wav", start=5)


def pictures(box):  # noqa: F811
    for name in ("red", "lime", "blue"):
        PIL.new("RGB", (320, 180), name).save(box.root / f"{name}.png")
    return ["red.png", "lime.png", "blue.png"]


def test_animation_keeps_order_and_time(box):  # noqa: F811
    made = run(box, "video_create", path="v.gif", images=pictures(box), seconds_each=0.5, width=320)
    assert (made["seconds"], made["width"], made["height"]) == (1.5, 320, 180)
    with PIL.open(box.root / "v.gif") as image:
        seen = []
        for index in range(image.n_frames):
            image.seek(index)
            seen.append(image.convert("RGB").getpixel((160, 90)))
    assert seen == [(255, 0, 0), (0, 255, 0), (0, 0, 255)]
    with pytest.raises(ValueError, match="sonido"):
        run(box, "video_create", path="w.gif", images=["red.png"], audio="a.wav")


def test_video_has_the_pictures_and_the_sound(box):  # noqa: F811
    tone(box.root / "a.wav", [(440, 1)])
    try:
        made = run(box, "video_create", path="v.mp4", images=pictures(box), seconds_each=1, width=320, audio="a.wav")
    except ValueError as exc:
        if "Falta ffmpeg" in str(exc):
            pytest.skip(str(exc))
        raise
    assert made["has_sound"]
    sheet = run(box, "video_contact_sheet", path="v.mp4", frames=3)
    assert abs(sheet["seconds"] - 3) < 0.15 and [f["seconds"] > 0 for f in sheet["frames"]] == [True] * 3
    assert all(f["change_from_previous_percent"] > 40 for f in sheet["frames"][1:])


def test_comparison_finds_a_single_pixel(box):  # noqa: F811
    image = PIL.new("RGB", (200, 100), "white")
    image.save(box.root / "a.png")
    image.putpixel((150, 40), (0, 0, 0))
    image.save(box.root / "b.png")
    report = run(box, "image_compare", path="a.png", other="b.png")
    assert (report["changed_pixels"], report["changed_box"], report["changed_percent"]) == (1, [150, 40, 151, 41], 0.005)
    assert report["image_base64"] and run(box, "image_compare", path="a.png", other="a.png")["same"]
    PIL.new("RGB", (10, 10)).save(box.root / "c.png")
    assert not run(box, "image_compare", path="a.png", other="c.png")["same_size"]


def test_text_is_read_with_its_place(box):  # noqa: F811
    from PIL import ImageDraw, ImageFont
    image = PIL.new("RGB", (700, 300), "white")
    ImageDraw.Draw(image).text((100, 150), "Factura 4827 pagada", fill="black", font=ImageFont.load_default(40))
    image.save(box.root / "t.png")
    try:
        report = run(box, "image_text_read", path="t.png")
    except ValueError as exc:
        if sys.platform == "win32" and "idioma" not in str(exc):
            raise
        pytest.skip(str(exc))
    assert "4827" in report["text"] and report["line_count"] == 1
    left, top, right, bottom = report["lines"][0]["box"]
    assert abs(left - 100) < 12 and 145 < top < bottom < 205 and 350 < right < 600


def test_draw_can_be_repeated_by_anyone_and_is_fair(box):  # noqa: F811
    names = ["Ana", "Beto", "Caro", "Dani"]
    result = run(box, "random_draw", options=names, count=2)
    assert result["chosen"] == pick(names, 2, result["seed"]) == pick(names[::-1], 2, result["seed"])
    wins = sum(pick(names, 1, str(seed)) == ["Ana"] for seed in range(4000))
    assert abs(wins - 1000) < 5 * math.sqrt(4000 * 0.25 * 0.75)
    with pytest.raises(ValueError, match="repetidas"):
        run(box, "random_draw", options=["a", "a"])
    with pytest.raises(ValueError, match="más resultados"):
        run(box, "random_draw", options=["a", "b"], count=3)


def test_a_seal_shows_any_later_change(box):  # noqa: F811
    seal = run(box, "seal_create", text="Va a tardar 3 días.")
    where = {"seal_id": seal["seal_id"], "fingerprint": seal["fingerprint"]}
    assert run(box, "seal_open", **where)["intact"]
    note = box.root / ".nodo" / "seals" / f"{seal['seal_id']}.json"
    note.write_text(note.read_text(encoding="utf-8").replace("3 días", "9 días"), encoding="utf-8")
    assert not run(box, "seal_open", **where)["intact"]


def test_timer_learns_how_wrong_the_estimates_are(box):  # noqa: F811
    from datetime import datetime, timedelta, timezone
    for minutes in (20, 30, 40):
        started = run(box, "timer_start", label="tarea", estimate_minutes=10)["timer_id"]
        note = box.root / ".nodo" / "timers" / f"{started}.json"
        data = json.loads(note.read_text(encoding="utf-8"))
        data["started_at"] = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
        note.write_text(json.dumps(data), encoding="utf-8")
        report = run(box, "timer_stop", timer_id=started)
        assert abs(report["minutes"] - minutes) < 0.5
    assert report["multiply_next_estimate_by"] == pytest.approx(3, abs=0.05)
    with pytest.raises(ValueError, match="ya terminó"):
        run(box, "timer_stop", timer_id=started)
