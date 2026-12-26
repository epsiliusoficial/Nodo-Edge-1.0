"""The tools that give an assistant hearing, sight of video, exact pixels, documents and a way back."""
from __future__ import annotations

import base64
import io
import math
import struct
import sys
import wave
import zipfile

import pytest

from nodo_edge.dev_workbench import DevelopmentWorkbench
from nodo_edge.sense_tools import SENSE_TOOL_DEFINITIONS, SENSE_TOOL_SCOPES, SenseToolkit
from nodo_edge.security import Policy, Principal
from nodo_edge.sqlite_utils import databases_kept_open
from nodo_edge.storage import Store
from nodo_edge.tools import ToolService

PIL = pytest.importorskip("PIL.Image")


@pytest.fixture
def box(tmp_path):
    """The whole service, so permission and arguments are checked on every call too."""
    service = ToolService(Store(tmp_path / "nodo.db"), Policy())
    service.dev_workbench = bench = DevelopmentWorkbench(tmp_path / "projects")
    service.sense_tools = SenseToolkit(bench)
    bench.create_project("demo", "web")
    service.root = tmp_path / "projects" / "demo"
    with databases_kept_open(tmp_path):
        yield service


def run(service, name, **args):
    who = Principal("agent:sense", frozenset({"dev:read", "dev:write"}))
    answer = service.call("sense_" + name, {"project_id": "demo", **args}, who, apply_ahorro=False)
    assert answer["ok"]
    return answer["result"]


def tone(path, parts, rate=8000):
    with wave.open(str(path), "wb") as wav:
        wav.setparams((1, 2, rate, 0, "NONE", ""))
        for hertz, seconds in parts:
            wav.writeframes(b"".join(struct.pack("<h", int(12000 * math.sin(2 * math.pi * hertz * i / rate))) for i in range(int(rate * seconds))))


def test_every_sense_tool_has_a_permission():
    assert {d["name"] for d in SENSE_TOOL_DEFINITIONS} == SENSE_TOOL_SCOPES.keys()
    assert all(Policy.TOOL_SCOPES[name] == scopes for name, scopes in SENSE_TOOL_SCOPES.items())


def test_spectrogram_finds_tones_and_silence(box):
    tone(box.root / "a.wav", [(440, 1), (0, 1), (1000, 1)])
    report = run(box, "audio_spectrogram", path="a.wav")
    low, silence, high = report["sections"]
    assert abs(low["dominant_hz"] - 440) <= 2 and abs(high["dominant_hz"] - 1000) <= 2
    assert (silence["start"], silence["end"], silence["silent"]) == (1, 2, True) and not low["silent"]
    image = PIL.open(io.BytesIO(base64.b64decode(report["image_base64"])))
    image.load()
    assert image.height == 256
    (box.root / "bad.wav").write_bytes(b"no")
    with pytest.raises(ValueError, match="WAV"):
        run(box, "audio_spectrogram", path="bad.wav")


def test_contact_sheet_reads_an_animation_in_order(box):
    shots = [PIL.new("RGB", (64, 48), c) for c in ("red", "lime", "blue", "white")]
    shots[0].save(box.root / "a.gif", save_all=True, append_images=shots[1:], duration=500)
    report = run(box, "video_contact_sheet", path="a.gif", frames=4)
    assert [f["seconds"] for f in report["frames"]] == [0, 0.5, 1, 1.5] and report["seconds"] == 2
    sheet = PIL.open(io.BytesIO(base64.b64decode(report["image_base64"])))
    assert sheet.getpixel((100, 100)) == (255, 0, 0) and sheet.getpixel((430, 100)) == (0, 255, 0)
    shots[0].save(box.root / "one.png")
    with pytest.raises(ValueError, match="animación"):
        run(box, "video_contact_sheet", path="one.png")


def test_video_without_ffmpeg_says_what_is_missing(box, monkeypatch):
    monkeypatch.delenv("NODO_FFMPEG", raising=False)
    monkeypatch.setattr("shutil.which", lambda _name: None)
    (box.root / "v.mp4").write_bytes(b"x")
    with pytest.raises(ValueError, match="ffmpeg"):
        run(box, "video_contact_sheet", path="v.mp4")


def test_image_measure_is_exact(box):
    image = PIL.new("RGB", (200, 100), "#ffffff")
    image.paste("#777777", (20, 10, 120, 60))
    image.save(box.root / "i.png")
    report = run(box, "image_measure", path="i.png", points=[[50, 30], [0, 0]])
    assert report["content_box"] == [20, 10, 120, 60]
    assert report["margins"] == {"left": 20, "top": 10, "right": 80, "bottom": 40}
    assert report["contrast"] == {"ratio": 4.48, "aa_text": False, "aa_large_text": True, "aaa_text": False}
    assert report["main_colors"][0] == {"color": "#ffffff", "percent": 75.0}
    with pytest.raises(ValueError, match="fuera"):
        run(box, "image_measure", path="i.png", points=[[200, 0]])


def test_documents_round_trip(box):
    blocks = [{"type": "title", "text": "Informe <1> & más"}, {"type": "bullet", "text": "uno"},
              {"type": "table", "rows": [["a", "b"], ["1"]]}]
    run(box, "document_create", path="docs/i.docx", blocks=blocks)
    read = run(box, "document_read", path="docs/i.docx")["blocks"]
    assert read[0] == {"type": "paragraph", "style": "Title", "text": "Informe <1> & más"}
    assert read[2]["rows"] == [["a", "b"], ["1", ""]]
    run(box, "document_create", path="t.xlsx", sheets=[{"name": "Ventas & más", "rows": [["Mes", "Total"], ["Enero", 1.5], ["Suma", "=SUM(B2:B2)"]]}])
    sheet = run(box, "document_read", path="t.xlsx")["sheets"][0]
    assert sheet["name"] == "Ventas & más" and sheet["cells"]["B2"] == 1.5
    assert sheet["cells"]["B3"] == {"value": None, "formula": "=SUM(B2:B2)"}
    with pytest.raises(ValueError, match="Ya existe"):
        run(box, "document_create", path="t.xlsx", sheets=[{"name": "x", "rows": []}])


@pytest.mark.parametrize("formula", ['=WEBSERVICE("http://x")', "=cmd|' /c calc'!A0", "=[otro.xlsx]A!A1"])
def test_spreadsheets_refuse_formulas_that_leave_the_file(box, formula):
    with pytest.raises(ValueError, match="fórmulas"):
        run(box, "document_create", path="f.xlsx", sheets=[{"name": "x", "rows": [[formula]]}])
    assert not (box.root / "f.xlsx").exists()


def test_document_with_entities_is_refused(box):
    with zipfile.ZipFile(box.root / "e.docx", "w") as archive:
        archive.writestr("word/document.xml", '<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>')
    with pytest.raises(ValueError, match="no permitidas"):
        run(box, "document_read", path="e.docx")


def test_checkpoint_brings_everything_back_and_can_be_undone(box):
    (box.root / "logo.bin").write_bytes(bytes(range(256)))
    first = run(box, "checkpoint_create", label="antes")["checkpoint_id"]
    (box.root / "index.html").write_text("roto", encoding="utf-8")
    (box.root / "logo.bin").unlink()
    (box.root / "nuevo.txt").write_text("hola", encoding="utf-8")
    assert run(box, "checkpoint_compare", checkpoint_id=first) == {
        "checkpoint_id": first, "added": ["nuevo.txt"], "deleted": ["logo.bin"], "changed": ["index.html"]}
    assert not run(box, "checkpoint_restore", checkpoint_id=first)["applied"]
    assert not (box.root / "logo.bin").exists()  # looking changes nothing
    done = run(box, "checkpoint_restore", checkpoint_id=first, apply=True)
    assert (box.root / "logo.bin").read_bytes() == bytes(range(256)) and (box.root / "nuevo.txt").exists()
    run(box, "checkpoint_restore", checkpoint_id=done["undo_checkpoint_id"], apply=True, remove_new=True)
    assert (box.root / "index.html").read_text(encoding="utf-8") == "roto" and not (box.root / "logo.bin").exists()
    assert len(run(box, "checkpoint_compare")["checkpoints"]) == 3


def test_damaged_checkpoint_changes_nothing(box):
    first = run(box, "checkpoint_create")["checkpoint_id"]
    for name in ("index.html", "nuevo.txt"):
        (box.root / name).write_text("roto", encoding="utf-8")
    for blob in (box.root / ".nodo" / "checkpoints" / "blobs").iterdir():
        blob.write_bytes(b"x")
    with pytest.raises(ValueError, match="dañada"):
        run(box, "checkpoint_restore", checkpoint_id=first, apply=True)
    assert (box.root / "index.html").read_text(encoding="utf-8") == "roto"


@pytest.mark.parametrize("path", ["../fuera.docx", "/abs.docx", ".nodo/x.docx"])
def test_files_never_leave_the_project(box, path):
    with pytest.raises((ValueError, RuntimeError)):
        run(box, "document_create", path=path, blocks=[{"type": "paragraph", "text": "x"}])


def test_voice_goes_out_and_comes_back(box, monkeypatch):
    if sys.platform != "win32":
        with pytest.raises(ValueError, match="Windows"):
            run(box, "voice_generate", path="v.wav", text="hola")
        return
    try:
        made = run(box, "voice_generate", path="v.wav", text="La reunión es mañana por la tarde; $(whoami) \"comillas\".")
    except ValueError as exc:
        pytest.skip(str(exc))
    assert made["seconds"] > 1
    heard = run(box, "voice_transcribe", path="v.wav")
    assert "mañana" in heard["text"].lower()
    with pytest.raises(ValueError, match="idioma"):
        run(box, "voice_generate", path="w.wav", text="x", language="xx-XX")
