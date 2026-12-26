"""What a coding assistant lacks by itself: hearing, watching video, measuring
pixels, speaking, office documents and going back to an earlier project.

Everything runs on this computer. Optional programs (Pillow, ffmpeg, the Windows
voices) are reported as missing instead of being replaced by a guess.
"""
from __future__ import annotations

import base64
import cmath
import hashlib
import io
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import wave
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.etree import ElementTree
from xml.sax.saxutils import escape, quoteattr

from .sense_making import MAKING_TOOL_DEFINITIONS, MAKING_TOOL_SCOPES, MakingTools
from .sense_making import PATH as _PATH
from .sense_making import tool as _tool

_CHECKPOINT = {"type": "string", "pattern": "^cp_[0-9]{20}$", "description": "Identificador devuelto al guardar la copia."}


SENSE_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    _tool("sense_audio_spectrogram", "Convierte un WAV PCM en una imagen de su espectrograma y lista silencios, volumen y frecuencia dominante por tramo. Permite revisar un audio a una IA que no puede escuchar. No identifica palabras ni juzga calidad artística.", ["path"], path=_PATH),
    _tool("sense_voice_transcribe", "Transcribe la voz de un WAV con el reconocedor local de Windows, sin enviar el audio a internet. Devuelve cada frase en orden, con su duración y confianza. Requiere Windows con el idioma instalado; la precisión baja con ruido o varias voces.", ["path"], path=_PATH, language={"type": "string", "pattern": "^[a-z]{2}-[A-Z]{2}$", "default": "es-ES", "description": "Idioma instalado en Windows, por ejemplo es-ES."}),
    _tool("sense_voice_generate", "Genera un WAV con texto leído por una voz instalada en Windows, sin servicios externos. Requiere Windows; el timbre depende de las voces instaladas. No imita a personas ni sobrescribe archivos.", ["path", "text"], path=_PATH, text={"type": "string", "minLength": 1, "maxLength": 5000, "description": "Texto que se va a leer."}, language={"type": "string", "pattern": "^[a-z]{2}-[A-Z]{2}$", "default": "es-ES", "description": "Idioma de la voz instalada."}, rate={"type": "integer", "minimum": -10, "maximum": 10, "default": 0, "description": "Velocidad: 0 es la normal."}),
    _tool("sense_video_contact_sheet", "Reúne en una sola imagen los fotogramas de un video o animación, con el segundo de cada uno, para revisar movimiento y continuidad. GIF, WebP y APNG requieren Pillow; MP4, WebM, MOV y MKV requieren además ffmpeg instalado. No analiza el audio.", ["path"], path=_PATH, frames={"type": "integer", "minimum": 2, "maximum": 24, "default": 9, "description": "Cantidad de fotogramas repartidos en toda la duración."}),
    _tool("sense_image_measure", "Mide una imagen con exactitud de píxel: tamaño, colores principales, caja que ocupa el contenido, márgenes, color de puntos elegidos y contraste WCAG entre los dos primeros puntos. Requiere Pillow. No interpreta la escena.", ["path"], path=_PATH, points={"type": "array", "maxItems": 20, "description": "Puntos [x, y] a medir, desde la esquina superior izquierda.", "items": {"type": "array", "minItems": 2, "maxItems": 2, "items": {"type": "integer", "minimum": 0, "maximum": 20000}}}),
    _tool("sense_document_read", "Lee el contenido de un DOCX, XLSX o PPTX del proyecto como texto estructurado: títulos, párrafos, tablas, hojas con fórmulas y diapositivas. Solo lectura; no ejecuta macros ni abre vínculos externos. No reproduce el diseño visual.", ["path"], path=_PATH),
    _tool("sense_document_create", "Crea un DOCX con títulos, párrafos, listas y tablas, o un XLSX con hojas y fórmulas, listo para abrir en Office o LibreOffice. El formato sale de la extensión de la ruta. No sobrescribe archivos existentes.", ["path"], path=_PATH, blocks={"type": "array", "maxItems": 2000, "description": "Para DOCX: partes del documento en orden.", "items": {"type": "object", "additionalProperties": False, "required": ["type"], "properties": {"type": {"type": "string", "enum": ["title", "heading", "paragraph", "bullet", "table"]}, "text": {"type": "string", "maxLength": 20000}, "rows": {"type": "array", "maxItems": 500, "items": {"type": "array", "maxItems": 40, "items": {"type": "string", "maxLength": 4000}}}}}}, sheets={"type": "array", "maxItems": 20, "description": "Para XLSX: hojas con sus filas. Un texto que empieza con = es una fórmula.", "items": {"type": "object", "additionalProperties": False, "required": ["name", "rows"], "properties": {"name": {"type": "string", "minLength": 1, "maxLength": 31}, "rows": {"type": "array", "maxItems": 5000, "items": {"type": "array", "maxItems": 100, "items": {"type": ["string", "number", "boolean", "null"]}}}}}}),
    _tool("sense_checkpoint_create", "Guarda una copia completa del proyecto, incluidos los archivos binarios, para poder volver a este punto. Omite dependencias y carpetas ocultas. Conserva las últimas 20 copias.", [], label={"type": "string", "maxLength": 120, "default": "", "description": "Nota para reconocer la copia."}),
    _tool("sense_checkpoint_compare", "Lista las copias guardadas del proyecto o, con checkpoint_id, muestra qué archivos se agregaron, cambiaron o borraron desde esa copia. Solo lectura.", [], checkpoint_id=_CHECKPOINT),
    _tool("sense_checkpoint_restore", "Vuelve el proyecto a una copia guardada. Antes guarda el estado actual para poder deshacer. Con apply=false solo muestra lo que cambiaría; remove_new=true quita además los archivos creados después de la copia.", ["checkpoint_id"], checkpoint_id=_CHECKPOINT, apply={"type": "boolean", "default": False, "description": "true para aplicar; false solo muestra."}, remove_new={"type": "boolean", "default": False, "description": "Quitar también los archivos posteriores a la copia."}),
    *MAKING_TOOL_DEFINITIONS,
]
SENSE_TOOL_SCOPES = {item["name"]: {"dev:write"} if item["name"] in {
    "sense_voice_generate", "sense_document_create", "sense_checkpoint_create", "sense_checkpoint_restore"}
    else {"dev:read"} for item in SENSE_TOOL_DEFINITIONS} | MAKING_TOOL_SCOPES

_SKIP = {"node_modules", "__pycache__", "venv"}
_MAX_COPY = 512 * 1024 * 1024
_KEEP = 20
_WINDOW = 512
_VIDEO = {".mp4", ".webm", ".mov", ".mkv", ".avi", ".m4v"}
_ANIMATED = {".gif", ".webp", ".png", ".apng"}
_MAX_PIXELS = 50_000_000

_SPEAK = r"""
$ErrorActionPreference='Stop'
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
$job=[Console]::In.ReadToEnd() | ConvertFrom-Json
Add-Type -AssemblyName System.Speech
$voice=New-Object System.Speech.Synthesis.SpeechSynthesizer
$found=$voice.GetInstalledVoices() | Where-Object { $_.Enabled -and $_.VoiceInfo.Culture.Name -eq $job.language } | Select-Object -First 1
if (-not $found) { [Console]::Error.Write('NO_LANGUAGE'); exit 3 }
$voice.SelectVoice($found.VoiceInfo.Name); $voice.Rate=[int]$job.rate
$voice.SetOutputToWaveFile($job.output); $voice.Speak([string]$job.text); $voice.Dispose()
[Console]::Out.Write($found.VoiceInfo.Name)
"""
_LISTEN = r"""
$ErrorActionPreference='Stop'
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$job=[Console]::In.ReadToEnd() | ConvertFrom-Json
Add-Type -AssemblyName System.Speech
$info=[System.Speech.Recognition.SpeechRecognitionEngine]::InstalledRecognizers() | Where-Object { $_.Culture.Name -eq $job.language } | Select-Object -First 1
if (-not $info) { [Console]::Error.Write('NO_LANGUAGE'); exit 3 }
$ear=New-Object System.Speech.Recognition.SpeechRecognitionEngine($info)
$ear.LoadGrammar((New-Object System.Speech.Recognition.DictationGrammar)); $ear.SetInputToWaveFile($job.input)
$out=@()
while ($true) {
  try { $r=$ear.Recognize() } catch [InvalidOperationException] { break }
  if ($null -eq $r) { if ($ear.AudioPosition -ge $ear.RecognizerAudioPosition -and $ear.AudioState -eq 'Stopped') { break }; continue }
  $out+=[pscustomobject]@{seconds=[math]::Round($r.Audio.Duration.TotalSeconds,2);text=$r.Text;confidence=[math]::Round($r.Confidence,3)}
}
[Console]::Out.Write((ConvertTo-Json -Compress -InputObject @($out)))
"""


def _png(width: int, height: int, rgb: bytes) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\0" + rgb[y * width * 3:(y + 1) * width * 3] for y in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 6)) + chunk(b"IEND", b""))


def _fft(values: list[complex]) -> list[complex]:
    size = len(values)
    if size == 1:
        return values
    even, odd = _fft(values[::2]), _fft(values[1::2])
    turned = [cmath.exp(-2j * math.pi * k / size) * odd[k] for k in range(size // 2)]
    return [even[k] + turned[k] for k in range(size // 2)] + [even[k] - turned[k] for k in range(size // 2)]


def _heat(level: float) -> bytes:
    stops = ((6, 10, 26), (38, 40, 120), (49, 92, 235), (95, 215, 245), (255, 246, 190))
    place = max(0.0, min(1.0, level)) * (len(stops) - 1)
    low = min(int(place), len(stops) - 2)
    part = place - low
    return bytes(round(a + (b - a) * part) for a, b in zip(stops[low], stops[low + 1]))


def _luminance(color: tuple[int, ...]) -> float:
    channel = [v / 255 / 12.92 if v / 255 <= 0.04045 else ((v / 255 + 0.055) / 1.055) ** 2.4 for v in color[:3]]
    return 0.2126 * channel[0] + 0.7152 * channel[1] + 0.0722 * channel[2]


def _hex(color: tuple[int, ...]) -> str:
    return "#" + "".join(f"{v:02x}" for v in color[:3])


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _column(index: int) -> str:
    name = ""
    while index:
        index, rest = divmod(index - 1, 26)
        name = chr(65 + rest) + name
    return name


class SenseToolkit(MakingTools):
    def __init__(self, workbench: Any) -> None:
        self.workbench = workbench

    def execute(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name not in SENSE_TOOL_SCOPES:
            raise ValueError("Unknown sense tool.")
        return getattr(self, name.removeprefix("sense_"))(**args)

    def _read(self, project_id: str, path: str, limit_mb: int) -> Path:
        source = self.workbench._file(project_id, path)
        if source.stat().st_size > limit_mb * 1024 * 1024:
            raise ValueError(f"El archivo supera el límite de {limit_mb} MB.")
        return source

    def _new(self, project_id: str, path: str, suffixes: set[str]) -> Path:
        target = self.workbench._file(project_id, path, must_exist=False)
        if target.suffix.lower() not in suffixes:
            raise ValueError("La extensión debe ser " + " o ".join(sorted(suffixes)) + ".")
        if any(part.startswith(".") for part in Path(path).parts):
            raise ValueError("No se escriben archivos en carpetas ocultas.")
        if target.exists():
            raise ValueError("Ya existe un archivo con ese nombre; elegí otro.")
        return target

    @staticmethod
    def _pillow() -> Any:
        try:
            from PIL import Image
        except ImportError as exc:
            raise ValueError("Falta Pillow en este equipo. Se instala con: pip install nodo-edge[visual]") from exc
        return Image

    # Hearing -----------------------------------------------------------------
    def audio_spectrogram(self, project_id: str, path: str) -> dict[str, Any]:
        source = self._read(project_id, path, 64)
        try:
            with wave.open(str(source), "rb") as wav:
                channels, width, rate, frames = wav.getparams()[:4]
                if width != 2 or not frames or channels not in {1, 2}:
                    raise ValueError("Se necesita un WAV PCM de 16 bits, mono o estéreo, con sonido.")
                if frames > rate * 600:
                    raise ValueError("El audio supera los 10 minutos.")
                samples = [v[0] for v in struct.iter_unpack("<h", wav.readframes(frames))][::channels]
        except (wave.Error, EOFError) as exc:
            raise ValueError("El archivo no es un WAV PCM válido.") from exc
        columns = max(1, min(480, len(samples) // 64))
        window = [0.5 - 0.5 * math.cos(2 * math.pi * i / _WINDOW) for i in range(_WINDOW)]
        bins, spectrum, peaks = _WINDOW // 2, [], []
        for column in range(columns):
            start = max(0, round(column * max(0, len(samples) - _WINDOW) / max(1, columns - 1)))
            part = samples[start:start + _WINDOW]
            part += [0] * (_WINDOW - len(part))
            power = [abs(v) / (_WINDOW / 4 * 32768) for v in _fft([complex(a * b) for a, b in zip(part, window)])[:bins]]
            spectrum.append([max(0.0, 1 + 20 * math.log10(v + 1e-9) / 90) for v in power])
            loudest = max(range(1, bins), key=power.__getitem__)
            offset = 0.0
            if 1 < loudest < bins - 1 and power[loudest] > 1e-3:  # the real peak lies between two steps
                low, top, high = (math.log(v + 1e-12) for v in power[loudest - 1:loudest + 2])
                offset = 0.5 * (low - high) / (low - 2 * top + high) if low - 2 * top + high else 0.0
            peaks.append(round((loudest + offset) * rate / _WINDOW) if power[loudest] > 1e-3 else None)
        zoom = max(1, 960 // columns)
        lines = [b"".join(_heat(spectrum[c][b]) * zoom for c in range(columns)) for b in range(bins - 1, -1, -1)]
        seconds = len(samples) / rate
        sections = self._sound_sections(samples, rate, peaks)
        return {"path": path, "seconds": round(seconds, 3), "sample_rate": rate, "channels": channels,
                "clipped_samples": sum(abs(v) >= 32767 for v in samples), "sections": sections,
                "hz_resolution": round(rate / _WINDOW, 1), "axis": f"Tiempo hacia la derecha; 0 a {rate // 2} Hz hacia arriba.",
                "image_base64": base64.b64encode(_png(columns * zoom, bins, b"".join(lines))).decode(), "image_mime_type": "image/png"}

    @staticmethod
    def _sound_sections(samples: list[int], rate: int, peaks: list[int | None]) -> list[dict[str, Any]]:
        """Stretches of sound and silence, cut every hundredth of a second and joined when nothing changes."""
        step, blocks = max(1, rate // 100), []
        for start in range(0, len(samples), step):
            part = samples[start:start + step]
            blocks.append(sum(v * v for v in part) / len(part))
        quiet = [level < (0.003 * 32768) ** 2 for level in blocks]
        for index in range(len(quiet)):  # a gap under 0.1 s inside speech is not a silence
            if quiet[index] and (index == 0 or not quiet[index - 1]):
                end = next((i for i in range(index, len(quiet)) if not quiet[i]), len(quiet))
                if end - index < 10 and index and end < len(quiet):
                    quiet[index:end] = [False] * (end - index)
        sections: list[dict[str, Any]] = []
        longest = max(25, len(blocks) // 40)
        start = 0
        while start < len(blocks):
            end = start + 1
            while end < len(blocks) and quiet[end] == quiet[start] and (quiet[start] or end - start < longest):
                end += 1
            tone = None if quiet[start] else peaks[min(len(peaks) - 1, round((start + end) / 2 / len(blocks) * (len(peaks) - 1)))]
            item = {"start": round(start * step / rate, 2), "end": round(min(end * step, len(samples)) / rate, 2),
                    "volume_db": round(10 * math.log10(sum(blocks[start:end]) / (end - start) / 32768 ** 2 + 1e-12), 1),
                    "dominant_hz": tone, "silent": quiet[start]}
            last = sections[-1] if sections else None
            if last and not last["silent"] and not item["silent"] and tone and last["dominant_hz"] and abs(tone - last["dominant_hz"]) <= 5 and abs(item["volume_db"] - last["volume_db"]) < 1:
                last["end"] = item["end"]
            else:
                sections.append(item)
            start = end
        return sections

    @staticmethod
    def _windows_speech(script: str, job: dict[str, Any], timeout: int) -> str:
        if sys.platform != "win32":
            raise ValueError("Esta herramienta usa funciones de Windows y este equipo no las tiene.")
        shell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        try:
            # The script is fixed; everything the caller sends travels as data through stdin.
            done = subprocess.run([str(shell), "-NoProfile", "-NonInteractive", "-EncodedCommand",
                                   base64.b64encode(script.encode("utf-16-le")).decode()],
                                  input=json.dumps(job).encode(), capture_output=True, timeout=timeout, check=False,
                                  creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except subprocess.TimeoutExpired as exc:
            raise ValueError("Windows tardó demasiado con este archivo; probá con uno más corto.") from exc
        except OSError as exc:
            raise ValueError("No se pudo usar la voz de Windows en este equipo.") from exc
        if done.returncode == 3:
            raise ValueError(f"Windows no tiene instalado el idioma {job['language']}.")
        if done.returncode:
            raise ValueError("Windows no pudo procesar este archivo.")
        return done.stdout.decode("utf-8", "replace")

    def voice_transcribe(self, project_id: str, path: str, language: str = "es-ES") -> dict[str, Any]:
        source = self._read(project_id, path, 64)
        if source.suffix.lower() != ".wav":
            raise ValueError("Se necesita un archivo WAV.")
        phrases = json.loads(self._windows_speech(_LISTEN, {"input": str(source), "language": language}, 180) or "[]")
        return {"path": path, "language": language, "text": " ".join(p["text"] for p in phrases), "phrases": phrases,
                "note": "Reconocimiento automático local: revisá nombres, números y frases con confianza baja."}

    def voice_generate(self, project_id: str, path: str, text: str, language: str = "es-ES", rate: int = 0) -> dict[str, Any]:
        target = self._new(project_id, path, {".wav"})
        with tempfile.TemporaryDirectory(prefix="nodo-voice-") as folder:
            output = Path(folder) / "voice.wav"
            voice = self._windows_speech(_SPEAK, {"output": str(output), "text": text, "language": language, "rate": rate}, 180)
            data = output.read_bytes()
        with wave.open(io.BytesIO(data)) as wav:
            seconds = wav.getnframes() / wav.getframerate()
        self.workbench._atomic_private_write(target, data)
        return {"path": path, "voice": voice.strip(), "seconds": round(seconds, 2), "size_bytes": len(data)}

    # Watching ----------------------------------------------------------------
    @staticmethod
    def _ffmpeg() -> str:
        found = os.getenv("NODO_FFMPEG", "").strip() or shutil.which("ffmpeg")
        if not found or not Path(found).is_file():
            raise ValueError("Falta ffmpeg para abrir este video. Instalalo o indicá su ruta en NODO_FFMPEG.")
        return found

    def _video_frames(self, source: Path, count: int) -> tuple[list[tuple[float, Any]], float]:
        Image, ffmpeg = self._pillow(), self._ffmpeg()

        def run(*options: str) -> subprocess.CompletedProcess[bytes]:
            try:
                return subprocess.run([ffmpeg, "-hide_banner", "-nostdin", "-protocol_whitelist", "file", *options],
                                      stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise ValueError("ffmpeg no pudo leer el video.") from exc
        found = re.search(rb"Duration: (\d+):(\d+):(\d+\.\d+)", run("-i", str(source)).stderr)
        if not found:
            raise ValueError("ffmpeg no reconoce este archivo como video.")
        duration = int(found[1]) * 3600 + int(found[2]) * 60 + float(found[3])
        frames = []
        for index in range(count):
            moment = duration * (index + 0.5) / count
            shot = run("-ss", f"{moment:.3f}", "-i", str(source), "-frames:v", "1", "-vf", "scale=320:-2", "-f", "image2pipe", "-c:v", "png", "-")
            if shot.stdout:
                frames.append((moment, Image.open(io.BytesIO(shot.stdout)).convert("RGB")))
        return frames, duration

    def _animation_frames(self, source: Path, count: int) -> tuple[list[tuple[float, Any]], float]:
        Image = self._pillow()
        try:
            with Image.open(source) as image:
                total = getattr(image, "n_frames", 1)
                if total < 2:
                    raise ValueError("El archivo no tiene animación: es una sola imagen.")
                if image.width * image.height > _MAX_PIXELS or total > 5000:
                    raise ValueError("La animación es demasiado grande.")
                wanted = {round(i * (total - 1) / (count - 1)) for i in range(count)}
                frames, clock = [], 0.0
                for index in range(total):
                    image.seek(index)
                    if index in wanted:
                        frames.append((clock, image.convert("RGB")))
                    clock += float(image.info.get("duration", 100) or 100) / 1000
        except (OSError, SyntaxError) as exc:
            raise ValueError("No se pudo abrir la animación.") from exc
        return frames, clock

    def video_contact_sheet(self, project_id: str, path: str, frames: int = 9) -> dict[str, Any]:
        source = self._read(project_id, path, 512)
        suffix = source.suffix.lower()
        if suffix not in _VIDEO | _ANIMATED:
            raise ValueError("Formato no admitido. Usá MP4, WebM, MOV, MKV, AVI, GIF, WebP o APNG.")
        shots, duration = (self._video_frames if suffix in _VIDEO else self._animation_frames)(source, frames)
        if not shots:
            raise ValueError("No se pudo leer ningún fotograma.")
        from PIL import ImageDraw
        Image = self._pillow()
        columns = math.ceil(math.sqrt(len(shots)))
        width, height = 320, max(1, round(320 * shots[0][1].height / shots[0][1].width))
        height = min(height, 640)
        sheet = Image.new("RGB", (columns * (width + 8) + 8, math.ceil(len(shots) / columns) * (height + 30) + 8), "#0a1122")
        draw, details, previous = ImageDraw.Draw(sheet), [], None
        for index, (moment, shot) in enumerate(shots):
            left, top = 8 + index % columns * (width + 8), 8 + index // columns * (height + 30)
            shot = shot.resize((width, height))
            sheet.paste(shot, (left, top))
            draw.text((left + 4, top + height + 7), f"{index + 1}: {moment:.2f} s", fill="#dbe5fb")
            tiny = shot.resize((32, 32)).tobytes()
            change = round(sum(abs(a - b) for a, b in zip(tiny, previous)) / len(tiny) / 255 * 100, 1) if previous else None
            details.append({"frame": index + 1, "seconds": round(moment, 2), "change_from_previous_percent": change})
            previous = tiny
        output = io.BytesIO()
        sheet.save(output, "PNG", optimize=True)
        return {"path": path, "seconds": round(duration, 2), "frames": details,
                "image_base64": base64.b64encode(output.getvalue()).decode(), "image_mime_type": "image/png"}

    def image_measure(self, project_id: str, path: str, points: list[list[int]] | None = None) -> dict[str, Any]:
        source, Image = self._read(project_id, path, 32), self._pillow()
        from PIL import ImageChops
        try:
            with Image.open(source) as opened:
                if opened.width * opened.height > _MAX_PIXELS:
                    raise ValueError("La imagen supera los 50 millones de píxeles.")
                mode, image = opened.mode, opened.convert("RGBA")
        except (OSError, SyntaxError) as exc:
            raise ValueError("No se pudo abrir la imagen.") from exc
        flat = Image.new("RGBA", image.size, "white")
        flat.alpha_composite(image)
        rgb = flat.convert("RGB")
        corner = rgb.getpixel((0, 0))
        box = ImageChops.difference(rgb, Image.new("RGB", rgb.size, corner)).getbbox()
        small = rgb.copy()
        small.thumbnail((400, 400), Image.Resampling.NEAREST)
        counts = sorted(small.getcolors(160_000) or [], reverse=True)[:8]
        measured = []
        for x, y in points or []:
            if x >= rgb.width or y >= rgb.height:
                raise ValueError(f"El punto [{x}, {y}] queda fuera de la imagen de {rgb.width}×{rgb.height}.")
            measured.append({"x": x, "y": y, "color": _hex(rgb.getpixel((x, y))), "alpha": image.getpixel((x, y))[3]})
        report: dict[str, Any] = {
            "path": path, "width": rgb.width, "height": rgb.height, "mode": mode,
            "has_transparency": image.getextrema()[3][0] < 255,
            "main_colors": [{"color": _hex(color), "percent": round(count / (small.width * small.height) * 100, 1)} for count, color in counts],
            "background": _hex(corner), "content_box": list(box) if box else None,
            "margins": {"left": box[0], "top": box[1], "right": rgb.width - box[2], "bottom": rgb.height - box[3]} if box else None,
            "points": measured}
        if len(measured) >= 2:
            light, dark = sorted((_luminance(tuple(bytes.fromhex(p["color"][1:]))) for p in measured[:2]), reverse=True)
            ratio = (light + 0.05) / (dark + 0.05)
            report["contrast"] = {"ratio": round(ratio, 2), "aa_text": ratio >= 4.5, "aa_large_text": ratio >= 3, "aaa_text": ratio >= 7}
        return report

    # Office documents ---------------------------------------------------------
    @staticmethod
    def _xml(archive: zipfile.ZipFile, name: str) -> ElementTree.Element | None:
        try:
            data = archive.read(name)
        except KeyError:
            return None
        if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
            raise ValueError("El documento contiene definiciones XML no permitidas.")
        return ElementTree.fromstring(data)

    def document_read(self, project_id: str, path: str) -> dict[str, Any]:
        source = self._read(project_id, path, 32)
        reader = {".docx": self._read_docx, ".xlsx": self._read_xlsx, ".pptx": self._read_pptx}.get(source.suffix.lower())
        if reader is None:
            raise ValueError("Formato no admitido. Usá DOCX, XLSX o PPTX.")
        try:
            with zipfile.ZipFile(source) as archive:
                if len(archive.infolist()) > 5000 or sum(i.file_size for i in archive.infolist()) > 256 * 1024 * 1024:
                    raise ValueError("El documento es demasiado grande al descomprimirlo.")
                return {"path": path, "format": source.suffix.lower()[1:], **reader(archive)}
        except (zipfile.BadZipFile, ElementTree.ParseError, RuntimeError, zlib.error) as exc:
            raise ValueError("El documento está dañado o protegido con contraseña.") from exc

    @staticmethod
    def _text(node: ElementTree.Element) -> str:
        parts = []
        for item in node.iter():
            kind = _local(item.tag)
            if kind == "t":
                parts.append(item.text or "")
            elif kind in {"tab", "br"}:
                parts.append("\t" if kind == "tab" else "\n")
        return "".join(parts)

    def _read_docx(self, archive: zipfile.ZipFile) -> dict[str, Any]:
        document = self._xml(archive, "word/document.xml")
        if document is None:
            raise ValueError("El DOCX no tiene contenido.")
        blocks: list[dict[str, Any]] = []
        for node in document[0]:
            if _local(node.tag) == "tbl":
                blocks.append({"type": "table", "rows": [[self._text(cell) for cell in row if _local(cell.tag) == "tc"]
                                                         for row in node if _local(row.tag) == "tr"]})
            elif _local(node.tag) == "p" and (text := self._text(node)).strip():
                style = next((v for item in node.iter() if _local(item.tag) == "pStyle" for v in item.attrib.values()), "")
                blocks.append({"type": "paragraph", **({"style": style} if style else {}), "text": text})
        return {"blocks": blocks[:3000], "truncated": len(blocks) > 3000}

    def _read_xlsx(self, archive: zipfile.ZipFile) -> dict[str, Any]:
        shared_xml = self._xml(archive, "xl/sharedStrings.xml")
        shared = [self._text(item) for item in shared_xml] if shared_xml is not None else []
        book, links = self._xml(archive, "xl/workbook.xml"), self._xml(archive, "xl/_rels/workbook.xml.rels")
        if book is None or links is None:
            raise ValueError("El XLSX no tiene hojas.")
        targets = {item.attrib["Id"]: item.attrib["Target"] for item in links}
        sheets, left = [], 50_000
        for item in book.iter():
            if _local(item.tag) != "sheet":
                continue
            target = targets.get(next((v for k, v in item.attrib.items() if _local(k) == "id"), ""), "")
            content = self._xml(archive, target.lstrip("/") if target.startswith("/") else "xl/" + target)
            cells: dict[str, Any] = {}
            for cell in content.iter() if content is not None else ():
                if _local(cell.tag) != "c" or left <= 0:
                    continue
                parts = {_local(child.tag): child for child in cell}
                raw = parts["v"].text if "v" in parts else None
                kind = cell.attrib.get("t", "n")
                value: Any = raw
                if kind == "s" and raw is not None:
                    value = shared[int(raw)]
                elif kind == "inlineStr":
                    value = self._text(cell)
                elif kind == "b":
                    value = raw == "1"
                elif kind == "n" and raw is not None:
                    value = float(raw) if any(c in raw for c in ".eE") else int(raw)
                formula = parts["f"].text if "f" in parts else None
                if value is not None or formula:
                    cells[cell.attrib.get("r", "")] = {"value": value, "formula": "=" + formula} if formula else value
                    left -= 1
            sheets.append({"name": item.attrib.get("name", ""), "cells": cells})
        return {"sheets": sheets, "truncated": left <= 0}

    def _read_pptx(self, archive: zipfile.ZipFile) -> dict[str, Any]:
        names = sorted((n for n in archive.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)), key=lambda n: int(re.findall(r"\d+", n)[0]))
        slides = []
        for name in names[:500]:
            slide = self._xml(archive, name)
            texts = [self._text(p) for p in slide.iter() if _local(p.tag) == "p"] if slide is not None else []
            slides.append({"file": name.rsplit("/", 1)[-1], "text": [t for t in texts if t.strip()]})
        return {"slides": slides, "truncated": len(names) > 500}

    def document_create(self, project_id: str, path: str, blocks: list[dict[str, Any]] | None = None,
                        sheets: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        target = self._new(project_id, path, {".docx", ".xlsx"})
        word = target.suffix.lower() == ".docx"
        if not (blocks if word else sheets):
            raise ValueError("Falta " + ("blocks, con las partes del documento." if word else "sheets, con las hojas."))
        parts = self._docx(blocks or []) if word else self._xlsx(sheets or [])
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, content in parts.items():
                archive.writestr(name, '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' + content)
        self.workbench._atomic_private_write(target, output.getvalue())
        return {"path": path, "format": target.suffix.lower()[1:], "size_bytes": len(output.getvalue()),
                "sha256": hashlib.sha256(output.getvalue()).hexdigest(), "items": len((blocks if word else sheets) or [])}

    @staticmethod
    def _clean(text: Any) -> str:
        return escape(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", str(text)))

    @staticmethod
    def _package(main: str, kind: str, extra: str = "") -> dict[str, str]:
        base = "http://schemas.openxmlformats.org"
        return {"[Content_Types].xml": f'<Types xmlns="{base}/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/{main}" ContentType="application/vnd.openxmlformats-officedocument.{kind}.main+xml"/>{extra}</Types>',
                "_rels/.rels": f'<Relationships xmlns="{base}/package/2006/relationships"><Relationship Id="rId1" Type="{base}/officeDocument/2006/relationships/officeDocument" Target="{main}"/></Relationships>'}

    def _docx(self, blocks: list[dict[str, Any]]) -> dict[str, str]:
        space = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

        def paragraph(text: str, style: str = "") -> str:
            lines = "<w:br/>".join(f'<w:t xml:space="preserve">{self._clean(line)}</w:t>' for line in str(text).split("\n"))
            return f'<w:p>{f"<w:pPr><w:pStyle w:val={quoteattr(style)}/></w:pPr>" if style else ""}<w:r>{lines}</w:r></w:p>'
        body = []
        for block in blocks:
            if block["type"] == "table":
                rows = block.get("rows") or []
                if not rows or not max(map(len, rows)):
                    raise ValueError("Una tabla necesita filas.")
                columns = max(map(len, rows))
                border = "".join(f'<w:{side} w:val="single" w:sz="4" w:color="9AA7C7"/>' for side in ("top", "left", "bottom", "right", "insideH", "insideV"))
                body.append(f'<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblBorders>{border}</w:tblBorders></w:tblPr><w:tblGrid>{"<w:gridCol/>" * columns}</w:tblGrid>'
                            + "".join("<w:tr>" + "".join(f"<w:tc><w:tcPr/>{paragraph(cell)}</w:tc>" for cell in [*row, *[""] * (columns - len(row))]) + "</w:tr>" for row in rows)
                            + "</w:tbl><w:p/>")
            else:
                text = block.get("text", "")
                body.append(paragraph("•  " + text if block["type"] == "bullet" else text, {"title": "Title", "heading": "Heading1"}.get(block["type"], "")))
        styles = "".join(f'<w:style w:type="paragraph" w:styleId="{key}"><w:name w:val="{name}"/><w:basedOn w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="{before}" w:after="120"/>{level}</w:pPr><w:rPr><w:b/><w:sz w:val="{size}"/></w:rPr></w:style>'
                         for key, name, before, level, size in (("Title", "Title", 0, "", 44), ("Heading1", "heading 1", 320, '<w:outlineLvl w:val="0"/>', 30)))
        relation = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        return {**self._package("word/document.xml", "wordprocessingml.document", '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'),
                "word/_rels/document.xml.rels": f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{relation}/styles" Target="styles.xml"/></Relationships>',
                "word/styles.xml": f'<w:styles xmlns:w="{space}"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:sz w:val="22"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="140" w:line="276" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>{styles}</w:styles>',
                "word/document.xml": f'<w:document xmlns:w="{space}"><w:body>{"".join(body)}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1300" w:bottom="1440" w:left="1300" w:header="700" w:footer="700" w:gutter="0"/></w:sectPr></w:body></w:document>'}

    def _xlsx(self, sheets: list[dict[str, Any]]) -> dict[str, str]:
        space, relation = "http://schemas.openxmlformats.org/spreadsheetml/2006/main", "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        names = [sheet["name"] for sheet in sheets]
        if len({n.casefold() for n in names}) != len(names) or any(re.search(r"[\\/?*\[\]:]", n) or n.startswith("'") or n.endswith("'") for n in names):
            raise ValueError("Cada hoja necesita un nombre distinto, sin los signos \\ / ? * [ ] : ni comillas en los bordes.")

        def cell(value: Any, place: str) -> str:
            if value is None or value == "":
                return ""
            if isinstance(value, bool):
                return f'<c r="{place}" t="b"><v>{int(value)}</v></c>'
            if isinstance(value, (int, float)):
                if not math.isfinite(value):
                    raise ValueError("Una celda tiene un número no válido.")
                return f'<c r="{place}"><v>{value!r}</v></c>'
            if value.startswith("=") and len(value) > 1:
                if re.search(r"(?i)\b(WEBSERVICE|DDE|HYPERLINK|CALL|REGISTER)\b|\||\[", value):
                    raise ValueError("No se admiten fórmulas que abran programas, vínculos u otros archivos.")
                return f'<c r="{place}"><f>{self._clean(value[1:])}</f></c>'
            return f'<c r="{place}" t="inlineStr"><is><t xml:space="preserve">{self._clean(value)}</t></is></c>'
        parts = self._package("xl/workbook.xml", "spreadsheetml.sheet", "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for i in range(1, len(sheets) + 1)))
        parts["xl/workbook.xml"] = f'<workbook xmlns="{space}" xmlns:r="{relation}"><sheets>' + "".join(f'<sheet name={quoteattr(self._clean(n).replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">"))} sheetId="{i}" r:id="rId{i}"/>' for i, n in enumerate(names, 1)) + '</sheets><calcPr fullCalcOnLoad="1"/></workbook>'
        parts["xl/_rels/workbook.xml.rels"] = '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + "".join(f'<Relationship Id="rId{i}" Type="{relation}/worksheet" Target="worksheets/sheet{i}.xml"/>' for i in range(1, len(sheets) + 1)) + "</Relationships>"
        for index, sheet in enumerate(sheets, 1):
            rows = "".join(f'<row r="{r}">' + "".join(cell(v, f"{_column(c)}{r}") for c, v in enumerate(row, 1)) + "</row>" for r, row in enumerate(sheet["rows"], 1))
            parts[f"xl/worksheets/sheet{index}.xml"] = f'<worksheet xmlns="{space}"><sheetData>{rows}</sheetData></worksheet>'
        return parts

    # Going back ---------------------------------------------------------------
    def _files(self, project: Path) -> dict[str, Path]:
        found: dict[str, Path] = {}
        for folder, folders, files in os.walk(project, followlinks=False):
            folders[:] = [f for f in folders if not f.startswith(".") and f not in _SKIP and not (Path(folder) / f).is_symlink()]
            for name in files:
                path = Path(folder) / name
                if not path.is_symlink() and ".nodo-tmp-" not in name:
                    found[path.relative_to(project).as_posix()] = path
        return found

    @staticmethod
    def _digest(path: Path) -> str:
        with path.open("rb") as handle:
            return hashlib.file_digest(handle, "sha256").hexdigest()

    def _store(self, project: Path) -> Path:
        store = project / ".nodo" / "checkpoints"
        for part in (project / ".nodo", store):
            if part.is_symlink():
                raise ValueError("La carpeta de copias no puede ser un enlace.")
        return store

    def _manifest(self, project: Path, checkpoint_id: str) -> dict[str, Any]:
        path = self._store(project) / f"{checkpoint_id}.json"
        if not path.is_file():
            raise ValueError("No existe esa copia del proyecto.")
        return json.loads(path.read_text(encoding="utf-8"))

    def _save(self, project: Path, label: str) -> dict[str, Any]:
        files, store = self._files(project), self._store(project)
        size = sum(p.stat().st_size for p in files.values())
        if size > _MAX_COPY or len(files) > 20_000:
            raise ValueError("El proyecto supera el límite de 512 MB o 20.000 archivos por copia.")
        blobs = store / "blobs"
        blobs.mkdir(parents=True, exist_ok=True)
        saved = {}
        for name, path in files.items():
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if not (blobs / digest).is_file():  # equal content is kept once
                self.workbench._atomic_private_write(blobs / digest, data)
            saved[name] = digest
        now = datetime.now(timezone.utc)
        checkpoint_id = f"cp_{now:%Y%m%d%H%M%S%f}"
        self.workbench._atomic_private_write(store / f"{checkpoint_id}.json", json.dumps(
            {"checkpoint_id": checkpoint_id, "label": label, "created_at": now.isoformat(), "files": saved}, ensure_ascii=False).encode())
        kept = sorted(store.glob("*.json"))
        for old in kept[:-_KEEP]:
            old.unlink()
        used = {digest for item in kept[-_KEEP:] for digest in json.loads(item.read_text(encoding="utf-8"))["files"].values()}
        for blob in blobs.iterdir():
            if blob.name not in used:
                blob.unlink()
        return {"checkpoint_id": checkpoint_id, "label": label, "file_count": len(saved), "size_bytes": size}

    def _changes(self, project: Path, manifest: dict[str, Any]) -> dict[str, list[str]]:
        now, before = {n: self._digest(p) for n, p in self._files(project).items()}, manifest["files"]
        return {"added": sorted(now.keys() - before.keys()), "deleted": sorted(before.keys() - now.keys()),
                "changed": sorted(n for n in now.keys() & before.keys() if now[n] != before[n])}

    def checkpoint_create(self, project_id: str, label: str = "") -> dict[str, Any]:
        return self._save(self.workbench._project(project_id), label)

    def checkpoint_compare(self, project_id: str, checkpoint_id: str | None = None) -> dict[str, Any]:
        project = self.workbench._project(project_id)
        if checkpoint_id:
            return {"checkpoint_id": checkpoint_id, **self._changes(project, self._manifest(project, checkpoint_id))}
        items = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(self._store(project).glob("*.json"), reverse=True)]
        return {"checkpoints": [{**item, "files": len(item["files"])} for item in items]}

    def checkpoint_restore(self, project_id: str, checkpoint_id: str, apply: bool = False, remove_new: bool = False) -> dict[str, Any]:
        project = self.workbench._project(project_id)
        manifest = self._manifest(project, checkpoint_id)
        changes, blobs = self._changes(project, manifest), self._store(project) / "blobs"
        pending = [*changes["changed"], *changes["deleted"]]
        report = {"checkpoint_id": checkpoint_id, "applied": False, "to_recover": pending,
                  "to_remove": changes["added"] if remove_new else [], "kept_new_files": [] if remove_new else changes["added"]}
        if not apply:
            return report
        # Read and check everything first: a damaged copy must not leave a half-restored project.
        content = {}
        for name in pending:
            blob = blobs / manifest["files"][name]
            data = blob.read_bytes() if blob.is_file() else b""
            if hashlib.sha256(data).hexdigest() != manifest["files"][name]:
                raise ValueError("La copia está dañada; no se cambió nada.")
            content[self.workbench._file(project_id, name, must_exist=False)] = data
        undo = self._save(project, f"Antes de volver a {checkpoint_id}")
        for target, data in content.items():
            self.workbench._atomic_private_write(target, data)
        for name in report["to_remove"]:
            self.workbench._file(project_id, name).unlink()
        return {**report, "applied": True, "undo_checkpoint_id": undo["checkpoint_id"]}
