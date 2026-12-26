"""What no chat plan gives an assistant: making sound and video on this computer,
comparing and reading pictures exactly, real chance, sealed predictions and a clock.

A language model has no dice, no stopwatch and no way to prove that it did not
change a prediction afterwards. These tools keep that outside the model.
"""
from __future__ import annotations

import array
import base64
import hashlib
import io
import json
import math
import re
import secrets
import statistics
import subprocess
import sys
import tempfile
import wave
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT = {"type": "string", "maxLength": 48, "description": "Identificador del proyecto dentro de NODO."}
PATH = {"type": "string", "minLength": 1, "maxLength": 240, "description": "Ruta relativa dentro del proyecto."}
LANGUAGE = {"type": "string", "pattern": "^[a-z]{2}-[A-Z]{2}$", "default": "es-ES", "description": "Idioma instalado en Windows, por ejemplo es-ES."}


def tool(name: str, description: str, required: list[str], **properties: Any) -> dict[str, Any]:
    return {"name": name, "description": description, "inputSchema": {
        "type": "object", "properties": {"project_id": PROJECT, **properties},
        "required": ["project_id", *required], "additionalProperties": False}}


def _identifier(kind: str) -> dict[str, Any]:
    return {"type": "string", "pattern": f"^{kind}_[0-9]{{20}}$", "description": "Identificador devuelto al empezar."}


MAKING_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    tool("sense_music_generate", "Compone un WAV a partir de notas escritas, sin servicios externos ni grabaciones de terceros. Cada pista es un texto con notas y tiempos, por ejemplo «C4:1 E4:0.5 C4+E4+G4:2 -:1» (- es silencio). Son timbres sintéticos simples, no instrumentos reales.", ["path", "tracks"], path=PATH, tracks={"type": "array", "minItems": 1, "maxItems": 4, "description": "Pistas que suenan a la vez.", "items": {"type": "object", "additionalProperties": False, "required": ["notes"], "properties": {"notes": {"type": "string", "minLength": 1, "maxLength": 4000}, "instrument": {"type": "string", "enum": ["piano", "organ", "bell", "bass"], "default": "piano"}}}}, tempo={"type": "integer", "minimum": 40, "maximum": 240, "default": 100, "description": "Tiempos por minuto."}),
    tool("sense_audio_edit", "Recorta, une y nivela audios WAV PCM de 16 bits y guarda el resultado en un archivo nuevo. Los archivos unidos deben compartir frecuencia y canales. No quita ruido ni cambia la velocidad.", ["path", "output"], path=PATH, output={**PATH, "description": "Archivo WAV nuevo."}, start={"type": "number", "minimum": 0, "default": 0, "description": "Segundo donde empieza el recorte."}, end={"type": "number", "exclusiveMinimum": 0, "description": "Segundo donde termina; si falta, hasta el final."}, join={"type": "array", "maxItems": 20, "description": "Otros WAV que se agregan a continuación.", "items": PATH}, fade={"type": "number", "minimum": 0, "maximum": 10, "default": 0, "description": "Segundos de entrada y salida gradual."}, normalize={"type": "boolean", "default": False, "description": "Subir el volumen hasta un punto antes de saturar."}),
    tool("sense_video_create", "Arma un video MP4 o un GIF con imágenes del proyecto, en orden, y le agrega un WAV como sonido (solo MP4). MP4 requiere ffmpeg; GIF, solo Pillow. No inventa imágenes ni movimiento.", ["path", "images"], path=PATH, images={"type": "array", "minItems": 1, "maxItems": 100, "description": "Imágenes en orden.", "items": PATH}, seconds_each={"type": "number", "minimum": 0.1, "maximum": 30, "default": 2, "description": "Segundos que dura cada imagen."}, audio={**PATH, "description": "WAV del proyecto para el sonido."}, width={"type": "integer", "minimum": 160, "maximum": 1920, "default": 1280, "description": "Ancho del video; el alto es 16:9."}),
    tool("sense_image_compare", "Compara dos imágenes del mismo tamaño píxel por píxel: porcentaje cambiado, zona que cambió y una imagen con las diferencias marcadas. Encuentra cambios que a simple vista se pierden. Requiere Pillow; no juzga si el cambio es bueno.", ["path", "other"], path=PATH, other={**PATH, "description": "Imagen con la que se compara."}, tolerance={"type": "integer", "minimum": 0, "maximum": 255, "default": 8, "description": "Diferencia de color que se ignora."}),
    tool("sense_image_text_read", "Lee el texto de una imagen con el reconocedor local de Windows y da la posición exacta de cada línea en píxeles, sin enviar la imagen a internet. Requiere Windows con el idioma instalado y Pillow; falla con letra manuscrita o muy pequeña.", ["path"], path=PATH, language=LANGUAGE),
    tool("sense_random_draw", "Sortea opciones con azar real del sistema operativo y entrega la semilla para que cualquiera repita la cuenta. Un modelo de lenguaje no puede elegir al azar. No es un sorteo ante escribano: quien lo corre podría repetirlo hasta que le guste.", ["options"], options={"type": "array", "minItems": 2, "maxItems": 1000, "description": "Opciones distintas entre sí.", "items": {"type": "string", "minLength": 1, "maxLength": 200}}, count={"type": "integer", "minimum": 1, "maximum": 100, "default": 1, "description": "Cuántas se eligen, sin repetir."}),
    tool("sense_seal_create", "Sella una predicción, una estimación o una respuesta antes de conocer el resultado y devuelve su huella. Al compartir la huella, después se puede demostrar que el texto no cambió. La hora es la de este equipo.", ["text"], text={"type": "string", "minLength": 1, "maxLength": 20000, "description": "Lo que se quiere dejar fijado."}),
    tool("sense_seal_open", "Abre un sello y comprueba que el texto guardado coincide con la huella que se compartió al crearlo. Solo lectura.", ["seal_id", "fingerprint"], seal_id=_identifier("seal"), fingerprint={"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "Huella entregada al sellar."}),
    tool("sense_timer_start", "Empieza a medir cuánto tarda un trabajo y guarda la estimación previa. Sigue contando aunque se cierre la conversación o se reinicie NODO.", ["label"], label={"type": "string", "minLength": 1, "maxLength": 120, "description": "Trabajo que se mide."}, estimate_minutes={"type": "number", "exclusiveMinimum": 0, "maximum": 100000, "description": "Cuánto se cree que va a tardar."}),
    tool("sense_timer_stop", "Termina una medición y compara lo que tardó con lo estimado. Con varias mediciones indica por cuánto conviene multiplicar las próximas estimaciones de este proyecto.", ["timer_id"], timer_id=_identifier("timer")),
]
MAKING_TOOL_SCOPES = {item["name"]: {"dev:read"} if item["name"] in {
    "sense_image_compare", "sense_image_text_read", "sense_random_draw", "sense_seal_open"}
    else {"dev:write"} for item in MAKING_TOOL_DEFINITIONS}

_RATE = 22050
_MAX_SECONDS = 90
_SEMITONES = {"C": -9, "D": -7, "E": -5, "F": -4, "G": -2, "A": 0, "B": 2}
_NOTE = re.compile(r"([A-G])([#b]?)([0-8])")
# Strength of each harmonic, and how fast the note fades (per second).
_TIMBRES = {"piano": ((1, .5, .25, .12, .06), 2.2), "organ": ((1, .6, 0, .4, 0, .2), 0.0),
            "bell": ((1, 0, .7, 0, 0, .45), 3.5), "bass": ((1, .35, .1), 1.2)}

_OCR = r"""
$ErrorActionPreference='Stop'
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$job=[Console]::In.ReadToEnd() | ConvertFrom-Json
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null=[Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]
$null=[Windows.Media.Ocr.OcrEngine,Windows.Foundation,ContentType=WindowsRuntime]
$null=[Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics,ContentType=WindowsRuntime]
$null=[Windows.Globalization.Language,Windows.Globalization,ContentType=WindowsRuntime]
$asTask=([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Wait-Operation($operation,$type) { $task=$asTask.MakeGenericMethod($type).Invoke($null,@($operation)); $null=$task.Wait(-1); $task.Result }
$engine=[Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage([Windows.Globalization.Language]::new($job.language))
if ($null -eq $engine) { [Console]::Error.Write('NO_LANGUAGE'); exit 3 }
$file=Wait-Operation ([Windows.Storage.StorageFile]::GetFileFromPathAsync($job.input)) ([Windows.Storage.StorageFile])
$stream=Wait-Operation ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$decoder=Wait-Operation ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bitmap=Wait-Operation ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$read=Wait-Operation ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
$out=@(foreach ($line in $read.Lines) {
  $l=($line.Words | ForEach-Object { $_.BoundingRect.Left } | Measure-Object -Minimum).Minimum
  $t=($line.Words | ForEach-Object { $_.BoundingRect.Top } | Measure-Object -Minimum).Minimum
  $r=($line.Words | ForEach-Object { $_.BoundingRect.Right } | Measure-Object -Maximum).Maximum
  $b=($line.Words | ForEach-Object { $_.BoundingRect.Bottom } | Measure-Object -Maximum).Maximum
  [pscustomobject]@{text=$line.Text;box=@($l,$t,$r,$b)}
})
$stream.Dispose()
[Console]::Out.Write((ConvertTo-Json -Compress -Depth 4 -InputObject $out))
"""


def pick(options: list[str], count: int, seed: str) -> list[str]:
    """The draw itself: order by SHA-256 of «seed:option» and take the first ones."""
    return sorted(options, key=lambda option: hashlib.sha256(f"{seed}:{option}".encode()).hexdigest())[:count]


def _seal(text: str, salt: str, at: str) -> str:
    return hashlib.sha256(json.dumps([text, salt, at], ensure_ascii=False).encode()).hexdigest()


class MakingTools:
    """Mixed into ``SenseToolkit``, which supplies the project files and the Windows bridge."""

    # Sound -------------------------------------------------------------------
    @staticmethod
    def _score(notes: str, tempo: int) -> list[tuple[list[float], float]]:
        score = []
        for part in notes.split():
            names, separator, beats = part.partition(":")
            try:
                length = float(beats) if separator else 1.0
            except ValueError:
                length = 0.0
            if not 0 < length <= 64:
                raise ValueError(f"La duración de «{part[:20]}» debe estar entre 0 y 64 tiempos.")
            pitches = []
            for name in () if names == "-" else names.split("+"):
                found = _NOTE.fullmatch(name)
                if not found:
                    raise ValueError(f"No entiendo la nota «{name[:20]}». Usá, por ejemplo, C4, F#3 o Bb5.")
                step = _SEMITONES[found[1]] + {"#": 1, "b": -1, "": 0}[found[2]] + 12 * (int(found[3]) - 4)
                pitches.append(440 * 2 ** (step / 12))
            if len(pitches) > 6:
                raise ValueError("Un acorde admite hasta 6 notas.")
            score.append((pitches, length * 60 / tempo))
        return score

    def music_generate(self, project_id: str, path: str, tracks: list[dict[str, Any]], tempo: int = 100) -> dict[str, Any]:
        target = self._new(project_id, path, {".wav"})
        scores = [(self._score(t["notes"], tempo), t.get("instrument", "piano")) for t in tracks]
        seconds = max(sum(length for _, length in score) for score, _ in scores)
        if seconds > _MAX_SECONDS:
            raise ValueError(f"La pieza dura {seconds:.0f} s; el máximo es {_MAX_SECONDS}.")
        mix = [0.0] * math.ceil(seconds * _RATE + 1)
        for score, instrument in scores:
            harmonics, decay = _TIMBRES[instrument]
            table = [sum(level * math.sin(2 * math.pi * (n + 1) * i / 1024) for n, level in enumerate(harmonics)) for i in range(1024)]
            clock = 0.0
            for pitches, length in score:
                first, size = round(clock * _RATE), round(length * _RATE)
                size = min(size, len(mix) - first)
                fall = math.exp(-decay / _RATE)
                for pitch in pitches:
                    step, phase, level = pitch * 1024 / _RATE, 0.0, 1.0
                    for i in range(size):
                        # Ten milliseconds in and out, so that notes do not click.
                        edge = min(1.0, i / 220, (size - i) / 220)
                        mix[first + i] += table[int(phase) & 1023] * level * edge
                        phase += step
                        level *= fall
                clock += length
        peak = max(map(abs, mix)) or 1.0
        samples = array.array("h", (int(value / peak * 26000) for value in mix))
        data = self._wav(samples, 1, _RATE)
        self.workbench._atomic_private_write(target, data)
        return {"path": path, "seconds": round(seconds, 2), "tracks": len(tracks), "notes": sum(len(p) for s, _ in scores for p, _ in s),
                "tempo": tempo, "size_bytes": len(data)}

    @staticmethod
    def _wav(samples: array.array, channels: int, rate: int) -> bytes:
        if sys.byteorder == "big":
            samples = samples[:]
            samples.byteswap()
        output = io.BytesIO()
        with wave.open(output, "wb") as wav:
            wav.setparams((channels, 2, rate, 0, "NONE", ""))
            wav.writeframes(samples.tobytes())
        return output.getvalue()

    def _samples(self, project_id: str, path: str) -> tuple[array.array, int, int]:
        try:
            with wave.open(str(self._read(project_id, path, 64))) as wav:
                if wav.getsampwidth() != 2:
                    raise ValueError("El WAV debe ser de 16 bits.")
                samples = array.array("h", wav.readframes(wav.getnframes()))
                if sys.byteorder == "big":
                    samples.byteswap()
                return samples, wav.getnchannels(), wav.getframerate()
        except (wave.Error, EOFError) as exc:
            raise ValueError("Se necesita un WAV PCM válido.") from exc

    def audio_edit(self, project_id: str, path: str, output: str, start: float = 0, end: float | None = None,
                   join: list[str] | None = None, fade: float = 0, normalize: bool = False) -> dict[str, Any]:
        target = self._new(project_id, output, {".wav"})
        samples, channels, rate = self._samples(project_id, path)
        total = len(samples) / channels / rate
        stop = total if end is None else min(end, total)
        if start >= stop:
            raise ValueError(f"El recorte queda vacío: el audio dura {total:.2f} s.")
        samples = samples[round(start * rate) * channels:round(stop * rate) * channels]
        for other in join or []:
            more, *shape = self._samples(project_id, other)
            if shape != [channels, rate]:
                raise ValueError(f"«{other}» tiene otra frecuencia o cantidad de canales; no se puede unir sin convertirlo.")
            samples += more
            if len(samples) > 64 * 1024 * 1024:
                raise ValueError("El resultado supera el límite de 128 MB.")
        frames = len(samples) // channels
        size = min(round(fade * rate), frames // 2)
        for i in range(size):
            for channel in range(channels):
                for place in (i * channels + channel, (frames - 1 - i) * channels + channel):
                    samples[place] = int(samples[place] * i / size)
        peak = max(map(abs, samples), default=0)
        if normalize and peak:
            gain = 32000 / peak
            samples = array.array("h", (int(v * gain) for v in samples))
        data = self._wav(samples, channels, rate)
        self.workbench._atomic_private_write(target, data)
        return {"path": output, "seconds": round(frames / rate, 3), "original_seconds": round(total, 3), "joined": len(join or []),
                "peak_before_percent": round(peak / 32768 * 100, 1), "size_bytes": len(data)}

    # Pictures ----------------------------------------------------------------
    def _picture(self, project_id: str, path: str) -> Any:
        Image = self._pillow()
        try:
            with Image.open(self._read(project_id, path, 64)) as image:
                if image.width * image.height > 50_000_000:
                    raise ValueError("La imagen es demasiado grande.")
                return image.convert("RGB")
        except (OSError, SyntaxError) as exc:
            raise ValueError(f"No se pudo abrir «{path}» como imagen.") from exc

    def video_create(self, project_id: str, path: str, images: list[str], seconds_each: float = 2,
                     audio: str | None = None, width: int = 1280) -> dict[str, Any]:
        target = self._new(project_id, path, {".mp4", ".gif"})
        moving = target.suffix.lower() == ".gif"
        if audio and moving:
            raise ValueError("Un GIF no lleva sonido; usá .mp4.")
        if seconds_each * len(images) > 1800:
            raise ValueError("El video no puede durar más de 30 minutos.")
        width -= width % 2
        height = round(width * 9 / 16 / 2) * 2
        Image = self._pillow()
        ffmpeg = None if moving else self._ffmpeg()
        with tempfile.TemporaryDirectory(prefix="nodo-video-") as raw:
            folder, shots = Path(raw), []
            for index, name in enumerate(images):
                picture = self._picture(project_id, name)
                picture.thumbnail((width, height))
                shot = Image.new("RGB", (width, height), "#000000")
                shot.paste(picture, ((width - picture.width) // 2, (height - picture.height) // 2))
                shots.append(folder / f"{index:04d}.png")
                shot.save(shots[-1])
            made = folder / ("made" + target.suffix.lower())
            if moving:
                first, *rest = [Image.open(shot) for shot in shots]
                first.save(made, save_all=True, append_images=rest, duration=round(seconds_each * 1000), loop=0)
                for picture in (first, *rest):
                    picture.close()
            else:
                # The image sequence has one frame per picture; the output repeats it up to 25 per second.
                command = [ffmpeg, "-hide_banner", "-nostdin", "-loglevel", "error", "-protocol_whitelist", "file",
                           "-framerate", f"{1 / seconds_each:.6f}", "-i", str(folder / "%04d.png")]
                if audio:
                    sound = self._read(project_id, audio, 64)
                    self._samples(project_id, audio)
                    command += ["-protocol_whitelist", "file", "-i", str(sound), "-af", "apad", "-c:a", "aac", "-shortest"]
                command += ["-r", "25", "-pix_fmt", "yuv420p", "-t", f"{seconds_each * len(images):.3f}", str(made)]
                try:
                    done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=300, check=False)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise ValueError("ffmpeg no pudo crear el video.") from exc
                if done.returncode or not made.is_file():
                    raise ValueError("ffmpeg no pudo crear el video con estos archivos.")
            data = made.read_bytes()
        self.workbench._atomic_private_write(target, data)
        return {"path": path, "seconds": round(seconds_each * len(images), 2), "images": len(images), "width": width, "height": height,
                "has_sound": bool(audio), "size_bytes": len(data)}

    def image_compare(self, project_id: str, path: str, other: str, tolerance: int = 8) -> dict[str, Any]:
        from PIL import ImageChops, ImageDraw
        one, two = self._picture(project_id, path), self._picture(project_id, other)
        if one.size != two.size:
            return {"same": False, "same_size": False, "size": list(one.size), "other_size": list(two.size),
                    "note": "Tienen tamaños distintos, así que no se comparan píxel por píxel."}
        red, green, blue = ImageChops.difference(one, two).split()
        strongest = ImageChops.lighter(ImageChops.lighter(red, green), blue)
        mask = strongest.point(lambda level: 255 if level > tolerance else 0)
        changed, box = mask.histogram()[255], mask.getbbox()
        report = {"same": not changed, "same_size": True, "changed_pixels": changed, "changed_percent": round(changed / (one.width * one.height) * 100, 4),
                  "changed_box": list(box) if box else None, "largest_difference": strongest.getextrema()[1]}
        if changed:
            marked = self._pillow().blend(two.convert("L").convert("RGB"), two, 0.25)
            marked.paste((255, 40, 80), mask=mask)
            ImageDraw.Draw(marked).rectangle([box[0] - 3, box[1] - 3, box[2] + 2, box[3] + 2], outline=(255, 210, 60), width=2)
            marked.thumbnail((1280, 1280))
            output = io.BytesIO()
            marked.save(output, "PNG", optimize=True)
            report |= {"image_base64": base64.b64encode(output.getvalue()).decode(), "image_mime_type": "image/png"}
        return report

    def image_text_read(self, project_id: str, path: str, language: str = "es-ES") -> dict[str, Any]:
        picture = self._picture(project_id, path)
        # The Windows reader wants letters of some size and refuses very large pictures.
        scale = min(3.0, 2500 / max(picture.size)) if max(picture.size) < 1200 else min(1.0, 2500 / max(picture.size))
        with tempfile.TemporaryDirectory(prefix="nodo-ocr-") as raw:
            copy = Path(raw).resolve() / "picture.png"
            picture.resize((max(40, round(picture.width * scale)), max(40, round(picture.height * scale)))).save(copy)
            lines = json.loads(self._windows_speech(_OCR, {"input": str(copy), "language": language}, 90) or "[]")
        found = [{"text": line["text"], "box": [round(value / scale) for value in line["box"]]} for line in lines]
        return {"path": path, "language": language, "text": "\n".join(line["text"] for line in found), "line_count": len(found), "lines": found,
                "note": "Reconocimiento automático local: revisá números y nombres propios."}

    # Chance, promises and time -----------------------------------------------
    def random_draw(self, project_id: str, options: list[str], count: int = 1) -> dict[str, Any]:
        self.workbench._project(project_id)
        if len(set(options)) != len(options):
            raise ValueError("Hay opciones repetidas; escribí cada una una sola vez.")
        if count > len(options):
            raise ValueError("Se piden más resultados que opciones.")
        seed = secrets.token_hex(8)
        return {"chosen": pick(options, count, seed), "options": len(options), "seed": seed,
                "how_to_check": "Calculá SHA-256 de «semilla:opción» para cada opción y ordená de menor a mayor: las primeras son las elegidas."}

    def _notebook(self, project_id: str, kind: str) -> Path:
        project = self.workbench._project(project_id)
        folder = project / ".nodo" / kind
        for part in (project / ".nodo", folder):
            if part.is_symlink():
                raise ValueError("La carpeta de NODO no puede ser un enlace.")
        return folder

    def _note(self, project_id: str, kind: str, identifier: str) -> dict[str, Any]:
        path = self._notebook(project_id, kind) / f"{identifier}.json"
        if not path.is_file():
            raise ValueError("No existe ese identificador en este proyecto.")
        return json.loads(path.read_text(encoding="utf-8"))

    def _keep(self, project_id: str, kind: str, identifier: str, note: dict[str, Any]) -> None:
        folder = self._notebook(project_id, kind)
        folder.mkdir(parents=True, exist_ok=True)
        if len(list(folder.glob("*.json"))) >= 2000:
            raise ValueError("Este proyecto llegó al límite de 2.000 registros de este tipo.")
        self.workbench._atomic_private_write(folder / f"{identifier}.json", json.dumps(note, ensure_ascii=False).encode())

    def seal_create(self, project_id: str, text: str) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        identifier, salt, at = f"seal_{now:%Y%m%d%H%M%S%f}", secrets.token_hex(16), now.isoformat()
        self._keep(project_id, "seals", identifier, {"text": text, "salt": salt, "sealed_at": at})
        return {"seal_id": identifier, "fingerprint": _seal(text, salt, at), "sealed_at": at, "characters": len(text),
                "note": "Compartí la huella ahora: es lo que después demuestra que el texto no cambió."}

    def seal_open(self, project_id: str, seal_id: str, fingerprint: str) -> dict[str, Any]:
        note = self._note(project_id, "seals", seal_id)
        intact = secrets.compare_digest(_seal(note["text"], note["salt"], note["sealed_at"]), fingerprint)
        return {"seal_id": seal_id, "intact": intact, "sealed_at": note["sealed_at"], "text": note["text"], "salt": note["salt"],
                "note": "El texto es el mismo que se selló." if intact else "La huella no coincide: el texto cambió o la huella es de otro sello."}

    def timer_start(self, project_id: str, label: str, estimate_minutes: float | None = None) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        identifier = f"timer_{now:%Y%m%d%H%M%S%f}"
        self._keep(project_id, "timers", identifier, {"label": label, "estimate_minutes": estimate_minutes, "started_at": now.isoformat()})
        return {"timer_id": identifier, "label": label, "estimate_minutes": estimate_minutes, "started_at": now.isoformat()}

    def timer_stop(self, project_id: str, timer_id: str) -> dict[str, Any]:
        note = self._note(project_id, "timers", timer_id)
        if "minutes" in note:
            raise ValueError("Esa medición ya terminó.")
        minutes = (datetime.now(timezone.utc) - datetime.fromisoformat(note["started_at"])).total_seconds() / 60
        if minutes < 0:
            raise ValueError("El reloj del equipo se atrasó desde que empezó la medición; no hay un tiempo fiable.")
        note["minutes"] = round(minutes, 4)
        folder = self._notebook(project_id, "timers")
        self.workbench._atomic_private_write(folder / f"{timer_id}.json", json.dumps(note, ensure_ascii=False).encode())
        history = [json.loads(p.read_text(encoding="utf-8")) for p in folder.glob("*.json")]
        ratios = [n["minutes"] / n["estimate_minutes"] for n in history if n.get("estimate_minutes") and "minutes" in n]
        report = {"timer_id": timer_id, "label": note["label"], "minutes": round(minutes, 2), "estimate_minutes": note["estimate_minutes"],
                  "times_the_estimate": round(minutes / note["estimate_minutes"], 2) if note["estimate_minutes"] else None, "measured_jobs": len(ratios)}
        if len(ratios) >= 3:
            report["multiply_next_estimate_by"] = round(statistics.median(ratios), 2)
        else:
            report["note"] = "Con tres mediciones o más se calcula cuánto corregir las próximas estimaciones."
        return report
