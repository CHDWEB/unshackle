from __future__ import annotations

import logging
import re
from pathlib import Path

import requests as http_requests
from langcodes import Language

from unshackle.core.tracks import Subtitle, Tracks

_FANHUAJI_URL = "https://api.zhconvert.org/convert"


def _zh_script(language: object) -> str | None:
    text = str(language or "").replace("_", "-").lower()
    if not text:
        return None

    if text in {"zh-hans", "zh-cn", "zh-sg", "cmn-hans", "cmn-cn", "cmn-sg"}:
        return "Hans"
    if text in {"zh-hant", "zh-tw", "zh-hk", "zh-mo", "cmn-hant", "cmn-tw", "cmn-hk", "cmn-mo"}:
        return "Hant"

    parts = set(text.split("-"))
    if "hans" in parts:
        return "Hans"
    if "hant" in parts:
        return "Hant"
    if "cn" in parts or "sg" in parts:
        return "Hans"
    if "tw" in parts or "hk" in parts or "mo" in parts:
        return "Hant"
    return None


def _clean_fanhuaji_text(text: str) -> str:
    if "by 繁化姬" in text:
        text = re.sub(r"^.*by 繁化姬.*(?:\r?\n)?", "", text, flags=re.MULTILINE)
    text = text.replace("0\n00:00:00,000 --> 00:00:00,000", "")
    text = text.replace("0\r\n00:00:00,000 --> 00:00:00,000", "")
    return text


def _convert_text(text: str, converter: str) -> str:
    response = http_requests.post(
        _FANHUAJI_URL,
        data={"converter": converter, "text": text},
        timeout=60,
    )
    response.raise_for_status()
    converted = response.json()["data"]["text"]
    return _clean_fanhuaji_text(converted)


def _pick_downloaded_subtitle(subtitles: list[Subtitle], script: str) -> Subtitle | None:
    for subtitle in subtitles:
        if _zh_script(getattr(subtitle, "language", None)) != script:
            continue
        path = getattr(subtitle, "path", None)
        if path and Path(path).exists():
            return subtitle
    return None


def _converted_path(source: Subtitle, target_language: str) -> Path:
    assert source.path is not None
    source_path = Path(source.path)
    suffix = source_path.suffix or f".{source.codec.extension if source.codec else 'srt'}"
    return source_path.with_name(f"{source_path.stem}.{target_language}{suffix}")


def complete_zh_subtitles(tracks: Tracks, *, log: logging.Logger | None = None) -> int:
    """Fill a missing Simplified/Traditional Chinese subtitle from the other side.

    If both Simplified and Traditional are present, or neither is present, nothing
    is changed. The generated Simplified track is labelled zh-cn and the Traditional
    one zh-Hant. Conversion uses the FanHuaJi API (api.zhconvert.org), so the
    subtitle text is sent to that service. Failures are logged and ignored so
    subtitle conversion never aborts a download.
    """
    subtitles = list(getattr(tracks, "subtitles", []) or [])
    hans = _pick_downloaded_subtitle(subtitles, "Hans")
    hant = _pick_downloaded_subtitle(subtitles, "Hant")

    if (hans and hant) or (not hans and not hant):
        return 0

    source: Subtitle | None
    if hans:
        source = hans
        target_language = "zh-Hant"
        target_name = "Traditional Chinese"
        converter = "Traditional"
    else:
        source = hant
        target_language = "zh-cn"
        target_name = "Simplified Chinese"
        converter = "Simplified"

    assert source is not None and source.path is not None
    try:
        source_path = Path(source.path)
        source_text = source_path.read_text(encoding="utf-8-sig")
        converted_text = _convert_text(source_text, converter)
        target_path = _converted_path(source, target_language)
        target_path.write_text(converted_text, encoding="utf-8")
    except Exception as exc:
        if log:
            log.warning(f"Failed to create {target_language} subtitle via FanHuaJi: {exc}")
        return 0

    converted = Subtitle(
        str(target_path),
        Language.get(target_language),
        is_original_lang=getattr(source, "is_original_lang", False),
        descriptor=Subtitle.Descriptor.URL,
        codec=getattr(source, "codec", None),
        cc=getattr(source, "cc", False),
        sdh=getattr(source, "sdh", False),
        forced=getattr(source, "forced", False),
        name=target_name,
        id_=f"{source.id}-{target_language}",
        data={"converted_from_subtitle": source.id, "converter": "FanHuaJi"},
    )
    converted.path = target_path
    tracks.subtitles.append(converted)

    if log:
        log.info(f"Created missing {target_language} subtitle from {source.language} via FanHuaJi")
    return 1
