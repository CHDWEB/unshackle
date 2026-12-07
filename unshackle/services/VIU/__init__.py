from __future__ import annotations

import hashlib
import json
import math
import re
import time
import uuid
from dataclasses import dataclass, field
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import click
from langcodes import Language
from lxml import html as lxml_html
from unshackle.core.credential import Credential
from unshackle.core.manifests import HLS
from unshackle.core.service import Service
from unshackle.core.titles import Episode, Movie, Movies, Series, Title_T, Titles_T
from unshackle.core.tracks import Chapters, Subtitle, Tracks, Video

# The share page gives the original language as a short code (or an
# ott_cate value); map the common ones locally. Anything unmapped
# falls back to English with a warning, as in the CATCHPLAY port.
_LANGUAGE_CODES = {
    "zh": "zho",
    "chi": "zho",
    "en": "eng",
    "ja": "jpn",
    "ko": "kor",
    "th": "tha",
    "id": "ind",
    "ms": "msa",
    "hi": "hin",
    "ta": "tam",
    "te": "tel",
    "ml": "mal",
    "bn": "ben",
    "my": "mya",
    "km": "khm",
    "vi": "vie",
    "ar": "ara",
}


@dataclass
class _Segment:
    duration: float
    url: str
    key_line: str | None = None


@dataclass
class _Variant:
    """One quality's segments merged across distribution chunks."""

    identity: str
    first_url: str
    segments: list[_Segment] = field(default_factory=list)
    seen_urls: set[str] = field(default_factory=set)
    codec: Video.Codec | None = None
    width: int | None = None
    height: int | None = None
    bitrate: int | None = None


class VIU(Service):
    """
    Viu service for viu.com (region taken from the share URL).

    Version: 1.0.0
    Authorization: Guest/device token (no account needed)

    Tips:
        - Input may be a full URL or a bare product ID:
            https://www.viu.com/ott/hk/zh/vod/2255933/...
    """

    ALIASES = ("Viu",)
    # No GEOFENCE: Viu serves many regions and the share URL names the
    # region, so a fixed fence would proxy to the wrong country.
    AUTH_METHODS = ()
    TITLE_RE = (
        r"^(?:https?://(?:www\.)?viu\.com/ott/(?P<region>[a-z]{2})"
        r"/(?P<language>[a-z]{2})/vod/)?(?P<title_id>\d+)"
    )

    @staticmethod
    @click.command(name="VIU", short_help="https://www.viu.com", help=__doc__)
    @click.argument("title", type=str)
    @click.pass_context
    def cli(ctx: click.Context, **kwargs: Any) -> VIU:
        return VIU(ctx, **kwargs)

    def __init__(self, ctx: click.Context, title: str) -> None:
        self.title = title

        super().__init__(ctx)

        self.cdm = ctx.obj.cdm
        self.profile = (
            ctx.parent.params.get("profile") if ctx.parent else None
        ) or "default"

        # Set by authenticate(): region values from the share page.
        self.area_id: str | None = None
        self.language_flag_id: Any = None
        self.country_code: str | None = None
        self._share_data: dict[str, Any] | None = None

        if self.config is None:
            raise OSError("config.yaml is missing for this service.")

    def authenticate(
        self, cookies: CookieJar | None = None, credential: Credential | None = None
    ) -> None:
        # Loads the cookie jar into self.session and stores self.credential.
        # The source login is a guest/device token: no account is used,
        # so cookies/credentials are accepted but not required.
        super().authenticate(cookies, credential)

        region, language, title_id = self._parse_title()
        # The source visits the region landing page before the share page.
        self.session.get(
            url=self.config["endpoints"]["landing_page"].format(region=region)
        )
        data = self._fetch_share_data(region, language, title_id)
        runtime = data["props"]["initialState"]["app"]["runtimeInfo"]
        self.area_id = str(runtime["areaId"])
        self.language_flag_id = runtime["languageFlagId"]
        self.country_code = str(runtime["region"]["countryCodes"][0]).upper()

        params = self._region_params(ut="0")
        region_config = self.session.get(
            url=self.config["endpoints"]["config"], params=params
        ).json()
        response = self.session.post(
            url=self.config["endpoints"]["auth_token"],
            params=params,
            json={
                "appVersion": self.config["client"]["app_version"],
                "carrierId": region_config["carrier"]["id"],
                "countryCode": region_config["countryCode"],
                "language": self.language_flag_id,
                "platform": "browser",
                "platformFlagLabel": "web",
                "uuid": str(uuid.uuid4()),
            },
        ).json()
        if response.get("status") != 1 or not response.get("token"):
            raise OSError(
                response.get("message")
                or response.get("error")
                or "Viu guest token request failed"
            )
        self.session.headers.update(
            {"authorization": f"Bearer {response['token']}"}
        )

    def get_titles(self) -> Titles_T:
        """Fetch the share page + product list; return Movie or Series."""
        region, language, title_id = self._parse_title()
        data = self._fetch_share_data(region, language, title_id)
        if self.area_id is None:
            # authenticate() normally fills these; get_titles can also be
            # reached through the title cache without it in some flows.
            runtime = data["props"]["initialState"]["app"]["runtimeInfo"]
            self.area_id = str(runtime["areaId"])
            self.language_flag_id = runtime["languageFlagId"]
            self.country_code = str(runtime["region"]["countryCodes"][0]).upper()

        fallback = data["props"]["pageProps"]["fallback"]
        detail = fallback[f'@"PRODUCT_DETAIL","{title_id}",0,true,']["data"]
        series = detail["series"]
        series_id = series["series_id"]
        original_language = self._original_language(series)
        # Original title as-is; English renaming is a framework job now.
        name = str(series["name"])
        is_film = bool(detail["current_product"]["is_movie"])

        params = self._region_params(ut="0")
        params.update(
            {
                "r": "/vod/product-list",
                "os_flag_id": "1",
                "series_id": series_id,
                "size": "-1",
                "sort": "desc",
            }
        )
        response = self.session.get(
            url=self.config["endpoints"]["mobile"], params=params
        ).json()
        products = response["data"]["product_list"]
        if not products:
            raise ValueError("Viu product list is empty for this title")
        year = self._year(products[0].get("schedule_start_time"))
        share_url = self.config["endpoints"]["share_page"].format(
            region=region, language=language, title_id=title_id
        )

        def title_data(product: dict[str, Any]) -> dict[str, Any]:
            return {
                **product,
                "area_id": self.area_id,
                "language_flag_id": self.language_flag_id,
                "country_code": self.country_code,
                "url": share_url,
            }

        if is_film:
            return Movies(
                [
                    Movie(
                        id_=str(products[0]["ccs_product_id"]),
                        service=self.__class__,
                        name=name,
                        year=year,
                        language=original_language,
                        data=title_data(products[0]),
                    )
                ]
            )

        episodes = [
            Episode(
                id_=str(product["ccs_product_id"]),
                service=self.__class__,
                title=name,
                season=1,
                number=product["number"],
                name=product.get("synopsis") or None,
                year=year,
                language=original_language,
                data=title_data(product),
            )
            for product in products
        ]
        return Series(episodes)

    def get_tracks(self, title: Title_T) -> Tracks:
        """Return HLS video tracks plus subtitle tracks.

        user_level titles are distributed in 180-second chunks (as in
        the source): each chunk's media playlists are fetched and the
        segments merged per quality into one local media playlist file,
        which the framework then downloads via Track.from_file. AES-128
        keys stay as EXT-X-KEY lines in that playlist; the framework
        fetches the key URI itself, so no custom key hook is needed.
        """
        data = title.data or {}
        tracks = Tracks()
        if data.get("user_level"):
            self._add_chunked_tracks(title, tracks)
        else:
            self._add_distributed_tracks(title, tracks, duration_start=None)
        self._add_subtitles(title, tracks)
        return tracks

    def get_chapters(self, title: Title_T) -> Chapters:
        """Return no chapters; Viu does not expose chapter markers."""
        return Chapters()

    # -- playback -----------------------------------------------------

    def _distribute(
        self, title: Title_T, duration_start: int | None
    ) -> dict[str, str]:
        """One playback/distribute call; returns the airplayurl mapping."""
        data = title.data or {}
        params = {
            "platform_flag_label": "web",
            "area_id": data.get("area_id") or self.area_id,
            "language_flag_id": data.get("language_flag_id")
            or self.language_flag_id,
            "platformFlagLabel": "web",
            "areaId": data.get("area_id") or self.area_id,
            "languageFlagId": data.get("language_flag_id")
            or self.language_flag_id,
            "countryCode": data.get("country_code") or self.country_code,
            "ut": "1",
            "ccs_product_id": title.id,
        }
        if duration_start is not None:
            params["duration"] = str(self.config["client"]["chunk_seconds"])
            params["duration_start"] = str(duration_start)
        response = self.session.get(
            url=self.config["endpoints"]["distribute"], params=params
        ).json()
        return response["data"]["stream"]["airplayurl"]

    def _add_distributed_tracks(
        self, title: Title_T, tracks: Tracks, duration_start: int | None
    ) -> None:
        """Non-chunked path: add tracks from each distributed playlist."""
        for playlist_id, playlist_url in self._distribute(
            title, duration_start
        ).items():
            text = self._fetch_playlist(playlist_url)
            if "#EXT-X-STREAM-INF" in text:
                manifest_tracks = HLS.from_text(text, playlist_url).to_tracks(
                    language=title.language
                )
                held = {Tracks.signature(track) for track in tracks}
                tracks.add(
                    [
                        track
                        for track in manifest_tracks
                        if Tracks.signature(track) not in held
                    ],
                    warn_only=True,
                )
            else:
                tracks.add(
                    Video(
                        id_=self._track_id(title, str(playlist_id)),
                        url=playlist_url,
                        language=title.language or Language.get("eng"),
                        descriptor=Video.Descriptor.HLS,
                        height=self._height_hint(playlist_id, playlist_url),
                    ),
                    warn_only=True,
                )

    def _add_chunked_tracks(self, title: Title_T, tracks: Tracks) -> None:
        """Chunked path: merge chunk segments per quality, write locally."""
        data = title.data or {}
        chunk = int(self.config["client"]["chunk_seconds"])
        variants: dict[str, _Variant] = {}
        extra_tracks: list[Any] = []

        for duration_start in range(0, int(data["time_duration"]), chunk):
            for playlist_id, playlist_url in self._distribute(
                title, duration_start
            ).items():
                text = self._fetch_playlist(playlist_url)
                if "#EXT-X-STREAM-INF" in text:
                    self._collect_master_chunk(
                        title,
                        text,
                        playlist_url,
                        variants,
                        extra_tracks,
                        first_chunk=duration_start == 0,
                    )
                else:
                    variant = variants.setdefault(
                        str(playlist_id),
                        _Variant(
                            identity=str(playlist_id),
                            first_url=playlist_url,
                            height=self._height_hint(playlist_id, playlist_url),
                        ),
                    )
                    self._merge_segments(variant, text, playlist_url)

        for variant in variants.values():
            if not variant.segments:
                continue
            playlist_path = self._write_merged_playlist(title, variant)
            tracks.add(
                Video(
                    id_=self._track_id(title, variant.identity),
                    url=variant.first_url,
                    language=title.language or Language.get("eng"),
                    descriptor=Video.Descriptor.HLS,
                    from_file=playlist_path,
                    codec=variant.codec,
                    width=variant.width,
                    height=variant.height,
                    bitrate=variant.bitrate,
                ),
                warn_only=True,
            )
        # Separate audio/subtitle renditions from a master playlist are
        # taken from the first chunk only; the source assumes the
        # distributed playlists are video-only (muxed audio).
        if extra_tracks:
            self.log.warning(
                " ! Master playlist has separate audio/subtitle renditions; "
                "only the first chunk's are kept"
            )
            tracks.add(extra_tracks, warn_only=True)

    def _collect_master_chunk(
        self,
        title: Title_T,
        text: str,
        playlist_url: str,
        variants: dict[str, _Variant],
        extra_tracks: list[Any],
        first_chunk: bool,
    ) -> None:
        manifest_tracks = HLS.from_text(text, playlist_url).to_tracks(
            language=title.language
        )
        for track in manifest_tracks:
            if not isinstance(track, Video):
                if first_chunk:
                    extra_tracks.append(track)
                continue
            identity = (
                f"{track.width}x{track.height}-{track.bitrate}-{track.codec}"
            )
            variant = variants.setdefault(
                identity,
                _Variant(
                    identity=identity,
                    first_url=str(track.url),
                    codec=track.codec,
                    width=track.width,
                    height=track.height,
                    bitrate=track.bitrate,
                ),
            )
            media_text = self._fetch_playlist(str(track.url))
            self._merge_segments(variant, media_text, str(track.url))

    def _merge_segments(
        self, variant: _Variant, text: str, playlist_url: str
    ) -> None:
        for segment in self._parse_media_playlist(text, playlist_url):
            if segment.url in variant.seen_urls:
                continue
            variant.seen_urls.add(segment.url)
            variant.segments.append(segment)

    @staticmethod
    def _parse_media_playlist(text: str, playlist_url: str) -> list[_Segment]:
        """Segments (absolute URLs) with their EXT-X-KEY line, if any."""
        segments: list[_Segment] = []
        key_line: str | None = None
        duration = 0.0
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if line.startswith("#EXT-X-KEY:"):
                key_line = VIU._absolutize_key_line(line, playlist_url)
            elif line.startswith("#EXTINF:"):
                duration = float(line[len("#EXTINF:") :].split(",")[0] or 0)
            elif line and not line.startswith("#"):
                segments.append(
                    _Segment(
                        duration=duration,
                        url=urljoin(playlist_url, line),
                        key_line=key_line,
                    )
                )
                duration = 0.0
        return segments

    @staticmethod
    def _absolutize_key_line(line: str, playlist_url: str) -> str:
        match = re.search(r'URI="([^"]+)"', line)
        if not match:
            return line
        return (
            line[: match.start(1)]
            + urljoin(playlist_url, match.group(1))
            + line[match.end(1) :]
        )

    def _write_merged_playlist(self, title: Title_T, variant: _Variant) -> Path:
        """Write the merged media playlist under the service cache dir."""
        target_duration = max(
            1, math.ceil(max(segment.duration for segment in variant.segments))
        )
        lines = [
            "#EXTM3U",
            "#EXT-X-VERSION:3",
            "#EXT-X-MEDIA-SEQUENCE:0",
            f"#EXT-X-TARGETDURATION:{target_duration}",
        ]
        current_key: str | None = None
        for segment in variant.segments:
            if segment.key_line != current_key:
                if segment.key_line:
                    lines.append(segment.key_line)
                current_key = segment.key_line
            lines.append(f"#EXTINF:{segment.duration:.6f},")
            lines.append(segment.url)
        lines.append("#EXT-X-ENDLIST")

        self.cache_dir.mkdir(parents=True, exist_ok=True)
        name = hashlib.sha1(
            f"{title.id}-{variant.identity}".encode()
        ).hexdigest()[:16]
        path = self.cache_dir / f"viu-{name}.m3u8"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def _add_subtitles(self, title: Title_T, tracks: Tracks) -> None:
        """Subtitle tracks from the detail API, as in the source.

        No script conversion and no copied extra language track: that
        conversion belongs to the framework now, and copying without
        converting would mislabel the subtitle language.
        """
        data = title.data or {}
        params = {
            "platform_flag_label": "web",
            "area_id": data.get("area_id") or self.area_id,
            "language_flag_id": data.get("language_flag_id")
            or self.language_flag_id,
            "platformFlagLabel": "web",
            "areaId": data.get("area_id") or self.area_id,
            "languageFlagId": data.get("language_flag_id")
            or self.language_flag_id,
            "countryCode": data.get("country_code") or self.country_code,
            "ut": "1",
            "r": "/vod/detail",
            "product_id": data.get("product_id"),
            "os_flag_id": "1",
        }
        response = self.session.get(
            url=self.config["endpoints"]["mobile"], params=params
        ).json()
        subtitles = (
            response.get("data", {}).get("current_product", {}).get("subtitle")
            or []
        )
        for subtitle in subtitles:
            code = str(subtitle["code"])
            if code == "zh":
                code = "zh-Hans"
            url = str(subtitle["url"])
            tracks.add(
                Subtitle(
                    id_=hashlib.sha1(f"{code}-{url}".encode()).hexdigest(),
                    url=url,
                    codec=self._subtitle_codec(url),
                    language=self._language(code),
                ),
                warn_only=True,
            )

    # -- helpers --------------------------------------------------------

    def _parse_title(self) -> tuple[str, str, str]:
        match = re.match(self.TITLE_RE, self.title)
        if not match:
            raise ValueError("Could not parse a title ID - is the URL/ID correct?")
        return (
            match.group("region") or self.config["default_region"],
            match.group("language") or self.config["default_language"],
            match.group("title_id"),
        )

    def _fetch_share_data(
        self, region: str, language: str, title_id: str
    ) -> dict[str, Any]:
        if self._share_data is not None:
            return self._share_data
        share_url = self.config["endpoints"]["share_page"].format(
            region=region, language=language, title_id=title_id
        )
        # Decode as UTF-8 instead of trusting response.text: without a
        # charset header, requests falls back to latin-1 and Chinese
        # titles come back as mojibake.
        html_text = self.session.get(url=share_url).content.decode()
        page = lxml_html.fromstring(html_text)
        scripts = page.xpath("//script[@id='__NEXT_DATA__']")
        if not scripts or not scripts[0].text_content():
            raise ValueError("Could not find __NEXT_DATA__ on the share page")
        self._share_data = json.loads(scripts[0].text_content())
        return self._share_data

    def _region_params(self, ut: str) -> dict[str, Any]:
        return {
            "platform_flag_label": "web",
            "area_id": self.area_id,
            "language_flag_id": self.language_flag_id,
            "platformFlagLabel": "web",
            "areaId": self.area_id,
            "languageFlagId": self.language_flag_id,
            "countryCode": self.country_code,
            "ut": ut,
        }

    def _fetch_playlist(self, url: str) -> str:
        return self.session.get(url=url).content.decode()

    @staticmethod
    def _track_id(title: Title_T, identity: str) -> str:
        return hashlib.sha1(f"{title.id}-{identity}".encode()).hexdigest()[:16]

    @staticmethod
    def _height_hint(playlist_id: Any, playlist_url: str) -> int | None:
        """Height from a '720p'-style playlist id/URL, when present."""
        match = re.search(r"(\d{3,4})p\b", f"{playlist_id} {playlist_url}")
        return int(match.group(1)) if match else None

    @staticmethod
    def _subtitle_codec(url: str) -> Subtitle.Codec:
        suffix = Path(urlparse(url).path).suffix.lstrip(".").lower()
        try:
            return Subtitle.Codec.from_mime(suffix)
        except ValueError:
            # The source always tags these SubRip.
            return Subtitle.Codec.SubRip

    def _original_language(self, series: dict[str, Any]) -> Language:
        language = series.get("series_language")
        if not language:
            language = series.get("ott_cate")
            if language == "nowe":
                raise ValueError("please use Nowe Service")
        return self._language(str(language or ""))

    def _language(self, code: str) -> Language:
        normalized = code.strip().replace("_", "-")
        if normalized:
            try:
                return Language.get(normalized)
            except LookupError:
                pass
            tag = _LANGUAGE_CODES.get(normalized.lower())
            if tag:
                return Language.get(tag)
        self.log.warning(f" ! Unknown language code {code!r} - defaulting to eng")
        return Language.get("eng")

    @staticmethod
    def _year(value: Any) -> int | None:
        """Year of a unix timestamp, or None (titles reject year <= 0)."""
        try:
            year = time.localtime(int(value)).tm_year
        except (TypeError, ValueError, OverflowError, OSError):
            return None
        return year if year > 0 else None
