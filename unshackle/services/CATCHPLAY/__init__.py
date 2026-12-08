from __future__ import annotations

import json
import re
from http.cookiejar import CookieJar
from typing import Any

import click
from langcodes import Language
from lxml import html as lxml_html
from unshackle.core.constants import AnyTrack
from unshackle.core.credential import Credential
from unshackle.core.manifests import DASH
from unshackle.core.service import Service
from unshackle.core.titles import Episode, Movie, Movies, Series, Title_T, Titles_T
from unshackle.core.tracks import Chapters, Tracks

# The share page gives the original language only as a country code
# (countryCodes), which the source mapped through hktw's language
# helper. Map the common production countries locally; anything else
# falls back to English with a warning, as in the HAMIVIDEO port.
_COUNTRY_LANGUAGES = {
    "TW": "zho",
    "HK": "zho",
    "CN": "zho",
    "JP": "jpn",
    "KR": "kor",
    "US": "eng",
    "GB": "eng",
    "FR": "fra",
    "DE": "deu",
    "ES": "spa",
    "IT": "ita",
    "TH": "tha",
    "ID": "ind",
    "MY": "msa",
    "SG": "eng",
    "IN": "hin",
}


class CATCHPLAY(Service):
    """
    CatchPlay+ service for catchplay.com (Taiwan).

    Version: 1.0.0
    Authorization: Credentials (username/password)
    Geofence: TW

    Tips:
        - Input may be a full URL or a bare program ID:
            https://www.catchplay.com/tw/video/aad8a035-fc3d-46e2-8294-f99b57d185b0
    """

    ALIASES = ("CatchPlay",)
    GEOFENCE = ("TW",)
    AUTH_METHODS = ("credentials",)
    TITLE_RE = (
        r"^(?:https?://(?:www\.)?catchplay\.com/(?P<region>[a-z]{2})/video/)?"
        r"(?P<title_id>[\w-]+)"
    )

    @staticmethod
    @click.command(
        name="CATCHPLAY", short_help="https://www.catchplay.com", help=__doc__
    )
    @click.argument("title", type=str)
    @click.pass_context
    def cli(ctx: click.Context, **kwargs: Any) -> CATCHPLAY:
        return CATCHPLAY(ctx, **kwargs)

    def __init__(self, ctx: click.Context, title: str) -> None:
        self.title = title

        super().__init__(ctx)

        self.cdm = ctx.obj.cdm
        self.profile = (
            ctx.parent.params.get("profile") if ctx.parent else None
        ) or "default"

        # Set by authenticate(): the CatchPlay bearer token.
        self.token: str | None = None

        if self.config is None:
            raise OSError("config.yaml is missing for this service.")

    def authenticate(
        self, cookies: CookieJar | None = None, credential: Credential | None = None
    ) -> None:
        # Loads the cookie jar into self.session and stores self.credential.
        # The source login is username/password only; cookies alone
        # cannot produce a token, so they are not an auth method here.
        super().authenticate(cookies, credential)

        cache = self.cache.get(f"token_{self.profile}")
        cached_token = cache.data.get("token") if cache else None
        # A cached token belongs to the credential that created it:
        # never reuse it for a different account on the same profile.
        if (
            cached_token
            and credential is not None
            and cache.data.get("credential_sha1") not in (None, credential.sha1)
        ):
            cached_token = None

        if cached_token and self._token_is_valid(cached_token):
            self.log.info(" + Using cached token")
            self.token = cached_token
        elif credential is not None:
            self.token = self._login(credential)
            cache.set(
                data={"token": self.token, "credential_sha1": credential.sha1}
            )
        else:
            raise OSError(
                "Service requires Credentials (username/password) "
                "in unshackle.yaml."
            )

        # The source sends the bearer token on the share-page fetch too.
        self.session.headers.update({"authorization": f"Bearer {self.token}"})

    def _token_is_valid(self, token: str) -> bool:
        """True when the cached bearer token still passes /me (source check)."""
        response = self.session.get(
            url=self.config["endpoints"]["me"],
            headers={"Authorization": f"Bearer {token}"},
        )
        return response.status_code == 200

    def _login(self, credential: Credential) -> str:
        """Username/password login, as in the source service."""
        response = self.session.post(
            url=self.config["endpoints"]["login"],
            json={
                "username": credential.username,
                "password": credential.password,
                "rememberMe": True,
            },
            headers={"User-Agent": self.config["client"]["login_user_agent"]},
        )
        payload = response.json()
        token = payload.get("access_token")
        if not token:
            raise OSError(
                payload.get("message")
                or payload.get("error")
                or "CatchPlay login failed"
            )
        return str(token)

    def get_titles(self) -> Titles_T:
        """Fetch the share page and return the Movie or the Series."""
        match = re.match(self.TITLE_RE, self.title)
        if not match:
            raise ValueError("Could not parse a title ID - is the URL/ID correct?")
        region = match.group("region") or self.config["default_region"]
        share_url = self.config["endpoints"]["share_page"].format(
            region=region, title_id=match.group("title_id")
        )
        # Decode as UTF-8 instead of trusting response.text: without a
        # charset header, requests falls back to latin-1 and Chinese
        # titles come back as mojibake.
        html_text = self.session.get(url=share_url).content.decode()
        page = lxml_html.fromstring(html_text)
        scripts = page.xpath("//script[@id='__NEXT_DATA__']")
        if not scripts or not scripts[0].text_content():
            raise ValueError("Could not find __NEXT_DATA__ on the share page")
        data = json.loads(scripts[0].text_content())
        apollo = data["props"]["apolloState"]
        program_id = data["query"]["id"]
        # Some series pages do not include a direct Program:<query id>
        # entry; their main program is only reachable through ROOT_QUERY.
        program = apollo.get(f"Program:{program_id}")

        if isinstance(program, dict) and program.get("type") == "MOVIE":
            return Movies(
                [
                    Movie(
                        id_=program_id,
                        service=self.__class__,
                        name=self._program_title(program),
                        year=self._year(program.get("releaseYear")),
                        language=self._language(program),
                        data={"url": share_url},
                    )
                ]
            )

        main_program = self._resolve_main_program(apollo, program_id, program)
        if not isinstance(main_program, dict):
            root_query = apollo.get("ROOT_QUERY") or {}
            self.log.warning(
                "CatchPlay share page has no resolvable program for "
                f"{program_id}; apolloState keys: {list(apollo)[:40]}; "
                f"ROOT_QUERY keys: {list(root_query)[:40]}"
            )
            raise ValueError(
                f"Could not find program {program_id} in the share page data"
            )
        if main_program.get("type") == "MOVIE":
            return Movies(
                [
                    Movie(
                        id_=program_id,
                        service=self.__class__,
                        name=self._program_title(main_program),
                        year=self._year(main_program.get("releaseYear")),
                        language=self._language(main_program),
                        data={"url": share_url},
                    )
                ]
            )
        title = self._program_title(main_program)
        language = self._series_language(apollo, main_program)

        episodes = []
        year: int | None = None
        for season_ref in main_program.get("children") or []:
            season_id = season_ref["__ref"]
            season = apollo[season_id]
            season_number = self._season_number(season)
            if year is None:
                year = self._year(
                    season.get("releaseYear")
                    or str(season.get("publishedDate") or "")[:4]
                )
            for number, episode_ref in enumerate(
                season.get("children") or [], start=1
            ):
                episodes.append(
                    Episode(
                        id_=episode_ref["__ref"].replace("Program:", ""),
                        service=self.__class__,
                        title=title,
                        season=season_number,
                        number=number,
                        year=year,
                        language=language,
                        data={"url": share_url},
                    )
                )
        return Series(episodes)

    def get_tracks(self, title: Title_T) -> Tracks:
        """Return DASH tracks from both client profiles, as the source does.

        The Android TV profile yields the H.265 manifest and the web
        profile the H.264 one. Tracks the second manifest repeats
        (same audio/subtitles) are skipped by signature, because the
        real Tracks.add() rejects duplicate IDs.
        """
        if self.token is None:
            raise OSError("Not authenticated - run authenticate() first")
        if title.data is None:
            title.data = {}
        title.data["license"] = {}

        tracks = Tracks()
        for profile in ("android_tv", "web"):
            profile_tracks = self._fetch_profile_tracks(title, profile)
            held = {Tracks.signature(track) for track in tracks}
            tracks.add(
                [
                    track
                    for track in profile_tracks
                    if Tracks.signature(track) not in held
                ],
                warn_only=True,
            )
        return tracks

    def get_chapters(self, title: Title_T) -> Chapters:
        """Return no chapters; CatchPlay does not expose chapter markers."""
        return Chapters()

    def get_widevine_license(
        self, *, challenge: bytes, title: Title_T, track: AnyTrack
    ) -> bytes | str | None:
        """POST the CDM challenge to the track's license URL.

        The source first POSTed a dummy initial challenge; that
        pre-request is not ported, because the framework supplies the
        real challenge. The license response is returned raw, as the
        source returned it to its CDM.
        """
        license_info = track.data.get("license")
        if not license_info and title.data:
            license_info = (title.data.get("license") or {}).get(track.id)
        if not license_info:
            raise ValueError(
                "No Widevine license info for this track - "
                "get_tracks() stored none"
            )
        response = self.session.post(
            url=license_info["url"],
            data=challenge,
            headers=license_info.get("extraHeaders") or None,
        )
        response.raise_for_status()
        return response.content

    def _fetch_profile_tracks(self, title: Title_T, profile: str) -> Tracks:
        """One playback pass (play -> mediaInfo -> MPD) for a client profile."""
        client = self.config["client"][profile]
        play_headers = {
            **client["play_headers"],
            "authorization": f"Bearer {self.token}",
        }
        play = self.session.post(
            url=self.config["endpoints"]["play"],
            json={
                "force": False,
                "programType": "Video",
                "videoId": title.id,
                "watchType": "movie",
            },
            headers=play_headers,
        ).json()["data"]

        media_headers = {
            **play_headers,
            **client["media_headers"],
            "authorization": f"Bearer {play['playToken']}",
        }
        media = self.session.get(
            url=self.config["endpoints"]["media_info"].format(
                video_id=play["catchplayVideoId"]
            ),
            headers=media_headers,
        ).json()
        mpd_url = media["videoUrl"].replace("-m.mpd", ".mpd")
        # Fetch the MPD with the playback headers, as the source does,
        # instead of letting DASH.from_url refetch it bare.
        mpd_text = self.session.get(url=mpd_url, headers=media_headers).content.decode()
        tracks = DASH.from_text(mpd_text, mpd_url).to_tracks(language=title.language)

        license_info = media.get("license")
        if license_info:
            for track in tracks:
                if isinstance(track.data, dict):
                    track.data["license"] = license_info
                title.data["license"][track.id] = license_info
        return tracks

    @staticmethod
    def _resolve_main_program(
        apollo: dict[str, Any], program_id: str, program: Any
    ) -> dict[str, Any] | None:
        """Resolve the main program from ROOT_QUERY references.

        The exact getMainProgram({"id":"..."}) key is not stable across
        page variants: argument formatting and extra arguments differ,
        and some pages expose the program under a different query. Walk
        every __ref under ROOT_QUERY and score the targets instead of
        depending on one exact key.
        """
        candidates: list[tuple[int, dict[str, Any]]] = []

        def consider(context: str, ref: Any) -> None:
            if not isinstance(ref, str):
                return
            target = apollo.get(ref)
            if not isinstance(target, dict):
                return
            score = 0
            if program_id in context:
                score += 100
            if "getMainProgram" in context:
                score += 50
            elif "getProgram" in context:
                score += 40
            if target.get("children"):
                score += 20
            if target.get("type") in ("MOVIE", "SERIES"):
                score += 10
            if target.get("title"):
                score += 5
            if ref == f"Program:{program_id}":
                score += 100
            candidates.append((score, target))

        def walk(context: str, value: Any) -> None:
            if isinstance(value, dict):
                if "__ref" in value:
                    consider(context, value.get("__ref"))
                for key, item in value.items():
                    walk(f"{context} {key}", item)
            elif isinstance(value, list):
                for item in value:
                    walk(context, item)

        root_query = apollo.get("ROOT_QUERY")
        if isinstance(root_query, dict):
            walk("ROOT_QUERY", root_query)

        # Direct apolloState entries whose own id fields match, in case
        # the entity key is not Program:<query id>.
        for key, target in apollo.items():
            if not isinstance(target, dict) or not key.startswith("Program:"):
                continue
            for field in ("id", "programId", "videoId"):
                if str(target.get(field) or "") == program_id:
                    candidates.append((120, target))
                    break

        if candidates:
            candidates.sort(key=lambda item: item[0], reverse=True)
            if candidates[0][0] > 0:
                return candidates[0][1]
        # Fall back to the direct entry when it carries the series
        # structure itself.
        return program if isinstance(program, dict) else None

    @staticmethod
    def _program_title(program: dict[str, Any]) -> str:
        """English title, as the source uses; first available otherwise."""
        title = program.get("title") or {}
        if isinstance(title, dict):
            if title.get("eng"):
                return str(title["eng"])
            for value in title.values():
                if value:
                    return str(value)
        elif title:
            return str(title)
        raise ValueError("Could not find a title on the share page")

    @staticmethod
    def _year(value: Any) -> int | None:
        """A positive year int, or None (Movie/Episode reject year <= 0)."""
        if isinstance(value, int) and value > 0:
            return value
        if isinstance(value, str) and value.isdigit() and int(value) > 0:
            return int(value)
        return None

    @staticmethod
    def _season_number(season: dict[str, Any]) -> int:
        """Season number from title.short ('S1' -> 1, '' -> 0, as source)."""
        short = str((season.get("title") or {}).get("short") or "")
        digits = re.search(r"\d+", short.replace("S", ""))
        return int(digits.group(0)) if digits else 0

    def _series_language(
        self, apollo: dict[str, Any], main_program: dict[str, Any]
    ) -> Language:
        """Original language: main program's countryCodes, else a season's."""
        language = self._language(main_program, required=False)
        if language is not None:
            return language
        for season_ref in main_program.get("children") or []:
            language = self._language(apollo[season_ref["__ref"]], required=False)
            if language is not None:
                return language
        self.log.warning(" ! No countryCodes on the share page - defaulting to eng")
        return Language.get("eng")

    def _language(
        self, program: dict[str, Any], required: bool = True
    ) -> Language | None:
        """Language for a program's first countryCode, or None/eng fallback.

        The source reads countryCodes[0] for movies and
        countryCodes['json'][0] for the series main program, so both
        shapes are accepted here.
        """
        codes = program.get("countryCodes")
        if isinstance(codes, dict):
            codes = codes.get("json")
        code = codes[0] if codes else None
        if not code:
            if required:
                self.log.warning(
                    " ! No countryCodes on the share page - defaulting to eng"
                )
                return Language.get("eng")
            return None
        code = str(code)
        if "-" in code:
            try:
                return Language.get(code)
            except LookupError:
                pass
        tag = _COUNTRY_LANGUAGES.get(code.upper())
        if tag:
            return Language.get(tag)
        self.log.warning(f" ! Unknown country code {code!r} - defaulting to eng")
        return Language.get("eng")
