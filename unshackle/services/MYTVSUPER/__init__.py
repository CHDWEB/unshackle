from __future__ import annotations

import hashlib
import json
import re
from http.cookiejar import CookieJar
from typing import Any
from urllib.parse import urlparse

import click
import requests
from langcodes import Language

from unshackle.core.constants import AnyTrack
from unshackle.core.credential import Credential
from unshackle.core.manifests import DASH
from unshackle.core.service import Service
from unshackle.core.titles import Episode, Movie, Movies, Series, Title_T, Titles_T
from unshackle.core.tracks import Chapters, Subtitle, Tracks


class MYTVSUPER(Service):
    """
    myTV SUPER service for www.mytvsuper.com (Hong Kong).

    Version: 1.0.0
    Authorization: None (no account login in the source service)
    Geofence: HK

    Tips:
        - Input is the programme URL:
            https://www.mytvsuper.com/tc/programme/redshoes_138618/
        - Playback checkout and Widevine licensing use the public
          client constants in config.yaml, as in the source service;
          no username/password or cookies are needed.
    """

    ALIASES = ("MyTVSuper", "mytvsuper")
    GEOFENCE = ("HK",)
    AUTH_METHODS = ()
    TITLE_RE = (
        r"^(?:https?://(?:www\.)?mytvsuper\.com/[a-z]{2}/programme/)?"
        r"(?P<title_id>[^/?#]+)"
    )

    # The source passed the country_of_origin tag (a Chinese area
    # name) straight through as the title language. Map the common
    # values to real language tags; anything else falls back to
    # Cantonese, myTV SUPER's home market.
    AREA_LANGUAGES = {
        "香港": "yue",
        "中國": "zho",
        "中国": "zho",
        "台灣": "zho",
        "台湾": "zho",
        "新加坡": "zho",
        "馬來西亞": "zho",
        "马来西亚": "zho",
        "韓國": "kor",
        "韩国": "kor",
        "日本": "jpn",
        "美國": "eng",
        "美国": "eng",
        "英國": "eng",
        "英国": "eng",
        "澳洲": "eng",
        "加拿大": "eng",
        "泰國": "tha",
        "泰国": "tha",
        "印度": "hin",
    }

    @staticmethod
    @click.command(name="MYTVSUPER", short_help="https://www.mytvsuper.com", help=__doc__)
    @click.argument("title", type=str)
    @click.pass_context
    def cli(ctx: click.Context, **kwargs: Any) -> MYTVSUPER:
        return MYTVSUPER(ctx, **kwargs)

    def __init__(self, ctx: click.Context, title: str) -> None:
        self.title = title

        super().__init__(ctx)

        self.cdm = ctx.obj.cdm
        self.profile = (
            ctx.parent.params.get("profile") if ctx.parent else None
        ) or "default"

        if self.config is None:
            raise OSError("config.yaml is missing for this service.")

    def authenticate(
        self, cookies: CookieJar | None = None, credential: Credential | None = None
    ) -> None:
        # Loads the cookie jar into self.session and stores
        # self.credential. The source service has no account login:
        # checkout/licensing use the client constants in config.yaml,
        # so cookies/credentials are accepted but not required.
        super().authenticate(cookies, credential)
        self.session.headers.update(
            {"user-agent": self.config["client"]["user_agent"]}
        )

    def get_titles(self) -> Titles_T:
        """Programme detail + episode list for the programme URL.

        The title keeps its English name when the programme page has
        one, otherwise its Traditional Chinese name. (The source
        translated the Chinese name through an external metadata
        service; that lookup belongs to the framework now.)
        """
        slug = self._programme_slug()
        response = self.session.get(
            url=self.config["endpoints"]["programme_page"].format(slug=slug)
        )
        response.raise_for_status()
        match = re.search(
            r'<script id="__NEXT_DATA__" type="application/json">(.+?)</script>',
            response.content.decode(),
        )
        if not match:
            raise ValueError("Could not find programme data on the programme page")
        programme = json.loads(match.group(1))["props"]["pageProps"]["programmeData"]
        details = programme["details"]
        programme_id = details["programme_id"]

        detail = self.session.get(
            url=self.config["endpoints"]["programme_details"],
            params={"programme_id": programme_id, "platform": "stb"},
        ).json()
        genres = detail.get("adtarget_genre") or []
        is_film = bool(genres) and genres[0] == "movies"
        name = str(details.get("name_en") or details.get("name_tc") or slug)
        year = self._tag_year(detail)
        language = self._area_language(detail)

        if is_film:
            episode = self._episode_list(programme_id, 1)[0]
            return Movies(
                [
                    Movie(
                        id_=episode["video_id"],
                        service=self.__class__,
                        name=name,
                        year=year,
                        language=language,
                        data={**episode, "url": self.title},
                    )
                ]
            )

        groups = sorted(
            detail.get("episode_groups") or [],
            key=lambda group: group["end_episode_no"],
        )
        end_episode_no = groups[-1]["end_episode_no"] if groups else 1
        episodes = sorted(
            self._episode_list(programme_id, end_episode_no),
            key=lambda episode: episode["episode_no"],
        )
        return Series(
            [
                Episode(
                    id_=episode["video_id"],
                    service=self.__class__,
                    title=name,
                    season=1,
                    number=episode["episode_no"],
                    name=None,
                    year=year,
                    language=language,
                    data={**episode, "url": self.title},
                )
                for episode in episodes
            ]
        )

    def _programme_slug(self) -> str:
        """The programme slug (e.g. redshoes_138618) from the input."""
        parts = [part for part in urlparse(self.title).path.split("/") if part]
        if "programme" in parts:
            index = parts.index("programme")
            if index + 1 < len(parts):
                return parts[index + 1]
        match = re.match(self.TITLE_RE, self.title)
        if match:
            return match.group("title_id")
        raise ValueError("Could not parse a programme slug - is the URL correct?")

    def _episode_list(self, programme_id: Any, end_episode_no: Any) -> list[dict[str, Any]]:
        payload = self.session.get(
            url=self.config["endpoints"]["episode_list"],
            params={
                "programme_id": programme_id,
                "start_episode_no": "1",
                "end_episode_no": end_episode_no,
                "sort_desc": "no",
                "platform": "stb",
            },
        ).json()
        return list(payload.get("items") or [])

    @staticmethod
    def _tag(detail: dict[str, Any], tag_type: str) -> str | None:
        for tag in detail.get("tags") or []:
            if tag.get("type") == tag_type:
                return str(tag.get("name_tc") or "") or None
        return None

    def _tag_year(self, detail: dict[str, Any]) -> int | None:
        value = self._tag(detail, "prod_year")
        return int(value) if value and value.isdigit() else None

    def _area_language(self, detail: dict[str, Any]) -> Language:
        area = self._tag(detail, "country_of_origin")
        code = self.AREA_LANGUAGES.get(area or "")
        if code is None:
            self.log.warning(
                f" ! Unknown country_of_origin {area!r} - defaulting to yue"
            )
            code = "yue"
        return Language.get(code)

    def get_tracks(self, title: Title_T) -> Tracks:
        """DASH tracks from the checkout profile, plus subtitles."""
        if title.data is None:
            title.data = {}
        client = self.config["client"]
        response = self.session.get(
            url=self.config["endpoints"]["checkout"],
            params={
                "platform": client["checkout_platform"],
                "video_id": title.id,
                "is_4k": "Y",
            },
            headers={
                "authorization": client["checkout_authorization"],
                "accept": "application/json",
                "accept-charset": "UTF-8",
                "accept-encoding": "gzip",
            },
        ).json()
        if "content_id" not in response:
            raise OSError(
                "myTV SUPER checkout failed: "
                f"{response.get('error_message') or 'no content_id returned'}"
            )
        content_id = response["content_id"]
        title.data["content_id"] = content_id

        profiles = response.get("profiles") or []
        profile = next(
            (item for item in profiles if item.get("quality") == "high"),
            profiles[0] if profiles else None,
        )
        if profile is None:
            raise OSError("myTV SUPER checkout returned no streaming profile")
        if profile.get("quality") != "high":
            self.log.warning(" ! No 'high' profile in checkout - using the first")

        manifest_text, manifest_url = self._fetch_manifest(
            str(profile["streaming_path"])
        )
        tracks = DASH.from_text(manifest_text, manifest_url).to_tracks(
            language=title.language
        )
        for track in tracks:
            track.data["content_id"] = content_id

        for subtitle in response.get("subtitles") or []:
            sub_url = str(subtitle["path"])
            code = {"sc": "zh-Hans", "tc": "zh-Hant"}.get(
                str(subtitle.get("language")), "en"
            )
            tracks.add(
                Subtitle(
                    id_=hashlib.sha1(sub_url.encode()).hexdigest(),
                    url=sub_url,
                    language=Language.get(code),
                    codec=Subtitle.Codec.TimedTextMarkupLang,
                    sdh=False,
                    data={"content_id": content_id},
                ),
                warn_only=True,
            )
        return tracks

    def _fetch_manifest(self, mpd_url: str) -> tuple[str, str]:
        """Fetch the MPD, retrying as the source did (10 attempts)."""
        last_error: Exception | None = None
        for _ in range(10):
            try:
                response = self.session.get(url=mpd_url)
                if response.status_code == 200:
                    return response.content.decode(), response.url
                last_error = OSError(f"HTTP {response.status_code}")
            except requests.RequestException as error:
                last_error = error
            self.log.warning(" ! Retrying MPD download")
        raise OSError(f"myTV SUPER MPD download failed: {last_error}")

    def get_chapters(self, title: Title_T) -> Chapters:
        """Return no chapters; myTV SUPER does not expose chapter markers."""
        return Chapters()

    def get_widevine_license(
        self, *, challenge: bytes, title: Title_T, track: AnyTrack
    ) -> bytes | str | None:
        """Activate a boss device token, then POST the CDM challenge.

        The activation flow is the source's, run on every license
        request. The source first POSTed a dummy initial challenge;
        that pre-request is not ported, because the framework
        supplies the real challenge. Its unbounded retry loop is
        bounded to 3 attempts here.
        """
        content_id = track.data.get("content_id")
        if not content_id and title.data:
            content_id = title.data.get("content_id")
        if not content_id:
            raise ValueError(
                "No content_id for this track - get_tracks() stored none"
            )
        client = self.config["client"]
        activation = self.session.post(
            url=self.config["endpoints"]["activation"],
            json={
                "pair_new_master": False,
                "id": str(client["activation_id"]),
                "device": client["device"],
            },
            headers={"tvb-boss-client-token": client["boss_client_token"]},
        ).json()
        if "errors" in activation:
            raise OSError(
                "myTV SUPER activation failed: "
                f"{json.dumps(activation['errors'], ensure_ascii=False)}"
            )
        headers = {
            "x-user-token": activation["customer"]["token"],
            "user-agent": client["license_user_agent"],
            "x-service-id": client["license_service_id"],
            "x-client-platform": client["license_client_platform"],
        }
        last_error: Exception | None = None
        for _ in range(3):
            try:
                response = self.session.post(
                    url=self.config["endpoints"]["license"],
                    params={"contentid": content_id},
                    data=challenge,
                    headers=headers,
                )
                response.raise_for_status()
                return response.content
            except requests.RequestException as error:
                last_error = error
        raise OSError(f"myTV SUPER license request failed: {last_error}")
