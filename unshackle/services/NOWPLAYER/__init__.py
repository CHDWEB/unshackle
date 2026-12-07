from __future__ import annotations

import base64
import hashlib
import re
import time
import xml.etree.ElementTree as ET
from http.cookiejar import CookieJar
from typing import Any
from urllib.parse import parse_qs, urlparse

import click
from langcodes import Language
from unshackle.core.constants import AnyTrack
from unshackle.core.credential import Credential
from unshackle.core.manifests import DASH, HLS
from unshackle.core.service import Service
from unshackle.core.titles import Episode, Movie, Movies, Series, Title_T, Titles_T
from unshackle.core.tracks import Audio, Chapters, Tracks, Video


class NOWPLAYER(Service):
    """
    Now Player service for nowplayer.now.com (Hong Kong).

    Version: 1.0.0
    Authorization: Cookies + Credentials (Now ID username/password)
    Geofence: HK

    Tips:
        - Input is the on-demand detail URL, which carries the id and
          type query parameters:
            https://nowplayer.now.com/ondemand/detail?id=S202308170168587&type=series
        - An existing NOWSESSIONID cookie (Cookies/NOWPLAYER.txt) or
          the cached login is validated first; otherwise the account
          from unshackle.yaml logs in and the session is cached.
    """

    ALIASES = ("NowPlayer",)
    GEOFENCE = ("HK",)
    AUTH_METHODS = ("cookies", "credentials")
    TITLE_RE = (
        r"^https?://nowplayer\.now\.com/\S*[?&]id=(?P<title_id>[^&\s]+)"
        r"(?:&\S*)?$"
    )

    @staticmethod
    @click.command(name="NOWPLAYER", short_help="https://nowplayer.now.com", help=__doc__)
    @click.argument("title", type=str)
    @click.pass_context
    def cli(ctx: click.Context, **kwargs: Any) -> NOWPLAYER:
        return NOWPLAYER(ctx, **kwargs)

    def __init__(self, ctx: click.Context, title: str) -> None:
        self.title = title

        super().__init__(ctx)

        self.cdm = ctx.obj.cdm
        self.profile = (
            ctx.parent.params.get("profile") if ctx.parent else None
        ) or "default"

        # Set by authenticate(): the NOWSESSIONID cookie value and the
        # profile (mup) id every catalog/playback call carries.
        self.cookie: str | None = None
        self.mup_id: str | None = None

        if self.config is None:
            raise OSError("config.yaml is missing for this service.")

    @property
    def device_id(self) -> str:
        return str(self.config["client"]["device_id"])

    def authenticate(
        self, cookies: CookieJar | None = None, credential: Credential | None = None
    ) -> None:
        # Loads the cookie jar (Cookies/NOWPLAYER.txt) into self.session
        # and stores self.credential.
        super().authenticate(cookies, credential)
        self.session.headers.update(
            {"user-agent": self.config["client"]["user_agent"]}
        )

        cache = self.cache.get(f"tokens_{self.profile}")
        cached = cache.data if cache else {}
        # Cached sessions belong to the credential that created them:
        # never reuse them for a different account on the same profile.
        if (
            credential is not None
            and cached.get("credential_sha1") not in (None, credential.sha1)
        ):
            cached = {}

        # Existing cookie first, then the cached login, as in the
        # source: a candidate is used only if updateSession still
        # reports it logged in.
        jar_cookie = self._cookie_value("NOWSESSIONID")
        candidates = [
            (jar_cookie, cached.get("mup_id")),
            # A cookie file from a different account than the cache
            # still resolves its own profile.
            (jar_cookie, None),
            (cached.get("cookie"), cached.get("mup_id")),
        ]
        seen: set[tuple[Any, Any]] = set()
        for cookie, mup_id in candidates:
            if not cookie or (cookie, mup_id) in seen:
                continue
            seen.add((cookie, mup_id))
            session = self._validate_session(str(cookie), mup_id or None)
            if session is not None:
                self.log.info(" + Using existing NowPlayer session")
                self._set_session(str(cookie), session)
                self._save_cache(cache, credential)
                return

        if credential is None:
            raise OSError(
                "Service requires Cookies (Cookies/NOWPLAYER.txt) or "
                "Credentials (Now ID username/password) in unshackle.yaml."
            )

        cookie, mup_id = self._login(credential)
        self._set_session(cookie, mup_id)
        self._save_cache(cache, credential)

    def _save_cache(self, cache: Any, credential: Credential | None) -> None:
        cache.set(
            data={
                "cookie": self.cookie,
                "mup_id": self.mup_id,
                "device_id": self.device_id,
                "credential_sha1": credential.sha1 if credential else None,
            }
        )

    def _cookie_value(self, name: str) -> str | None:
        """One cookie from the session jar, whatever domain it came with."""
        for cookie in self.session.cookies:
            if cookie.name == name and cookie.value:
                return str(cookie.value)
        return None

    def _set_session(self, cookie: str, mup_id: str) -> None:
        self.cookie = cookie
        self.mup_id = mup_id
        self.session.cookies.set(
            "NOWSESSIONID", cookie, domain=".now.com", path="/"
        )

    def _caller_reference(self) -> str:
        return "A" + self.device_id.split("-")[0] + str(int(time.time() * 1000))

    def _update_session(
        self, cookie: str, platform: str, mup_id: str | None = None
    ) -> dict[str, Any]:
        """One updateSession call, with the source's payload shape."""
        data: dict[str, Any] = {
            "cookie": cookie,
            "profileDeviceId": self.device_id,
            "profileId": cookie,
            "profileType": "NOW",
            "profileVersion": "2",
            "returnCashPointBalance": False,
            "callerReferenceNo": self._caller_reference(),
            "deviceId": self.device_id,
            "platform": platform,
            "secureCookie": cookie,
        }
        if mup_id:
            data["mupId"] = mup_id
        response = self.session.post(
            url=self.config["endpoints"]["update_session"],
            json=data,
            cookies={"NOWSESSIONID": cookie} if cookie else None,
        )
        payload = response.json()
        return payload if isinstance(payload, dict) else {}

    def _validate_session(self, cookie: str, mup_id: str | None) -> str | None:
        """The mup id when updateSession still reports this cookie logged in.

        With a known mup id this is the source's cached-session check
        (NPX platform); without one, the SmartTV call from the login
        flow resolves the profile first, so a bare cookie file works.
        Returns None when the session is no longer logged in.
        """
        if mup_id:
            payload = self._update_session(cookie, "NPX", str(mup_id))
            if payload.get("responseCode") == "SUCCESS" and payload.get("isLogin"):
                return str(mup_id)
            return None
        payload = self._update_session(cookie, "SmartTV")
        if payload.get("responseCode") != "SUCCESS" or not payload.get("isLogin"):
            return None
        profiles = payload.get("profileList") or []
        if not profiles or not profiles[0].get("mupId"):
            return None
        resolved = str(profiles[0]["mupId"])
        payload = self._update_session(cookie, "NPX", resolved)
        if payload.get("responseCode") == "SUCCESS":
            return resolved
        return None

    def _login(self, credential: Credential) -> tuple[str, str]:
        """Now ID username/password login, as in the source service.

        Returns (NOWSESSIONID cookie value, mup id). The login token
        is PBKDF2-HMAC-SHA256 over username + password + app string +
        timestamp; hashlib.pbkdf2_hmac is the same derivation the
        source ran through PyCryptodome, so no crypto dependency is
        needed here.
        """
        client = self.config["client"]

        # The source opens with an anonymous updateSession call.
        payload = self._update_session("", "SmartTV")
        if payload.get("responseCode") != "SUCCESS":
            raise OSError(
                "NowPlayer updateSession failed: "
                f"{payload.get('responseCode') or 'unknown error'}"
            )

        timestamp = str(int(time.time() * 1000))
        derived = hashlib.pbkdf2_hmac(
            "sha256",
            (
                credential.username
                + credential.password
                + str(client["token_app"])
                + timestamp
            ).encode(),
            str(client["token_salt"]).encode(),
            int(client["pbkdf2_iterations"]),
            dklen=int(client["pbkdf2_dklen"]),
        )
        response = self.session.post(
            url=self.config["endpoints"]["auth"],
            json={
                "appId": str(client["app_id"]),
                "deviceID": self.device_id,
                "nowid": credential.username,
                "password": credential.password,
                "remember": "on",
                "timestamp": timestamp,
                "token": base64.b64encode(derived).decode(),
            },
        )
        cookie = response.cookies.get("NOWSESSIONID")
        result = response.json()
        if result.get("resultMessage") != "Success" or not cookie:
            raise OSError(
                "NowPlayer login failed: "
                f"{result.get('resultMessage') or 'no session cookie returned'}"
            )

        payload = self._update_session(str(cookie), "SmartTV")
        if payload.get("responseCode") != "SUCCESS":
            raise OSError(
                "NowPlayer updateSession failed: "
                f"{payload.get('responseCode') or 'unknown error'}"
            )
        mup_id = str(payload["profileList"][0]["mupId"])

        payload = self._update_session(str(cookie), "NPX", mup_id)
        if payload.get("responseCode") != "SUCCESS":
            raise OSError(
                "NowPlayer updateSession failed: "
                f"{payload.get('responseCode') or 'unknown error'}"
            )
        return str(cookie), mup_id

    def _catalog_payload(self, key: str, video_id: str) -> dict[str, Any]:
        return {
            "lang": "en",
            key: [video_id],
            "callerReferenceNo": self._caller_reference(),
            "deviceId": self.device_id,
            "mupId": self.mup_id,
            "platform": "NPX",
            "secureCookie": self.cookie,
        }

    def get_titles(self) -> Titles_T:
        """Catalog detail for the id/type in the detail URL.

        Titles keep their original brandName. The source defaulted
        the year to the current year (its out_year override is not
        ported), and that default is kept.
        """
        if self.cookie is None or self.mup_id is None:
            raise OSError("Not authenticated - run authenticate() first")
        query = parse_qs(urlparse(self.title).query)
        video_id = (query.get("id") or [None])[0]
        video_type = (query.get("type") or [None])[0]
        if not video_id:
            raise ValueError("Could not parse a title ID - the URL needs an id parameter")
        if not video_type:
            raise ValueError("Could not parse a title type - the URL needs a type parameter")
        year = int(time.strftime("%Y", time.localtime()))

        if video_type == "product":
            response = self.session.post(
                url=self.config["endpoints"]["product_detail"],
                json=self._catalog_payload("productIdList", video_id),
            ).json()["productDetailList"][0]
            return Movies(
                [
                    Movie(
                        id_=response["episodeId"],
                        service=self.__class__,
                        name=str(response["brandName"]),
                        year=year,
                        language=self._language(response["audioLanguageShort"][0]),
                        data={"url": self.title},
                    )
                ]
            )

        response = self.session.post(
            url=self.config["endpoints"]["series_detail"],
            json=self._catalog_payload("seriesIdList", video_id),
        ).json()["seriesDetailList"][0]
        name = str(response["brandName"])
        language = self._language(response["audioLanguageShort"][0])
        season = response.get("seasonNum") or 1
        episodes = []
        index = 1
        for episode in response.get("episode") or []:
            if episode.get("episodeNum") is not None:
                number = episode["episodeNum"]
            else:
                number = index
                index += 1
            episodes.append(
                Episode(
                    id_=episode["episodeId"],
                    service=self.__class__,
                    title=name,
                    season=season,
                    number=number,
                    name=episode.get("episodeTitle"),
                    year=year,
                    language=language,
                    data={"url": self.title},
                )
            )
        return Series(episodes)

    def get_tracks(self, title: Title_T) -> Tracks:
        """Playback tracks from getVodURL, plus the asset4K pass.

        The source fetched manifests through a browser-impersonating
        HTTP client and parsed the MPD with a third-party XML-to-dict
        library; neither is a declared dependency, and the framework
        session plus the standard-library XML parser cover both. Its
        HLS AES key hook only fetched the EXT-X-KEY URI, which the
        framework HLS already does itself.
        """
        if self.cookie is None or self.mup_id is None:
            raise OSError("Not authenticated - run authenticate() first")
        if title.data is None:
            title.data = {}

        tracks = Tracks()
        response = self._vod_url(title)
        self._add_manifest(
            tracks, str(response["asset"][0]), response.get("drmToken"), title
        )
        if "asset4K" in response:
            # The source re-posts the identical getVodURL payload and
            # reads asset4K from the second response.
            response = self._vod_url(title)
            self._add_manifest(
                tracks, str(response["asset4K"][0]), response.get("drmToken"), title
            )

        for subtitle in tracks.subtitles:
            # The source relabelled the Cantonese track zh-Hant and
            # added a script-converted zh-Hans copy. The copy is
            # dropped (conversion belongs to the framework now, and
            # copying without converting would mislabel the language);
            # the zh-Hant label is kept.
            if str(subtitle.language) == "yue":
                subtitle.language = Language.get("zh-Hant")
        return tracks

    def _vod_url(self, title: Title_T) -> dict[str, Any]:
        """One getVodURL call, with the source's payload shape."""
        payload = self.session.post(
            url=self.config["endpoints"]["vod_url"],
            json={
                "isDownload": True,
                "productId": title.id,
                "removeSlate": False,
                "PIN": "",
                "clientId": self.device_id,
                "contentId": title.id,
                "contentType": "SVOD",
                "cookie": self.cookie,
                "deviceType": "ANDROID_TV",
                "format": "HLS",
                "mode": "prod",
                "pin": "",
                "profileDeviceId": self.device_id,
                "profileId": self.cookie,
                "profileType": "NOW",
                "profileVersion": "2",
                "callerReferenceNo": self._caller_reference(),
                "deviceId": self.device_id,
                "mupId": self.mup_id,
                "platform": "NPX",
                "secureCookie": self.cookie,
            },
        ).json()
        if payload.get("responseCode") != "SUCCESS":
            raise OSError(
                "NowPlayer getVodURL failed: "
                f"{payload.get('responseCode') or 'unknown error'}"
            )
        return payload

    def _add_manifest(
        self,
        tracks: Tracks,
        play_url: str,
        drm_token: Any,
        title: Title_T,
    ) -> None:
        """Merge one DASH or HLS manifest's tracks into ``tracks``."""
        response = self.session.get(url=play_url)
        response.raise_for_status()
        manifest_url = response.url
        manifest_text = response.content.decode()
        if title.data is not None and drm_token:
            title.data["drm_token"] = drm_token

        if ".mpd" in manifest_url or ".mpd" in play_url:
            manifest_tracks = DASH.from_text(manifest_text, manifest_url).to_tracks(
                language=title.language
            )
            chunk_time = self._min_buffer_time(manifest_text)
            for track in manifest_tracks:
                if isinstance(track, (Video, Audio)):
                    track.data["drm_token"] = drm_token
                else:
                    # Segmented WebVTT rebasing/merging is framework
                    # work (Subtitle.download); the source's chunk
                    # time is kept on the track for reference only.
                    track.data["chunk_time"] = chunk_time
        elif "#EXT-X-STREAM-INF" in manifest_text:
            manifest_tracks = HLS.from_text(manifest_text, manifest_url).to_tracks(
                language=title.language
            )
            for track in manifest_tracks:
                track.data["drm_token"] = drm_token
        else:
            # A media playlist is not a variant playlist, so the
            # framework HLS class cannot take it; hand the URL to the
            # downloader as one HLS track instead.
            manifest_tracks = Tracks()
            manifest_tracks.add(
                Video(
                    id_=hashlib.sha1(manifest_url.encode()).hexdigest(),
                    url=manifest_url,
                    language=title.language or Language.get("und"),
                    descriptor=Video.Descriptor.HLS,
                    height=self._height_hint(manifest_url),
                    data={"drm_token": drm_token},
                )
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

    @staticmethod
    def _min_buffer_time(mpd_text: str) -> float | None:
        """The MPD minBufferTime in seconds (the source's chunk time)."""
        try:
            root = ET.fromstring(mpd_text)
        except ET.ParseError:
            return None
        value = root.get("minBufferTime") or ""
        match = re.fullmatch(r"PT([\d.]+)S", value)
        return float(match.group(1)) if match else None

    def get_chapters(self, title: Title_T) -> Chapters:
        """Return no chapters; NowPlayer does not expose chapter markers."""
        return Chapters()

    def get_widevine_license(
        self, *, challenge: bytes, title: Title_T, track: AnyTrack
    ) -> bytes | str | None:
        """POST the CDM challenge to the license wrapper as JSON.

        The source first POSTed a dummy initial challenge; that
        pre-request is not ported, because the framework supplies the
        real challenge. The license response is returned raw, as the
        source returned it to its CDM.
        """
        drm_token = track.data.get("drm_token")
        if not drm_token and title.data:
            drm_token = title.data.get("drm_token")
        if not drm_token:
            raise ValueError(
                "No drmToken for this track - get_tracks() stored none"
            )
        response = self.session.post(
            url=self.config["endpoints"]["license"],
            json={
                "drmToken": drm_token,
                "rawLicenseRequestBase64": base64.b64encode(challenge).decode(),
            },
        )
        response.raise_for_status()
        return response.content

    def _language(self, code: Any) -> Language:
        """Language for an audioLanguageShort code."""
        normalized = str(code).strip().replace("_", "-")
        if normalized:
            try:
                return Language.get(normalized)
            except LookupError:
                pass
        self.log.warning(f" ! Unknown language code {code!r} - defaulting to eng")
        return Language.get("eng")

    @staticmethod
    def _height_hint(url: str) -> int | None:
        """Height from a '720p'-style playlist URL, when present."""
        match = re.search(r"(\d{3,4})p\b", url)
        return int(match.group(1)) if match else None
