from __future__ import annotations

import hashlib
import html
import json
import re
import time
import uuid
from http.cookiejar import CookieJar
from typing import Any
from urllib.parse import parse_qs, urlparse

import click
from Cryptodome.Cipher import PKCS1_v1_5
from Cryptodome.PublicKey import RSA
from langcodes import Language
from lxml import html as lxml_html
from unshackle.core.constants import AnyTrack
from unshackle.core.credential import Credential
from unshackle.core.manifests import DASH, HLS
from unshackle.core.service import Service
from unshackle.core.titles import Episode, Movie, Movies, Series, Title_T, Titles_T
from unshackle.core.tracks import Chapters, Subtitle, Tracks, Video


class LINETV(Service):
    """
    Line TV service for linetv.tw (Taiwan).

    Version: 1.0.0
    Authorization: Cookies + Credentials (LINE username/password)
    Geofence: TW

    Tips:
        - Input may be a full URL or a bare drama ID:
            https://www.linetv.tw/drama/15488/eps/1
        - Existing Cookies/LINETV.txt (accessToken, chocomemberId,
          refreshToken) are tried first; otherwise the LINE account
          from unshackle.yaml logs in and the tokens are cached.
    """

    ALIASES = ("LineTV",)
    GEOFENCE = ("TW",)
    AUTH_METHODS = ("cookies", "credentials")
    TITLE_RE = (
        r"^(?:https?://(?:www\.)?linetv\.tw/drama/)?"
        r"(?P<title_id>\d+)(?:/eps/\d+)?/?(?:\?.*)?$"
    )

    @staticmethod
    @click.command(name="LINETV", short_help="https://www.linetv.tw", help=__doc__)
    @click.argument("title", type=str)
    @click.pass_context
    def cli(ctx: click.Context, **kwargs: Any) -> LINETV:
        return LINETV(ctx, **kwargs)

    def __init__(self, ctx: click.Context, title: str) -> None:
        self.title = title

        super().__init__(ctx)

        self.cdm = ctx.obj.cdm
        self.profile = (
            ctx.parent.params.get("profile") if ctx.parent else None
        ) or "default"

        # Set by authenticate(): the LineTV access token + member id.
        self.token: str | None = None
        self.chocomember_id: str | None = None

        if self.config is None:
            raise OSError("config.yaml is missing for this service.")

    def authenticate(
        self, cookies: CookieJar | None = None, credential: Credential | None = None
    ) -> None:
        # Loads the cookie jar (Cookies/LINETV.txt) into self.session
        # and stores self.credential.
        super().authenticate(cookies, credential)
        self.session.headers.update(
            {"user-agent": self.config["client"]["user_agent"]}
        )

        cache = self.cache.get(f"tokens_{self.profile}")
        cached = cache.data if cache else {}
        # Cached tokens belong to the credential that created them:
        # never reuse them for a different account on the same profile.
        if (
            credential is not None
            and cached.get("credential_sha1") not in (None, credential.sha1)
        ):
            cached = {}

        # Existing cookies first, then the cached login, as in the
        # source: a candidate is used only if watchHistory accepts it.
        candidates = [
            (
                self._cookie_value("accessToken"),
                self._cookie_value("chocomemberId"),
                self._cookie_value("refreshToken"),
            ),
            (
                cached.get("access_token"),
                cached.get("chocomember_id"),
                cached.get("refresh_token"),
            ),
        ]
        for access_token, member_id, refresh_token in candidates:
            if not access_token or not member_id:
                continue
            if self._token_is_valid(str(access_token)):
                self.log.info(" + Using existing LineTV token")
                self._set_tokens(
                    str(access_token), str(member_id), refresh_token or None
                )
                return

        if credential is None:
            raise OSError(
                "Service requires Cookies (Cookies/LINETV.txt) or "
                "Credentials (LINE username/password) in unshackle.yaml."
            )

        access_token, member_id, refresh_token = self._login(credential)
        self._set_tokens(access_token, member_id, refresh_token)
        cache.set(
            data={
                "access_token": access_token,
                "refresh_token": refresh_token,
                "chocomember_id": member_id,
                "credential_sha1": credential.sha1,
            }
        )

    def _cookie_value(self, name: str) -> str | None:
        """One cookie from the session jar, whatever domain it came with."""
        for cookie in self.session.cookies:
            if cookie.name == name and cookie.value:
                return str(cookie.value)
        return None

    def _set_tokens(
        self, access_token: str, member_id: str, refresh_token: str | None
    ) -> None:
        self.token = access_token
        self.chocomember_id = member_id
        for name, value in (
            ("chocomemberId", member_id),
            ("accessToken", access_token),
            ("refreshToken", refresh_token),
        ):
            if value:
                self.session.cookies.set(
                    name, value, domain=".linetv.tw", path="/"
                )

    def _token_is_valid(self, access_token: str) -> bool:
        """True when watchHistory accepts the token (source check)."""
        client = self.config["client"]
        response = self.session.get(
            url=self.config["endpoints"]["watch_history"],
            params={
                "appId": client["app_id"],
                "chocomemberAppId": client["chocomember_app_id"],
                "countryCode": client["country_code"],
                "languageId": client["language_id"],
                "limit": "9999",
                "version": client["version"],
            },
            headers={"Authorization": access_token},
        )
        try:
            payload = response.json()
        except ValueError:
            return False
        return (
            isinstance(payload, dict)
            and "errors" not in payload
            and payload.get("message", "") != "Token expired"
        )

    def _login(self, credential: Credential) -> tuple[str, str, str | None]:
        """LINE OAuth username/password login, as in the source service.

        Returns (access_token, chocomember_id, refresh_token).
        """
        endpoints = self.config["endpoints"]
        client = self.config["client"]

        authorize = self.session.get(
            url=endpoints["line_authorize"],
            params={
                "bot_prompt": "normal",
                "client_id": client["line_client_id"],
                "redirect_uri": client["line_redirect_uri"],
                "response_type": "code",
                "scope": "profile",
                "state": json.dumps(str(uuid.uuid4())),
            },
        )
        serverside_field = self._serverside_field(authorize.content.decode())

        cache_buster = str(int(time.time() * 1000))
        session_id = self.session.get(
            url=endpoints["line_authn_session"],
            params={"_": cache_buster},
        ).json()["result"]
        key_info = self.session.get(
            url=endpoints["line_authn_keys"],
            params={"_": cache_buster, "sessionId": session_id},
        ).json()
        key_id, modulus, exponent = key_info["rsa_key"].split(",")
        session_key = key_info["session_key"]
        cipher = PKCS1_v1_5.new(RSA.construct((int(modulus, 16), int(exponent, 16))))
        # Length-prefixed session key + username + password, exactly as
        # the source builds it (character lengths, not byte lengths).
        plaintext = (
            bytes([len(session_key)])
            + session_key.encode()
            + bytes([len(credential.username)])
            + credential.username.encode()
            + bytes([len(credential.password)])
            + credential.password.encode()
        )
        data = {
            "userId": hashlib.md5(credential.username.encode()).hexdigest(),
            "encUserId": "",
            "id": key_id,
            "password": cipher.encrypt(plaintext).hex(),
            "idProvider": "1",
            "sessionId": session_id,
            "encKeyId": key_id,
        }
        data.update(serverside_field)

        authenticated = self.session.post(
            url=endpoints["line_authenticate"], data=data
        )
        codes = parse_qs(urlparse(authenticated.url).query).get("code")
        if not codes:
            raise OSError("LINE login failed - no authorization code returned")

        exchanged = self.session.post(
            url=endpoints["exchange_tokens"],
            json={
                "redirect_uri": authenticated.url.split("?")[0],
                "provider": "LINE",
                "authType": "signin",
                "code": codes[0],
            },
        ).json()
        if "code" in exchanged or not exchanged.get("access_token"):
            raise OSError(
                exchanged.get("message") or "LineTV token exchange failed"
            )
        return (
            str(exchanged["access_token"]),
            str(exchanged["accountId"]),
            exchanged.get("refresh_token"),
        )

    @staticmethod
    def _serverside_field(page_text: str) -> dict[str, str]:
        """The serverside_field form values from the LINE authorize page.

        The source read them with requests_html (the <app> element's
        app-data attribute); lxml plus a regex fallback does the same.
        """
        app_data: str | None = None
        try:
            page = lxml_html.fromstring(page_text)
            apps = page.xpath("//app[@app-data]")
            if apps:
                app_data = apps[0].get("app-data")
        except Exception:
            app_data = None
        if not app_data:
            match = re.search(r'app-data="([^"]+)"', page_text)
            if match:
                app_data = html.unescape(match.group(1))
        if not app_data:
            raise OSError("Could not find app-data on the LINE authorize page")
        fields = json.loads(app_data)["slots"]["serverside_field"]
        return {field["name"]: field["value"] for field in fields}

    def get_titles(self) -> Titles_T:
        """Fetch the share page and return the Movie or the Series.

        Titles keep their original drama_name; the source translated
        it through an external service, which is not ported. The
        share page fields the source reads carry no original
        language, so titles are left without one.
        """
        match = re.match(self.TITLE_RE, self.title)
        if not match:
            raise ValueError("Could not parse a title ID - is the URL/ID correct?")
        drama_id = match.group("title_id")
        share_url = self.config["endpoints"]["share_page"].format(
            title_id=drama_id
        )
        # Decode as UTF-8 instead of trusting response.text: without a
        # charset header, requests falls back to latin-1 and Chinese
        # titles come back as mojibake.
        page_text = self.session.get(url=share_url).content.decode()
        state = re.search(
            r"<script>window\.__INITIAL_STATE__ = (.+?)</script>",
            page_text,
            flags=re.DOTALL,
        )
        if not state:
            raise ValueError("Could not find __INITIAL_STATE__ on the share page")
        data = json.loads(state.group(1))
        drama = data["entities"]["dramaInfo"]["byId"][drama_id]
        name = str(drama["drama_name"])
        year = self._year(drama.get("year"))

        if drama.get("area_id") == 10:
            return Movies(
                [
                    Movie(
                        id_=f"{drama_id}_1",
                        service=self.__class__,
                        name=name,
                        year=year,
                        data={"url": share_url},
                    )
                ]
            )

        episodes = [
            Episode(
                id_=f"{drama_id}_{episode['number']}",
                service=self.__class__,
                title=name,
                season=1,
                number=episode["number"],
                year=year,
                data={"url": share_url},
            )
            for episode in drama.get("eps_info") or []
        ]
        return Series(episodes)

    def get_tracks(self, title: Title_T) -> Tracks:
        """Return DASH (licensed) or HLS tracks plus subtitles.

        The source's HLS AES key hook only fetched the EXT-X-KEY URI,
        which the framework HLS already does itself, so no custom key
        handling is wired here.
        """
        if self.token is None or self.chocomember_id is None:
            raise OSError("Not authenticated - run authenticate() first")
        if title.data is None:
            title.data = {}
        title.data["license"] = {}

        drama_id, _, number = str(title.id).rpartition("_")
        headers = {"authorization": self.token}
        response = self.session.get(
            url=self.config["endpoints"]["part"].format(
                drama_id=drama_id, number=number
            ),
            params={
                "appId": self.config["client"]["app_id"],
                "chocomemberId": self.chocomember_id,
            },
            headers=headers,
        ).json()
        if "sourceInfo" not in response:
            raise OSError(
                "LineTV part API returned no sourceInfo: "
                f"{response.get('message') or response.get('code') or 'unknown error'}"
            )
        source_info = response["sourceInfo"]
        license_info = source_info.get("license")

        if license_info:
            mpd_url = source_info["dash"]["url"]
            mpd_text = self.session.get(url=mpd_url).content.decode()
            tracks = DASH.from_text(mpd_text, mpd_url).to_tracks(
                language=title.language
            )
            normalized = {
                "url": license_info["widevine"],
                "headers": {
                    header["key"]: header["value"]
                    for header in license_info.get("licenseHeaders") or []
                    if "widevine" in header.get("for", [])
                },
            }
            for track in tracks:
                track.data["license"] = normalized
                title.data["license"][track.id] = normalized
        else:
            hls_info = source_info["hls"]
            self.session.post(
                url=self.config["endpoints"]["dinosaur_keeper"],
                json={
                    "dramaId": drama_id,
                    "eps": number,
                    "keyId": hls_info["keyId"],
                    "keyType": hls_info["keyType"],
                },
                headers=headers,
            )
            m3u8_url = hls_info["url"]
            playlist_text = self.session.get(url=m3u8_url).content.decode()
            if "#EXT-X-STREAM-INF" in playlist_text:
                tracks = HLS.from_text(playlist_text, m3u8_url).to_tracks(
                    language=title.language
                )
            else:
                # A media playlist is not a variant playlist, so the
                # framework HLS class cannot take it; hand the URL to
                # the downloader as one HLS track instead.
                tracks = Tracks()
                height = self._height_hint(m3u8_url)
                tracks.add(
                    Video(
                        id_=hashlib.sha1(m3u8_url.encode()).hexdigest(),
                        url=m3u8_url,
                        language=title.language or Language.get("und"),
                        descriptor=Video.Descriptor.HLS,
                        height=height,
                    )
                )

        self._add_subtitles(source_info, tracks)
        return tracks

    def _add_subtitles(
        self, source_info: dict[str, Any], tracks: Tracks
    ) -> None:
        """Subtitle tracks as-is; no script conversion, no copied track.

        The source relabelled zh/zh-TW as zh-Hant and added a
        converted zh-Hans copy. The copy is dropped (conversion
        belongs to the framework now, and copying without converting
        would mislabel the language); the zh-Hant label is kept.
        """
        for subtitle in source_info.get("subtitles") or []:
            locale = str(subtitle["localeCode"])
            tracks.add(
                Subtitle(
                    id_=hashlib.sha1(locale.encode()).hexdigest(),
                    url=str(subtitle["url"]),
                    codec=Subtitle.Codec.WebVTT,
                    language=self._language(locale),
                ),
                warn_only=True,
            )

    def get_chapters(self, title: Title_T) -> Chapters:
        """Return no chapters; LineTV does not expose chapter markers."""
        return Chapters()

    def get_widevine_license(
        self, *, challenge: bytes, title: Title_T, track: AnyTrack
    ) -> bytes | str | None:
        """POST the CDM challenge to the track's Widevine license URL.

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
            headers=license_info.get("headers") or None,
        )
        response.raise_for_status()
        return response.content

    def _language(self, code: str) -> Language:
        """Language for a subtitle localeCode (zh/zh-TW read as zh-Hant)."""
        normalized = code.strip().replace("_", "-")
        if normalized.lower() in ("zh", "zh-tw", "zh-hk", "zh-mo"):
            return Language.get("zh-Hant")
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

    @staticmethod
    def _year(value: Any) -> int | None:
        """A positive year int, or None (Movie/Episode reject year <= 0)."""
        if isinstance(value, int) and value > 0:
            return value
        if isinstance(value, str) and value.isdigit() and int(value) > 0:
            return int(value)
        return None
