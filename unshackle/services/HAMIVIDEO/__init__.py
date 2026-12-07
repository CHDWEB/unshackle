from __future__ import annotations

import hashlib
import json
import pathlib
import re
import tempfile
import time
import webbrowser
from http.cookiejar import CookieJar
from typing import Any
from urllib.parse import quote

import click
import requests
import segno
from langcodes import Language
from lxml import html as lxml_html

from unshackle.core.constants import AnyTrack
from unshackle.core.credential import Credential
from unshackle.core.manifests import DASH, HLS
from unshackle.core.service import Service
from unshackle.core.titles import Episode, Movie, Movies, Series, Title_T, Titles_T
from unshackle.core.tracks import Chapters, Tracks


def _has_class(cls: str) -> str:
    """XPath predicate matching one token of an element's class attribute."""
    return f"contains(concat(' ', normalize-space(@class), ' '), ' {cls} ')"


def _open_qr_image(content: str) -> pathlib.Path:
    """Save *content* as a local QR PNG and open it for scanning.

    A terminal rendering depends on the terminal's font metrics and
    colour scheme, which can stretch or invert the code; an image
    file is square and black-on-white everywhere.
    """
    with tempfile.NamedTemporaryFile(
        prefix="hamivideo-login-", suffix=".png", delete=False
    ) as handle:
        qr_path = pathlib.Path(handle.name)
    segno.make(content, error="m").save(str(qr_path), kind="png", scale=8, border=4)
    webbrowser.open(qr_path.as_uri())
    return qr_path


class HAMIVIDEO(Service):
    """
    Hami Video service for hamivideo.hinet.net (Taiwan, Chunghwa Telecom).

    Version: 1.0.0
    Authorization: QR code scanned in the Hami Video app
    Geofence: TW

    Tips:
        - Input may be a full URL or a bare product ID:
            https://hamivideo.hinet.net/product/246796.do?cs=2   ->   246796
    """

    # ALIASES: extra CLI tags that resolve to this service (e.g. `dl HAMIVIDEO ...`).
    ALIASES = ("HamiVideo", "HAMIVIDEO", "hami")
    # GEOFENCE: regions required; the framework warns/blocks if proxy region mismatches.
    GEOFENCE = ("TW",)
    # TITLE_RE: named groups (?P<...>) parsed in get_titles(). Accepts URL or bare id.
    TITLE_RE = r"^(?:https?://hamivideo\.hinet\.net/product/)?(?P<title_id>\d+)"

    @staticmethod
    @click.command(
        name="HAMIVIDEO", short_help="https://hamivideo.hinet.net", help=__doc__
    )
    @click.argument("title", type=str)
    @click.pass_context
    def cli(ctx: click.Context, **kwargs: Any) -> HAMIVIDEO:
        return HAMIVIDEO(ctx, **kwargs)

    def __init__(self, ctx: click.Context, title: str) -> None:
        # Store CLI args BEFORE super().__init__ if the base needs them.
        self.title = title

        # super().__init__ wires up self.config, self.log, self.session,
        # self.cache, and builds self.track_request from the global `dl` flags.
        super().__init__(ctx)

        # The selected CDM (Widevine OR PlayReady). May be None for DRM-free runs.
        self.cdm = ctx.obj.cdm

        # `dl` global flags live on the parent context. Profile picks cookie/cred set.
        self.profile = (
            ctx.parent.params.get("profile") if ctx.parent else None
        ) or "default"

        # Set by authenticate(): the Hami Video device session.
        self.session_id: str | None = None
        self.serial_no: str | None = None
        # Last QR-poll message logged, to avoid repeating it every 5 s.
        self._scan_poll_message: str | None = None

        if self.config is None:
            raise OSError("config.yaml is missing for this service.")

    def authenticate(
        self, cookies: CookieJar | None = None, credential: Credential | None = None
    ) -> None:
        # Loads the cookie jar into self.session and stores self.credential.
        super().authenticate(cookies, credential)

        # Per-device UA from config. Never hardcode UAs in code.
        device = self.config["client"]["android_tv"]
        self.session.headers.update({"user-agent": device["user_agent"]})

        # Token cache keyed by profile so multiple profiles don't collide.
        # No expiration is stored: the source service keeps the session
        # until a call fails, and get_tracks() refreshes it then.
        cache = self.cache.get(f"session_{self.profile}")

        if cache and cache.data.get("session_id"):
            self.log.info(" + Using cached session")
            self.session_id = cache.data["session_id"]
            self.serial_no = cache.data.get("serial_no")
            return

        token = self.scan_login()
        self.session_id = token["session_id"]
        self.serial_no = token["serial_no"]
        cache.set(data={"session_id": self.session_id, "serial_no": self.serial_no})

    def scan_login(self) -> dict[str, Any]:
        """Log in with a QR code the user scans in the Hami Video app."""
        device = self.config["client"]["android_tv"]
        stime = str(int(time.time()))
        data = {
            "version": "2.0",
            "device_id": device["device_id"],
            "device_type_id": device["device_type_id"],
            "device_os": device["device_os"],
            "device_vender": device["device_vender"],
            "device_nickname": device["device_nickname"],
            "conn_type": "device",
            "stime": stime,
        }
        data["chsm"] = hashlib.md5(
            (
                data["device_id"]
                + data["device_os"]
                + "device"
                + stime
                + "ottsccauthauthmemberqrtoken@aVrxd15wdo"
            ).encode()
        ).hexdigest()
        response = self.session.post(
            url=self.config["endpoints"]["authMemberQRToken"], data=data
        ).json()
        if response["returnCode"] != "1":
            raise OSError(response.get("returnMessage", "QR token request failed"))
        qr_token = response["qrtokenInfo"]["qrtoken"]
        expire_time = response["qrtokenInfo"]["expireTime"]
        # The QR code encodes Hami's own TV-login URL. Generate it
        # locally as an image; no short-link server is involved, so
        # the token never leaves this machine except to Hami.
        login_url = self.config["endpoints"]["tv_login"].format(
            qr_token=quote(qr_token, safe="")
        )
        qr_path = _open_qr_image(login_url)
        return self.wait_for_approval(
            f"Scan the QR code in {qr_path} with the Hami Video app, or open "
            f"{login_url} (expires "
            f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(expire_time))})",
            check=lambda: self.poll_scan_login(qr_token),
            timeout=480,
            interval=5,
        )

    def poll_scan_login(self, qr_token: str) -> dict[str, Any] | None:
        """The session once the user approves the scan, None while pending."""
        device = self.config["client"]["android_tv"]
        stime = str(int(time.time()))
        data = {
            "version": "2.0",
            "stime": stime,
            "login_method": "7",
            "otpw": qr_token,
            "device_id": device["device_id"],
            "device_type_id": device["device_type_id"],
            "device_os": device["device_os"],
            "device_vender": device["device_vender"],
            "device_nickname": device["device_nickname"],
            "conn_type": "device",
        }
        data["chsm"] = hashlib.md5(
            (
                data["version"]
                + data["device_id"]
                + stime
                + data["otpw"]
                + "ottsccauthauthmemberlogin@yYqz5oIwsr"
            ).encode()
        ).hexdigest()
        # A transient failure (network error, non-JSON response) must not
        # abort the whole login: wait_for_approval calls check() with no
        # try/except, so return None and let the next 5 s poll retry.
        try:
            response = self.session.post(
                url=self.config["endpoints"]["authMemberLogin"], data=data
            ).json()
        except (requests.RequestException, ValueError):
            self.log.warning(" ! Scan poll failed (transient) - retrying")
            return None
        if response["returnCode"] != "1":
            # Log the server's message when it changes: the pending
            # wording repeats every poll, so logging it each time
            # would spam the terminal for the full 480 s.
            message = str(response.get("returnMessage", "unknown"))
            if message != self._scan_poll_message:
                self._scan_poll_message = message
                self.log.warning(" ! Scan not approved yet: " + message)
            return None
        return {
            "session_id": response["sessionId"],
            "serial_no": response["serialNo"],
        }

    def get_titles(self) -> Titles_T:
        """Fetch the share page and return the Movie or the Series of Episodes."""
        match = re.match(self.TITLE_RE, self.title)
        if not match:
            raise ValueError("Could not parse a title ID - is the URL/ID correct?")
        title_id = match.group("title_id")
        share_url = self.config["endpoints"]["share_page"].format(title_id=title_id)
        self.session.headers.update({"Referer": self.config["referer"]})
        # Decode the bytes as UTF-8 (as the source does with
        # response.content.decode()) instead of trusting response.text:
        # without a charset header, requests would fall back to latin-1
        # and the Chinese page text would come back as mojibake.
        html_text = self.session.get(url=share_url).content.decode()
        page = lxml_html.fromstring(html_text)

        original_title = self._first_text(
            page,
            f"//*[{_has_class('webMode')}]//*[{_has_class('title')}]"
            "/*[self::h1 or self::h3]",
        )
        year_text = self._first_text(
            page,
            f"//*[{_has_class('webMode')}]//*[{_has_class('title')}]/p",
            default="",
        )
        year_match = re.search(r"19\d{2}|20\d{2}", year_text)
        year = int(year_match.group(0)) if year_match else None
        language = self._resolve_language(page)

        page_titles = page.xpath("//title")
        page_title = page_titles[0].text_content() if page_titles else ""

        # MOVIE
        if "電影" in page_title:
            return Movies(
                [
                    Movie(
                        id_=self._movie_id(html_text),
                        service=self.__class__,
                        name=original_title,
                        year=year,
                        language=language,
                        data={"url": share_url},
                    )
                ]
            )

        # SERIES - one Episode per row; rows whose <p> contains "." are not episodes.
        episodes = []
        for li in page.xpath(f"//*[{_has_class('program_class_in')}]//li"):
            p = li.xpath(".//p")
            if not p:
                continue
            number_text = p[0].text_content().strip()
            if "." in number_text:
                continue
            digits = re.search(r"\d+", number_text)
            if not digits:
                continue
            episodes.append(
                Episode(
                    id_=li.get("data-id"),
                    service=self.__class__,
                    title=original_title,
                    season="01",  # no --out_season flag in this service's cli
                    number=int(digits.group(0)),
                    year=year,
                    language=language,
                    data=dict(li.attrib),
                )
            )
        return Series(episodes)

    def get_tracks(self, title: Title_T) -> Tracks:
        """Fetch the playback URL and return its video/audio Tracks.

        HLS (m3u8) and DASH (mpd) are both returned by the same
        getContentURL endpoint; an expired session is refreshed once
        and the request retried. The Widevine license URL is stashed
        on the title for get_widevine_license() (Task 5).

        Note: the source's post-download ffmpeg remux (mp4 -> ts ->
        mp4, service_hamivideo_audio_track_on_downloaded) is
        intentionally not ported: core's Track.repackage() already
        does the post-download repackaging.
        """
        if self.session_id is None:
            raise OSError("Not authenticated - run authenticate() first")
        response = self._request_content_url(title)
        if response.get("returnCode") != "1":
            self._refresh_session()
            response = self._request_content_url(title)
        if response.get("returnCode") != "1":
            raise OSError(response.get("returnMessage", "getContentURL failed"))
        media_url = response["contentURL"]
        if "m3u8" in media_url:
            # AES-128 (the source's service_hamivideo_m3u8_get_keys: GET
            # the key URI, bytes.fromhex(aes_iv[2:])) is already what
            # core does: HLS.get_drm -> ClearKey.from_m3u_key(key,
            # session) fetches the EXT-X-KEY URI through the session
            # and parses the IV the same way. HLS.to_tracks() takes no
            # get_keys argument, so no custom key hook is passed here.
            return HLS.from_url(url=media_url, session=self.session).to_tracks(
                language=title.language
            )
        if "mpd" in media_url:
            self._store_license_url(title, response)
            return DASH.from_url(url=media_url, session=self.session).to_tracks(
                language=title.language
            )
        self.log.error("服务器返回错误信息：未知的视频地址：" + media_url)
        self.log.error(json.dumps(response, indent=4, ensure_ascii=False))
        raise OSError(f"未知的视频地址：{media_url}")

    def get_chapters(self, title: Title_T) -> Chapters:
        """Return no chapters; Hami Video does not expose chapter markers."""
        return Chapters()

    def get_widevine_license(
        self, *, challenge: bytes, title: Title_T, track: AnyTrack
    ) -> bytes | str | None:
        """Return the Widevine license for one track's challenge.

        The framework calls this per track: the CDM builds the challenge
        from the track's PSSH (see ContentKeyResolver._service_licence,
        which passes only the kwargs this method declares), so the
        service just POSTs the challenge to the license URL get_tracks()
        stored on the title and returns the license: the raw response
        bytes, or the ``license`` field when the server wraps it in JSON
        (as in EXAMPLE). This is
        the port of the source's service_hamivideo_get_challenge /
        service_hamivideo_get_keys, which did the same POST; the
        source's own first challenge (bytes([8, 4])) is not used here
        because the framework supplies the real challenge.
        """
        license_url = (title.data or {}).get("licenseUrl")
        if not license_url:
            raise ValueError(
                "No Widevine license URL for this title - "
                "get_tracks() stored none (no drmInfo in the response)"
            )
        # Send the configured license User-Agent; when the key is absent
        # from config, pass no headers and the session's defaults apply.
        license_ua = self.config["client"]["android_tv"].get("license_user_agent")
        headers = {"User-Agent": license_ua} if license_ua else None
        response = self.session.post(url=license_url, data=challenge, headers=headers)
        response.raise_for_status()
        try:
            return response.json()["license"]
        except (ValueError, KeyError):
            return response.content

    def _request_content_url(self, title: Title_T) -> dict[str, Any]:
        """POST getContentURL.php for one title (source's exact payload)."""
        device = self.config["client"]["android_tv"]
        data = {
            "version": "2.0",
            "session_id": self.session_id,
            "content_pk": title.id,
            "conn_type": "device",
            "device_type_id": device["device_type_id"],
            "device_os": device["device_os"],
            "format_support": "hls,da",
        }
        data["chsm"] = hashlib.md5(
            (
                data["version"]
                + "device"
                + data["content_pk"]
                + data["session_id"]
                + "ottscccontentauthorizationgetcontenturl"
            ).encode()
        ).hexdigest()
        return self.session.post(
            url=self.config["endpoints"]["getContentURL"], data=data
        ).json()

    def _refresh_session(self) -> None:
        """Refresh an expired session (source's refreshDeviceSession call)."""
        device = self.config["client"]["android_tv"]
        stime = str(int(time.time()))
        data = {
            "version": "2.0",
            "session_id": self.session_id,
            "serial_no": self.serial_no,
            # "SHIELD", not the config's "SHIELD Android TV": the
            # source sends the short nickname here, verbatim.
            "device_os": device["device_os"],
            "device_nickname": "SHIELD",
            "conn_type": "device",
            "app_version": "3.1.35",
            "stime": stime,
        }
        data["chsm"] = hashlib.md5(
            (
                data["version"]
                + data["session_id"]
                + data["serial_no"]
                + "device"
                + stime
                + "ottsccauthrefreshdevicesession@PwZYqJbks"
            ).encode()
        ).hexdigest()
        response = self.session.post(
            url=self.config["endpoints"]["refreshDeviceSession"], data=data
        ).json()
        if response.get("returnCode") != "1":
            raise OSError(response.get("returnMessage", "refreshDeviceSession failed"))
        self.session_id = response["sessionId"]
        self.cache.get(f"session_{self.profile}").set(
            data={"session_id": self.session_id, "serial_no": self.serial_no}
        )

    def _store_license_url(self, title: Title_T, response: dict[str, Any]) -> None:
        """Stash the DRM license URL on the title for Task 5.

        Only called on the DASH branch, as in the source: HLS
        responses carry a drmInfo whose licenseServerInfo has no
        url (AES needs no license server), which crashed --list.
        """
        drm_info = response.get("drmInfo") or []
        first = drm_info[0] if drm_info else {}
        server_url = (first.get("licenseServerInfo") or {}).get("url")
        device_id = first.get("drmDeviceId")
        if not server_url or not device_id:
            self.log.warning(
                " ! No Widevine license URL in drmInfo: "
                f"{sorted(first.keys())} / "
                f"{sorted((first.get('licenseServerInfo') or {}).keys())}"
            )
            return
        if title.data is None:
            title.data = {}
        title.data["licenseUrl"] = f"{server_url}:8063?deviceId={device_id}"

    @staticmethod
    def _first_text(page: Any, xpath: str, default: str | None = None) -> str:
        """Text of the first element matching xpath.

        Raises a clear error when nothing matches, unless a `default`
        is given — then the default is returned (a year is optional,
        a title is not).
        """
        elements = page.xpath(xpath)
        if not elements:
            if default is not None:
                return default
            raise ValueError(
                f"Could not find an element for {xpath!r} on the share page"
            )
        return elements[0].text_content().strip()

    @staticmethod
    def _movie_id(html_text: str) -> str:
        """Movie ID from sendUrl(...) on the share page.

        The quoted arguments are extracted instead of splitting on "'",
        so a double-quoted sendUrl("play","246796",...) works too. The
        id is the 2nd quoted argument (the source's split("'")[3]).
        """
        matches = re.findall(r"sendUrl\(['\"].+?\)", html_text)
        if not matches:
            raise ValueError("Could not find the movie ID (sendUrl) on the share page")
        quoted = re.findall(r"['\"]([^'\"]*)['\"]", matches[0])
        if len(quoted) < 2:
            raise ValueError("Could not parse the movie ID from sendUrl(...)")
        return quoted[1]

    def _resolve_language(self, page: Any) -> Language:
        """Original audio language: .language0, else the 發音 row, else eng."""
        lang_els = page.xpath(f"//*[{_has_class('language0')}]")
        if lang_els:
            return self._get_language(lang_els[0].get("data") or "")
        for li in page.xpath(
            f"//*[{_has_class('webMode')}]//*[{_has_class('list_detail')}]//li"
        ):
            if "發音" in li.text_content():
                spans = li.xpath(".//span")
                if spans:
                    return self._get_language(
                        spans[0].text_content().split(",")[0].strip()
                    )
        return Language.get("eng")

    def _get_language(self, name: str) -> Language:
        """A Language for `name`, or eng when the name is unknown.

        The share page gives Chinese names (e.g. 韓語), which
        langcodes cannot parse as tags, so map the common ones first.
        """
        mapped = {
            "韓語": "kor",
            "韩语": "kor",
            "日語": "jpn",
            "日语": "jpn",
            "英語": "eng",
            "英语": "eng",
            "國語": "zho",
            "国语": "zho",
            "華語": "zho",
            "华语": "zho",
            "中文": "zho",
            "粵語": "yue",
            "粤语": "yue",
            "台語": "nan",
            "台语": "nan",
            "泰語": "tha",
            "泰语": "tha",
        }.get(name.strip(), name)
        try:
            language = Language.get(mapped)
        except (LookupError, ValueError):
            language = None
        if language is not None and language.is_valid():
            return language
        self.log.warning(f" ! Unknown language {name!r} - defaulting to eng")
        return Language.get("eng")
