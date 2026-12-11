from __future__ import annotations

import base64
import hashlib
import random
import re
import string
import subprocess
import time
from http.cookiejar import CookieJar
from os.path import basename, splitext
from typing import Any
from urllib.parse import parse_qs, urlparse
from uuid import UUID

import click
from Cryptodome.Cipher import AES
from Cryptodome.Random import get_random_bytes
from Cryptodome.Util import Padding
from langcodes import Language
from pywidevine.pssh import PSSH

from unshackle.core.constants import AnyTrack
from unshackle.core.credential import Credential
from unshackle.core.drm import Widevine
from unshackle.core.manifests import DASH
from unshackle.core.service import Service
from unshackle.core.titles import Episode, Movie, Movies, Series, Title_T, Titles_T
from unshackle.core.tracks import Audio, Chapters, Subtitle, Tracks, Video
from unshackle.core.utilities import is_close_match


class Friday(Service):
    """
    friDay service for video.friday.tw (Taiwan).

    Version: 1.0.0
    Authorization: Cookies or Credentials (friDay account)
    Geofence: TW
    Security: HD@L3

    Tips:
        - Input is a detail URL, e.g.
            https://video.friday.tw/movie/detail/103542
            https://video.friday.tw/drama/detail/12345
        - An existing web session (Cookies/Friday.txt) is validated
          first; otherwise the account from unshackle.yaml logs in
          through the FETnet login flow (Node.js required, and the
          optional ddddocr package if a CAPTCHA is presented).
        - -m/--movie, -s/--season, -e/--episode, -y/--year and
          -t/--title override the output naming, as in the source.

    Ported from vt-new's vinetrimmer/services/friday.py. The source's
    TMDB title lookup is dropped (metadata enrichment belongs to the
    framework), its zh-Hans subtitle copy is dropped (simplified/
    traditional conversion belongs to the framework), and web cookies
    are saved by the framework instead of a service cookie file.
    """

    ALIASES = ("friDay",)
    GEOFENCE = ("TW",)
    AUTH_METHODS = ("cookies", "credentials")
    # FETnet uses both names for the same six-digit image CAPTCHA.
    CAPTCHA_ERRORS = frozenset({"needCaptcha", "OTP_REQUIRED"})
    TITLE_RE = r"(?:video\.friday\.tw/)?(?P<content_type>drama|anime|movie|show)/detail/(?P<title_id>\d+)"

    @staticmethod
    @click.command(name="Friday", short_help="https://video.friday.tw/", help=__doc__)
    @click.argument("title", type=str)
    @click.option("-m", "--movie", is_flag=True, default=False, help="Title is a Movie.")
    @click.option("-s", "--season", "out_season", type=int, default=None, help="Override season number.")
    @click.option("-e", "--episode", "out_episode", type=int, default=None, help="Override episode number.")
    @click.option("-y", "--year", "out_year", type=int, default=None, help="Override release year.")
    @click.option("-t", "--title", "out_title", type=str, default=None, help="Override output title.")
    @click.pass_context
    def cli(ctx: click.Context, **kwargs: Any) -> Friday:
        return Friday(ctx, **kwargs)

    def __init__(
        self,
        ctx: click.Context,
        title: str,
        movie: bool,
        out_season: int | None,
        out_episode: int | None,
        out_year: int | None,
        out_title: str | None,
    ) -> None:
        self.title = title.split("?", 1)[0]
        self.movie = movie
        self.out_title = out_title
        self.out_year = out_year
        self.out_season = out_season
        self.out_episode = out_episode

        super().__init__(ctx)

        self.cdm = ctx.obj.cdm
        self.profile = (ctx.parent.params.get("profile") if ctx.parent else None) or "default"
        parent_params = ctx.parent.params if ctx.parent else {}
        self.quality = parent_params.get("quality") or 1080

        # Set by authenticate(): the TV access token every streaming
        # call carries, and by get_tracks(): the latest license data
        # for the service-certificate callback (which gets no track).
        self.token: str | None = None
        self.license_data: dict[str, Any] = {}

        if self.config is None:
            raise OSError("config.yaml is missing for this service.")

    # ------------------------------------------------------------------
    # Authentication: web session (cookies or FETnet login), then the
    # cached TV token, as in the source's __init__/get_tv_token.
    # ------------------------------------------------------------------
    def authenticate(self, cookies: CookieJar | None = None, credential: Credential | None = None) -> None:
        super().authenticate(cookies, credential)
        self._ensure_web_login(credential)
        self.token = self._get_tv_token()

    def _web_headers(self) -> dict[str, str]:
        return {"User-Agent": str(self.config.get("web_user_agent", "Mozilla/5.0"))}

    def _absorb_cookies(self, response: Any) -> None:
        """Store cookies a response set, so later lookups can find them.

        The framework session only tracks cookies it was given; a
        server-set cookie (code_challenge, XSRF-TOKEN, did/uid) would
        otherwise be invisible to ``session.cookies.get``.
        """
        host = urlparse(str(getattr(response, "url", ""))).hostname or ""
        try:
            server_cookies = list(response.cookies)
        except Exception:
            return
        for cookie in server_cookies:
            name = getattr(cookie, "name", None)
            value = getattr(cookie, "value", None)
            if not name or value is None:
                continue
            domain = getattr(cookie, "domain", None) or host
            path = getattr(cookie, "path", None) or "/"
            self.session.cookies.set(str(name), str(value), domain=str(domain), path=str(path))

    def _cookie_value(self, name: str) -> str | None:
        for domain in ("video.friday.tw", ".video.friday.tw", None):
            try:
                value = self.session.cookies.get(name, domain=domain)
            except Exception:
                value = None
            if value:
                return str(value)
        return None

    def _get_device_id(self) -> str:
        device_id = self._cookie_value("did") or self._cookie_value("uid")
        if device_id and len(device_id) == 28 and "%" not in device_id:
            return device_id
        chars = string.ascii_letters + string.digits
        return "".join(random.choice(chars) for _ in range(28))

    def _get_tv_token(self) -> str:
        cache = self.cache.get(f"tv_token_{self.profile}")
        cached_token = (cache.data or {}).get("token") if cache else None
        if cached_token:
            try:
                res = self.session.post(
                    url=self.config["endpoints"]["config"],
                    headers={"Authorization": f"Bearer {cached_token}"},
                    data={"modelName": "SHIELD Android TV", "Version": "135"},
                )
                if res.ok and res.json().get("status") == 200:
                    self.log.info(" + Using cached TV token")
                    return str(cached_token)
            except Exception:
                pass

        self.log.info(" + Getting new TV token")
        res = self.session.post(
            url=self.config["endpoints"]["token"],
            headers=dict(self.config["client"]["tv_headers"]),
        )
        if not res.ok:
            raise OSError(f"Failed to get TV token: {res.text}")
        data = res.json()
        if data.get("status") != 200 or not data.get("data", {}).get("accessToken"):
            raise OSError(f"Failed to get TV token: {data.get('message') or data}")
        token = str(data["data"]["accessToken"])
        cache.set(data={"token": token})
        return token

    def _ensure_web_login(self, credential: Credential | None) -> None:
        headers = self._web_headers()
        member = self.session.get(
            url=self.config["endpoints"]["member"],
            headers=headers,
            params={"_": str(int(time.time() * 1000))},
            allow_redirects=False,
        )
        self._absorb_cookies(member)
        if self._is_member_response_ok(member):
            return

        if credential is None:
            raise OSError(
                "Cookies expired and no friDay credentials were provided. "
                "Provide Cookies (Cookies/Friday.txt) or Credentials in unshackle.yaml."
            )

        self.log.info(" + Logging in to friDay web")
        self._login_web(headers, credential)
        # The framework saves the session cookies after the title.

    @staticmethod
    def _is_member_response_ok(response: Any) -> bool:
        text = response.text or ""
        return "成功" in text or "success" in text.lower()

    def _login_web(self, headers: dict[str, str], credential: Credential) -> None:
        self.session.cookies.clear()
        home = self.session.get(url="https://video.friday.tw/", headers=headers)
        self._absorb_cookies(home)

        common_js = self.session.get(url=self.config["endpoints"]["common_js"], headers=headers).text
        redirect_index = common_js.find("window.location.href")
        if redirect_index < 0:
            raise OSError("Failed to locate friDay login redirect code in common.js")
        common_js = common_js[:redirect_index] + "window.location.href;"

        login_url = self._build_login_url(common_js)
        self.session.cookies.set("ISAMOriginalURL", login_url, domain="login2.fetnet.net", path="/")
        login_page = self.session.get(url=login_url, headers=headers)
        self._absorb_cookies(login_page)

        xsrf_token = self._cookie_value("XSRF-TOKEN")
        if xsrf_token:
            headers = {**headers, "X-XSRF-TOKEN": xsrf_token}

        client_id = next(iter(parse_qs(urlparse(login_url).query).get("client_id") or []), None)
        if not client_id:
            raise OSError("Failed to get friDay login client_id")

        check = self.session.post(
            url=self.config["endpoints"]["check_account"],
            headers=headers,
            json={
                "account": credential.username,
                "uuid": "",
                "clientId": client_id,
                "token": "",
            },
        ).json()
        if check.get("status") != "allowLogin":
            raise OSError(f"friDay account check failed: {check}")

        encrypted_password = self._encrypt_password(credential.password)
        signin = self.session.post(
            url=self.config["endpoints"]["signin"],
            headers=headers,
            json={
                "account": credential.username,
                "password": f"ENC|{encrypted_password}|ENC",
                "rememberMe": "true",
            },
        ).json()
        if signin.get("error") in self.CAPTCHA_ERRORS:
            signin = self._signin_with_captcha(headers, credential, encrypted_password)
        if signin.get("error") == "Bad credentials":
            raise OSError("friDay password is incorrect.")
        if signin.get("error"):
            raise OSError(f"friDay signin failed: {signin}")
        if "location" not in signin:
            raise OSError(f"friDay signin did not return a location: {signin}")

        self._absorb_cookies(self.session.get(url=signin["location"], headers=headers))
        self._absorb_cookies(self.session.get(url=login_url, headers=headers))
        try:
            self.session.cookies.clear("login2.fetnet.net", "/", "ISAMOriginalURL")
        except KeyError:
            pass
        self._ensure_device_limit(headers)

        member = self.session.get(
            url=self.config["endpoints"]["member"],
            headers=headers,
            params={"_": str(int(time.time() * 1000))},
            allow_redirects=False,
        )
        self._absorb_cookies(member)
        if not self._is_member_response_ok(member):
            raise OSError("friDay web login completed but member verification still failed.")

    def _signin_with_captcha(
        self, headers: dict[str, str], credential: Credential, encrypted_password: str
    ) -> dict[str, Any]:
        try:
            from ddddocr import DdddOcr
        except ImportError as error:
            raise OSError("ddddocr is required for automatic CAPTCHA solving.") from error

        reader = DdddOcr(show_ad=False)
        for attempt in range(3):
            image = self.session.get(
                url="https://login2.fetnet.net/api/auth/loginCaptcha",
                headers=headers,
                params={"r": str(int(time.time() * 1000))},
            )
            image.raise_for_status()
            if not image.headers.get("Content-Type", "").lower().startswith("image/"):
                raise OSError("CAPTCHA endpoint did not return an image.")
            answer = re.sub(r"\D", "", reader.classification(image.content))
            if len(answer) != 6:
                self.log.warning(f" - CAPTCHA recognition failed on attempt {attempt + 1}/3")
                continue
            response = self.session.post(
                url=self.config["endpoints"]["signin"],
                headers=headers,
                json={
                    "account": credential.username,
                    "password": f"CAP|{encrypted_password}|CAP",
                    "rememberMe": "true",
                    "captcha": answer,
                },
            )
            response.raise_for_status()
            result: dict[str, Any] = response.json()
            if result.get("error") not in self.CAPTCHA_ERRORS:
                return result
            self.log.warning(f" - rejected CAPTCHA on attempt {attempt + 1}/3")

        raise OSError("CAPTCHA failed after three attempts.")

    def _build_login_url(self, common_js: str) -> str:
        code_challenge = self._cookie_value("code_challenge")
        if not code_challenge:
            raise OSError("friDay login did not provide code_challenge cookie.")

        js_prelude = base64.b64decode(
            b"ZnVuY3Rpb24gcmFuZG9tU3RyaW5nKCkgewogICAgdmFyIGNoYXJzID0gIjAxMjM0NTY3ODlBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hUWmFiY2RlZmdoaWtsbW5vcHFyc3R1dnd4eXoiOwogICAgdmFyIHN0cmluZ19sZW5ndGggPSAxNjsKICAgIHZhciByYW5kb21zdHJpbmcgPSAnJzsKICAgIGZvciAodmFyIGkgPSAwOyBpIDwgc3RyaW5nX2xlbmd0aDsgaSsrKSB7CiAgICAgICAgdmFyIHJudW0gPSBNYXRoLmZsb29yKE1hdGgucmFuZG9tKCkgKiBjaGFycy5sZW5ndGgpOwogICAgICAgIHJhbmRvbXN0cmluZyArPSBjaGFycy5zdWJzdHJpbmcocm51bSwgcm51bSArIDEpOwogICAgfQogICAgcmV0dXJuIHJhbmRvbXN0cmluZzsKfQoKZnVuY3Rpb24gZ2V0Q29va2llKGNuYW1lKSB7CiAgICB2YXIgbmFtZSA9IGNuYW1lICsgIj0iOwogICAgdmFyIGNhID0gZG9jdW1lbnQuY29va2llLnNwbGl0KCc7Jyk7CiAgICBmb3IgKHZhciBpID0gMDsgaSA8IGNhLmxlbmd0aDsgaSsrKSB7CiAgICAgICAgdmFyIGMgPSBkZWNvZGVVUklDb21wb25lbnQoY2FbaV0pOwogICAgICAgIHdoaWxlIChjLmNoYXJBdCgwKSA9PSAnICcpCiAgICAgICAgICAgIGMgPSBjLnN1YnN0cmluZygxKTsKICAgICAgICBpZiAoYy5pbmRleE9mKG5hbWUpID09IDApCiAgICAgICAgICAgIHJldHVybiBkZWNvZGVVUklDb21wb25lbnQoYy5zdWJzdHJpbmcobmFtZS5sZW5ndGgsIGMubGVuZ3RoKSk7CiAgICB9CiAgICByZXR1cm4gIiI7Cn0KCmxldCB3aW5kb3cgPSBnbG9iYWw7CmxldCBsb2NhdGlvbiA9IG5ldyBVUkwoImh0dHBzOi8vdmlkZW8uZnJpZGF5LnR3L2pzL2NvbW1vbi5qcyIpOwp3aW5kb3cubG9jYXRpb24gPSBsb2NhdGlvbjsKbGV0IGRvY3VtZW50ID0gewogICAgY29va2llOiAne2Nvb2tpZX0nCn07"
        ).decode()
        js_text = js_prelude.replace("{cookie}", "code_challenge=" + code_challenge)
        js_text += "\n" + common_js + "\nconsole.log(new_fet_login_url);"

        try:
            child = subprocess.run(
                ["node"],
                input=js_text,
                capture_output=True,
                text=True,
                check=True,
            )
        except FileNotFoundError as error:
            raise OSError("Node.js is required for friDay web login URL generation.") from error
        except subprocess.CalledProcessError as error:
            raise OSError(f"Failed to generate friDay login URL with Node.js: {error.stderr}") from error

        login_url = child.stdout.strip()
        if not login_url.startswith("http"):
            raise OSError(f"Invalid friDay login URL generated: {login_url}")
        return login_url

    @staticmethod
    def _encrypt_password(password: str) -> str:
        aes_key = b"MyS3@r3tK!y273$*"
        aes_iv = get_random_bytes(16)
        crypto = AES.new(aes_key, AES.MODE_CBC, aes_iv)
        encrypted = crypto.encrypt(Padding.pad(password.encode(), AES.block_size))
        return base64.b64encode(aes_iv + encrypted).decode()

    def _ensure_device_limit(self, headers: dict[str, str]) -> None:
        protected_models = {"SHIELD Android TV", "Chrome 11(PC)"}
        device_list = (
            self.session.get(url=self.config["endpoints"]["device_list"], headers=headers).json().get("data") or {}
        )
        devices = device_list.get("deviceList") or []
        if len(devices) < 5:
            return

        removable_devices = [
            item for item in devices if (item.get("deviceModel") or "").strip() not in protected_models
        ]
        if not removable_devices:
            self.log.warning(" - device limit reached, but no non-protected devices available to cancel.")
            return

        removable_devices.sort(key=lambda item: item.get("loginDateTime") or "")
        target = removable_devices[0]
        device_id = target.get("deviceId")
        if not device_id:
            return

        self.log.info(
            " + device limit reached; cancelling oldest non-protected device: "
            f"{target.get('deviceModel')} ({device_id}, {target.get('loginDateTime')})"
        )
        self.session.get(
            url=self.config["endpoints"]["device_cancel"],
            headers=headers,
            params={"deviceId": device_id, "_": str(int(time.time() * 1000))},
        )
        self._absorb_cookies(self.session.get(url="https://video.friday.tw/", headers=headers))

    # ------------------------------------------------------------------
    # Titles
    # ------------------------------------------------------------------
    @staticmethod
    def _get_content_type(content_type: str) -> int | None:
        return {
            "movie": 1,
            "drama": 2,
            "anime": 3,
            "show": 4,
        }.get(content_type)

    def _get_country_code(self, country: str) -> Language:
        language_map = self.config.get("languages") or {}
        if country in language_map:
            return Language.get(str(language_map[country]))

        fallback = str(language_map.get("default", "zh-Hant"))
        self.log.warning(
            f" - Missing friDay language mapping for area {country!r}. "
            f"Add {country!r} under languages in config.yaml. Using {fallback}."
        )
        return Language.get(fallback)

    def _parse_title_url(self) -> tuple[int, str]:
        content_search = re.search(r"video\.friday\.tw/(drama|anime|movie|show)/detail/(\d+)", self.title)
        if not content_search:
            content_search = re.search(r"(drama|anime|movie|show)/detail/(\d+)", self.title)
        if not content_search:
            raise ValueError("Failed to find friDay content id. Please use a detail URL like movie/detail/103542.")
        content_type = self._get_content_type(content_search.group(1))
        if content_type is None:
            raise ValueError(f"Unknown friDay content type: {content_search.group(1)}")
        if content_type == 1:
            self.movie = True
        return content_type, content_search.group(2)

    @staticmethod
    def _filter_episode_list(data: dict[str, Any], title: str) -> list[dict[str, Any]]:
        episodes = []
        fallback_episode = 1
        for episode in data.get("episodeList", []):
            episode_name = episode.get("episodeName") or ""
            if "搶先看" in episode_name or "預告" in episode_name:
                continue

            season_match = re.search(r"第(\d+)季", episode.get("chineseName") or "")
            season_index = int(season_match.group(1)) if season_match else 1

            if "季" in episode_name and episode_name.split("季")[-1].isdigit():
                episode_index = int(episode_name.split("季")[-1])
            elif episode_name.isdecimal():
                episode_index = int(episode_name)
            elif re.findall(r"\d+", episode_name):
                episode_index = int(re.findall(r"\d+", episode_name)[-1])
                if title not in episode_name:
                    season_index = 1
            else:
                episode_index = fallback_episode
                fallback_episode += 1

            episode["season_index"] = season_index
            episode["episode_index"] = episode_index
            episodes.append(episode)
        return episodes

    @staticmethod
    def _build_media_info(data: dict[str, Any]) -> dict[str, Any]:
        return {
            "streaming_id": data["streamingId"],
            "streaming_type": data["streamingType"],
            "content_type": data["contentType"],
            "content_id": data["contentId"],
        }

    def get_titles(self) -> Titles_T:
        content_type, content_id = self._parse_title_url()
        self.session.headers.update(
            {
                "Referer": "https://video.friday.tw/",
                "User-Agent": str(self.config.get("web_user_agent", "Mozilla/5.0")),
            }
        )
        res = self.session.post(
            url=self.config["endpoints"]["content"],
            params={
                "contentId": content_id,
                "contentType": content_type,
                "srcRecommendId": "-1",
                "recommendId": "",
                "eventPageId": "",
                "offset": "0",
                "length": "1",
            },
        )
        if not res.ok:
            raise OSError(f"Failed to get title: {res.text}")
        data = res.json()
        if not data.get("data", {}).get("content"):
            raise OSError(f"Failed to get title: {data.get('message') or data}")
        content = data["data"]["content"]

        original_title = (content.get("englishName") or "").replace("，", ",")
        original_lang = self._get_country_code(content.get("area") or "台灣")

        if self.movie:
            title_name = (self.out_title or content.get("chineseName") or original_title).strip()
            release_year = self.out_year or content.get("year") or None
            return Movies(
                [
                    Movie(
                        id_=self.title,
                        service=self.__class__,
                        name=title_name,
                        year=int(release_year) if release_year else None,
                        language=original_lang,
                        data=self._build_media_info(content),
                    )
                ]
            )

        title_name = (
            self.out_title or re.sub(r"(.+?)(第.+[季彈])*$", r"\1", content.get("chineseName") or original_title)
        ).strip()

        episodes: list[Episode] = []
        offset = 0
        page_size = 20
        while True:
            series_res = self.session.post(
                url=self.config["endpoints"]["episode_list"],
                params={
                    "contentId": content["contentId"],
                    "contentType": content["contentType"],
                    "offset": offset,
                    "length": page_size,
                    "mode": "2",
                },
            )
            if not series_res.ok:
                raise OSError(f"Failed to get series data: {series_res.text}")
            page = series_res.json().get("data") or {}
            for episode in self._filter_episode_list(page, title_name):
                episodes.append(
                    Episode(
                        id_=self.title,
                        service=self.__class__,
                        title=title_name,
                        season=self.out_season or episode["season_index"],
                        number=self.out_episode or episode["episode_index"],
                        name=None,
                        language=original_lang,
                        data=self._build_media_info(episode),
                    )
                )
            offset += page_size
            if offset >= int(page.get("count") or 0):
                break
        return Series(episodes)

    # ------------------------------------------------------------------
    # Tracks
    # ------------------------------------------------------------------
    def _want_4k(self) -> bool:
        try:
            if int(self.quality or 0) >= 2160:
                return True
        except (TypeError, ValueError):
            pass
        if Video.Codec.HEVC in (self.track_request.codecs or []):
            return True
        return any(range_ != Video.Range.SDR for range_ in (self.track_request.ranges or []))

    @staticmethod
    def _get_url_token(media_url: str, name: str) -> str | None:
        values = parse_qs(urlparse(media_url).query).get(name)
        return values[0] if values else None

    @staticmethod
    def _to_mpd(media_url: str) -> str:
        return media_url.replace("playlist.m3u8", "manifest.mpd").replace("http://", "https://")

    @staticmethod
    def _drm_mode(mpd_url: str) -> str:
        if "/hdrm/" in mpd_url:
            return "hdrm"
        if "/ndrm/" in mpd_url:
            return "ndrm"
        if "/wdrm/" in mpd_url:
            return "wdrm"
        return "drm"

    def _get_mpd_candidates(
        self,
        media_url: str,
        wt: str | None,
        token2: str | None,
        probes: list[tuple[str, str | None, str | None]],
    ) -> list[tuple[str, str | None, str | None]]:
        base_mpd = self._to_mpd(media_url)
        candidates: list[tuple[str, str | None, str | None]] = []
        if self._want_4k():
            candidates.append((base_mpd, wt, token2))
            for probe_url, probe_wt, probe_token2 in probes:
                candidates.append((self._to_mpd(probe_url), probe_wt or wt, probe_token2 or token2))
            candidates.extend(
                [
                    (base_mpd.replace("/drm/", "/ndrm/"), wt, token2),
                    (base_mpd.replace("/drm/", "/hdrm/"), wt, token2),
                    (base_mpd.replace("aka01p", "aka29p").replace("/drm/", "/wdrm/"), wt, token2),
                ]
            )
        else:
            candidates.extend(
                [
                    (base_mpd.replace("aka01p", "aka29p").replace("/drm/", "/wdrm/"), wt, token2),
                    (base_mpd, wt, token2),
                    (base_mpd.replace("/drm/", "/ndrm/"), wt, token2),
                    (base_mpd.replace("/drm/", "/hdrm/"), wt, token2),
                ]
            )

        deduped: list[tuple[str, str | None, str | None]] = []
        seen: set[str] = set()
        for candidate in candidates:
            if candidate[0] not in seen:
                seen.add(candidate[0])
                deduped.append(candidate)
        return deduped

    def _select_mpd(
        self, candidates: list[tuple[str, str | None, str | None]]
    ) -> tuple[str, str, str | None, str | None]:
        fallback: tuple[str, str, str | None, str | None] | None = None
        failures: list[str] = []
        for mpd_url, wt, token2 in candidates:
            try:
                res = self.session.get(url=mpd_url)
                if not res.ok or "<MPD" not in res.text:
                    failures.append(f"{res.status_code} {mpd_url}")
                    continue
                has_4k = "3840" in res.text or "2160" in res.text
                if self._want_4k() and has_4k:
                    return mpd_url, res.text, wt, token2
                if not self._want_4k():
                    return mpd_url, res.text, wt, token2
                fallback = fallback or (mpd_url, res.text, wt, token2)
            except Exception as error:
                failures.append(f"{error} {mpd_url}")
                continue
        if fallback:
            return fallback
        detail = "; ".join(failures[:3])
        raise OSError(f"Failed to get MPD{': ' + detail if detail else ''}")

    @staticmethod
    def _detect_hdr10(mpd_text: str) -> bool:
        return bool(
            re.search(r'cicp:ColourPrimaries[^>]{0,200}value="9"', mpd_text, re.DOTALL)
            or re.search(r"(hvc1|hev1)\.2\.", mpd_text)
            or re.search(r'cicp:TransferCharacteristics[^>]{0,200}value="(?:16|18)"', mpd_text, re.DOTALL)
        )

    def _get_media_info(self, media_info: dict[str, Any]) -> dict[str, Any]:
        if self.token is None:
            raise OSError("Not authenticated - run authenticate() first")
        device_id = self._get_device_id()
        data = {
            "isEst": "false",
            "clientId": device_id,
            "streamingId": media_info["streaming_id"],
            "force": "1",
            "streamingType": media_info["streaming_type"],
            "contentType": media_info["content_type"],
            "platform": "android_tv",
            "codecs": "hevc" if self._want_4k() else "avc",
        }
        headers = {**dict(self.config["client"]["android_tv_headers"]), "Authorization": f"Bearer {self.token}"}
        self.session.headers.update(headers)
        res = self.session.post(url=self.config["endpoints"]["streaming"], data=data)
        if not res.ok:
            raise OSError(f"Failed to get media info: {res.text}")
        payload: dict[str, Any] = res.json()
        if payload.get("status") != 200:
            raise OSError(f"Failed to get media info: {payload.get('message') or payload}")
        payload["_device_id"] = device_id
        payload["_request_data"] = data
        payload["_headers"] = headers
        return payload

    def _probe_4k_streams(
        self, request_data: dict[str, Any], headers: dict[str, str]
    ) -> list[tuple[str, str | None, str | None]]:
        if not self._want_4k():
            return []
        probes: list[tuple[str, str | None, str | None]] = []
        for streaming_type, platform in (
            ("2", "android_tv"),
            ("1", "android_tv"),
            ("2", "stb"),
            ("1", "stb"),
            ("3", "android_tv"),
            ("4", "android_tv"),
        ):
            try:
                probe_data = dict(request_data)
                probe_data.update({"streamingType": streaming_type, "platform": platform, "codecs": "hevc"})
                probe = self.session.post(url=self.config["endpoints"]["streaming"], data=probe_data).json()
                if probe.get("status") == 200 and probe.get("data", {}).get("streaming"):
                    url = probe["data"]["streaming"]
                    probes.append((url, self._get_url_token(url, "wt"), self._get_url_token(url, "token2")))
            except Exception:
                continue
        return probes

    @staticmethod
    def _is_drm_mpd(mpd_url: str) -> bool:
        return any(path in mpd_url for path in ("/wdrm/", "/drm/", "/ndrm/", "/hdrm/"))

    def _fill_drm_from_init_segments(self, tracks: Tracks, mpd_url: str) -> None:
        """Attach Widevine DRM the MPD itself did not declare.

        The source read PSSH/KID out of each init segment; here the
        framework track does the same probing (add_init_drm), and a
        bare KID is wrapped in a Widevine PSSH as the source built.
        """
        if not self._is_drm_mpd(mpd_url):
            return

        for track in tracks:
            if not isinstance(track, (Video, Audio)) or track.drm:
                continue
            url = track.url[0] if isinstance(track.url, list) and track.url else track.url
            if not isinstance(url, str) or not url:
                continue
            try:
                init_data = track.get_init_segment(url=url, session=self.session)
            except Exception as error:
                self.log.debug(f" - Unable to read friDay init segment: {error}")
                continue
            try:
                track.add_init_drm(init_data, self.cdm)
            except Exception as error:
                self.log.debug(f" - Unable to extract friDay PSSH from init segment: {error}")
            if not track.drm:
                kid = track.get_key_id(init_data)
                if kid:
                    try:
                        track.drm = [
                            Widevine(
                                pssh=PSSH.new(system_id=PSSH.SystemId.Widevine, key_ids=[UUID(str(kid))]),
                                kid=kid,
                            )
                        ]
                    except Exception as error:
                        self.log.debug(f" - Unable to build friDay PSSH from KID {kid}: {error}")
            if track.drm:
                self.log.debug(" + Detected friDay DRM from init segment")

    def get_tracks(self, title: Title_T) -> Tracks:
        media = self._get_media_info(title.data or {})
        media_url = media["data"]["streaming"]
        wt = self._get_url_token(media_url, "wt")
        token2 = self._get_url_token(media_url, "token2")
        candidates = self._get_mpd_candidates(
            media_url=media_url,
            wt=wt,
            token2=token2,
            probes=self._probe_4k_streams(media["_request_data"], media["_headers"]),
        )
        mpd_url, mpd_text, wt, token2 = self._select_mpd(candidates)
        drm_mode = self._drm_mode(mpd_url)
        hdr10 = self._detect_hdr10(mpd_text)

        tracks = DASH.from_text(mpd_text, mpd_url).to_tracks(language=title.language)
        self._fill_drm_from_init_segments(tracks, mpd_url)
        license_data = {
            "device_id": media["_device_id"],
            "wt": wt,
            "token2": token2,
            "drm_mode": drm_mode,
        }
        self.license_data = license_data
        for track in tracks:
            if isinstance(track, (Video, Audio)):
                track.data.update(license_data)
                if title.language and track.language != title.language:
                    track.language = title.language
            if isinstance(track, Video) and hdr10 and track.codec == Video.Codec.HEVC:
                if track.range == Video.Range.SDR:
                    track.range = Video.Range.HDR10

        for sub in media["data"].get("subtitleList") or []:
            if not sub.get("url"):
                continue
            sub_lang = self._normalize_subtitle_language(sub.get("name"), sub.get("url"))
            language = Language.get(sub_lang)
            tracks.add(
                Subtitle(
                    id_=hashlib.md5(str(sub["url"]).encode()).hexdigest()[0:6],
                    url=str(sub["url"]),
                    codec=Subtitle.Codec.WebVTT,
                    language=language,
                    is_original_lang=self._is_original_subtitle_lang(language, title.language),
                )
            )
            # The source added a zh-Hans copy of a zh-Hant subtitle;
            # simplified/traditional completion is framework work now.
        return tracks

    @staticmethod
    def _is_original_subtitle_lang(sub_lang: Language, original_lang: Language | None) -> bool:
        if not original_lang or str(sub_lang) == "und":
            return False
        try:
            return bool(is_close_match(sub_lang, [original_lang]))
        except Exception:
            return False

    @staticmethod
    def _normalize_subtitle_language(name: str | None, url: str | None) -> str:
        value = (name or "").strip() or splitext(basename(url or ""))[0].split(".")[-1]
        mapping = {
            "cht": "zh-Hant",
            "繁體中文": "zh-Hant",
            "中文": "zh-Hant",
            "chs": "zh-Hans",
            "簡體中文": "zh-Hans",
            "jpn": "ja",
            "日文": "ja",
            "日語": "ja",
            "eng": "en",
            "英文": "en",
            "英語": "en",
            "kor": "ko",
            "韓文": "ko",
            "韓語": "ko",
            "deu": "mul",
            "雙字幕": "mul",
            "双字幕": "mul",
        }
        if value in mapping:
            return mapping[value]
        try:
            Language.get(value)
            return value
        except Exception:
            return "und"

    def get_chapters(self, title: Title_T) -> Chapters:
        """Return no chapters; friDay does not expose chapter markers."""
        return Chapters()

    # ------------------------------------------------------------------
    # Widevine license
    # ------------------------------------------------------------------
    def _license_url(self, data: dict[str, Any], track: AnyTrack | None = None) -> str:
        wt = data.get("wt")
        if not wt and track is not None and isinstance(track.url, str):
            wt = self._get_url_token(track.url, "wt")
        if not wt:
            raise ValueError("Missing friDay wt token")
        url = str(self.config["endpoints"]["license"]).format(token=wt, device_id=data["device_id"])
        token2 = data.get("token2")
        if token2:
            url += f"&token2={token2}"
        if data.get("drm_mode") == "hdrm":
            url += "&type=hdrm"
        return url

    def get_widevine_service_certificate(self, **_: Any) -> bytes | None:
        """The source's certificate pre-request: POST bytes([8, 4])."""
        if not self.license_data:
            return None
        response = self.session.post(url=self._license_url(self.license_data), data=bytes([8, 4]))
        response.raise_for_status()
        return bytes(response.content)

    def get_widevine_license(self, *, challenge: bytes, title: Title_T, track: AnyTrack) -> bytes | str | None:
        data = dict(track.data) if track.data else dict(self.license_data)
        response = self.session.post(url=self._license_url(data, track), data=challenge)
        response.raise_for_status()
        return bytes(response.content)
