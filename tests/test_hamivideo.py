"""Tests for the HAMIVIDEO service.

Runs against a minimal stub of ``unshackle.core`` (see conftest.py) because
the real ``unshackle`` package is not installed in this VM. The real
acceptance run is 庆哥's local run against the real package.
"""

import hashlib
import json
import logging
import pathlib
import re
import time
import types
import urllib.parse

import click
import pytest
import requests

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
SHARE_URL = "https://hamivideo.hinet.net/product/246796.do"


def _fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


def _make_service():
    """Build a HAMIVIDEO service with a fake click context (as the stub does)."""
    from unshackle.services.HAMIVIDEO import HAMIVIDEO

    ctx = click.Context(HAMIVIDEO.cli)
    ctx.obj = types.SimpleNamespace(cdm=None, config=None)
    ctx.parent = None
    return HAMIVIDEO(ctx, "246796")


@pytest.fixture(autouse=True)
def _no_qr_image(monkeypatch):
    """Never open a real QR image during tests."""
    from unshackle.services import HAMIVIDEO as hamivideo_module

    monkeypatch.setattr(
        hamivideo_module, "_open_qr_image", lambda content: pathlib.Path("qr.png")
    )


def _qr_token_response():
    return {
        "returnCode": "1",
        "qrtokenInfo": {"qrtoken": "QRTOKEN123", "expireTime": 1800000000},
    }


def _register_login_flow(responses_mock):
    """Register the two mocked calls a full QR login makes."""
    responses_mock.add(
        responses_mock.POST,
        "https://scc.ott.hinet.net/api/auth/authMemberQRToken.php",
        json=_qr_token_response(),
    )
    responses_mock.add(
        responses_mock.POST,
        "https://scc.ott.hinet.net/api/auth/authMemberLogin.php",
        json={"returnCode": "1", "sessionId": "sess-1", "serialNo": "serial-1"},
    )


def _form_body(call):
    return {k: v[0] for k, v in urllib.parse.parse_qs(call.request.body).items()}


def test_service_is_discoverable():
    from unshackle.services.HAMIVIDEO import HAMIVIDEO

    assert HAMIVIDEO.GEOFENCE == ("TW",)
    assert HAMIVIDEO.TITLE_RE is not None


def test_title_re_parses_share_url_and_bare_id():
    from unshackle.services.HAMIVIDEO import HAMIVIDEO

    match = re.match(
        HAMIVIDEO.TITLE_RE, "https://hamivideo.hinet.net/product/246796.do?cs=2"
    )
    assert match is not None
    assert match.group("title_id") == "246796"

    match = re.match(HAMIVIDEO.TITLE_RE, "246796")
    assert match is not None
    assert match.group("title_id") == "246796"


def test_scan_login_posts_qr_token_request(responses_mock, monkeypatch):
    from unshackle.services import HAMIVIDEO as hamivideo_module

    opened = {}
    monkeypatch.setattr(
        hamivideo_module,
        "_open_qr_image",
        lambda content: opened.setdefault("content", content),
    )
    service = _make_service()
    _register_login_flow(responses_mock)

    result = service.scan_login()

    assert result == {"session_id": "sess-1", "serial_no": "serial-1"}
    # The QR code is generated locally as an image; no short-link
    # server call is made.
    assert opened["content"] == (
        "https://hamivideo.hinet.net//app/tvlogin.do?qrtoken=QRTOKEN123"
    )
    assert all("64.64.253.92" not in call.request.url for call in responses_mock.calls)

    qr_call = responses_mock.calls[0]
    assert qr_call.request.url == (
        "https://scc.ott.hinet.net/api/auth/authMemberQRToken.php"
    )
    body = _form_body(qr_call)
    assert body["device_id"] == "e460035383cef6b4"
    expected_chsm = hashlib.md5(
        (
            body["device_id"]
            + body["device_os"]
            + "device"
            + body["stime"]
            + "ottsccauthauthmemberqrtoken@aVrxd15wdo"
        ).encode()
    ).hexdigest()
    assert body["chsm"] == expected_chsm

    login_call = responses_mock.calls[1]
    login_body = _form_body(login_call)
    assert login_body["login_method"] == "7"
    assert login_body["otpw"] == "QRTOKEN123"
    expected_login_chsm = hashlib.md5(
        (
            login_body["version"]
            + login_body["device_id"]
            + login_body["stime"]
            + login_body["otpw"]
            + "ottsccauthauthmemberlogin@yYqz5oIwsr"
        ).encode()
    ).hexdigest()
    assert login_body["chsm"] == expected_login_chsm


def test_scan_login_raises_when_qr_token_rejected(responses_mock):
    service = _make_service()
    responses_mock.add(
        responses_mock.POST,
        "https://scc.ott.hinet.net/api/auth/authMemberQRToken.php",
        json={"returnCode": "0", "returnMessage": "bad device"},
    )

    with pytest.raises(OSError, match="bad device"):
        service.scan_login()


def test_authenticate_uses_cached_session(responses_mock):
    service = _make_service()
    service.cache.get("session_default").set(
        data={"session_id": "cached-sess", "serial_no": "cached-serial"}
    )

    service.authenticate()

    assert service.session_id == "cached-sess"
    assert service.serial_no == "cached-serial"
    assert len(responses_mock.calls) == 0


def test_authenticate_scans_when_no_cache_then_reuses_cache(responses_mock):
    service = _make_service()
    _register_login_flow(responses_mock)

    service.authenticate()
    assert service.session_id == "sess-1"
    assert service.serial_no == "serial-1"
    assert len(responses_mock.calls) == 2

    service.authenticate()
    assert service.session_id == "sess-1"
    assert len(responses_mock.calls) == 2  # second call made no HTTP requests


def test_wait_for_approval_times_out():
    service = _make_service()

    with pytest.raises(TimeoutError):
        service.wait_for_approval(
            "Scan the QR code", check=lambda: None, timeout=0.05, interval=0.01
        )


def test_poll_transient_error_does_not_abort_login(responses_mock, monkeypatch):
    # I-1: the first poll raises a transient error; the login must not
    # abort — the next poll (5 s later) succeeds and scan_login returns
    # the session. The stub's wait_for_approval sleeps 5 s between
    # polls, so the sleep is stubbed out to keep the test fast.
    service = _make_service()
    monkeypatch.setattr(time, "sleep", lambda s: None)
    responses_mock.add(
        responses_mock.POST,
        "https://scc.ott.hinet.net/api/auth/authMemberQRToken.php",
        json=_qr_token_response(),
    )
    state = {"calls": 0}

    def login_callback(request):
        state["calls"] += 1
        if state["calls"] == 1:
            raise requests.exceptions.ConnectionError("connection dropped")
        return (
            200,
            {},
            json.dumps(
                {"returnCode": "1", "sessionId": "sess-1", "serialNo": "serial-1"}
            ),
        )

    responses_mock.add_callback(
        responses_mock.POST,
        "https://scc.ott.hinet.net/api/auth/authMemberLogin.php",
        callback=login_callback,
    )

    result = service.scan_login()

    assert result == {"session_id": "sess-1", "serial_no": "serial-1"}
    assert state["calls"] == 2


def test_poll_scan_login_logs_failure_message(responses_mock, caplog):
    # I-1: a non-"1" poll returns None but must log the server's
    # returnMessage, so a failed/expired scan leaves feedback instead
    # of burning the full 480 s silently.
    service = _make_service()
    responses_mock.add(
        responses_mock.POST,
        "https://scc.ott.hinet.net/api/auth/authMemberLogin.php",
        json={"returnCode": "0", "returnMessage": "scan expired"},
    )

    with caplog.at_level(logging.WARNING):
        assert service.poll_scan_login("QRTOKEN123") is None

    assert "scan expired" in caplog.text


def test_get_titles_movie(responses_mock):
    from unshackle.core.titles import Movies

    service = _make_service()
    responses_mock.add(
        responses_mock.GET,
        SHARE_URL,
        body=_fixture("movie.html"),
        content_type="text/html; charset=utf-8",
    )

    titles = service.get_titles()

    assert isinstance(titles, Movies)
    assert len(titles) == 1
    movie = titles[0]
    assert movie.name == "測試電影"
    assert movie.id == "246796"  # from sendUrl('play','246796','xxx','yyy')
    assert movie.year == 2024
    assert str(movie.language) == "eng"  # from .language0 data="eng"
    assert responses_mock.calls[0].request.headers["Referer"] == (
        "https://hamivideo.hinet.net/"
    )
    # M-1: the share URL and referer come from config, not code.
    assert service.config["endpoints"]["share_page"].format(title_id="246796") == (
        SHARE_URL
    )
    assert service.config["referer"] == "https://hamivideo.hinet.net/"


def test_get_titles_movie_double_quoted_send_url(responses_mock):
    # M-2: a share page writing sendUrl("play","246796",...) with
    # double quotes must yield the same movie id as single quotes.
    from unshackle.core.titles import Movies

    service = _make_service()
    responses_mock.add(
        responses_mock.GET,
        SHARE_URL,
        body=_fixture("movie_double_quotes.html"),
        content_type="text/html; charset=utf-8",
    )

    titles = service.get_titles()

    assert isinstance(titles, Movies)
    assert len(titles) == 1
    assert titles[0].id == "246796"


def test_get_titles_series_skips_dotted_rows(responses_mock):
    from unshackle.core.titles import Series

    service = _make_service()
    responses_mock.add(
        responses_mock.GET,
        SHARE_URL,
        body=_fixture("series.html"),
        content_type="text/html; charset=utf-8",
    )

    titles = service.get_titles()

    assert isinstance(titles, Series)
    assert [ep.id for ep in titles] == ["ep0001", "ep0002"]
    # The row whose <p> text contains "." ("1.5") must be skipped.
    assert [ep.number for ep in titles] == [1, 2]
    assert all(ep.season == 1 for ep in titles)  # no --out_season: "01"
    assert all(ep.title == "測試影集" for ep in titles)
    assert titles[0].year == 2023
    # Language comes from the 發音 row: span "eng,chi" -> first value.
    assert all(str(ep.language) == "eng" for ep in titles)
    assert titles[0].data == {"data-id": "ep0001"}


def test_get_titles_defaults_when_year_and_language_missing(responses_mock):
    service = _make_service()
    responses_mock.add(
        responses_mock.GET,
        SHARE_URL,
        body=_fixture("movie_no_year.html"),
        content_type="text/html; charset=utf-8",
    )

    titles = service.get_titles()

    assert len(titles) == 1
    assert titles[0].year is None
    assert str(titles[0].language) == "eng"


def _make_authed_service():
    """A service as if authenticate() already ran (session from Task 2)."""
    service = _make_service()
    service.session_id = "sess-1"
    service.serial_no = "serial-1"
    return service


def _make_title():
    from langcodes import Language
    from unshackle.core.titles import Movie

    from unshackle.services.HAMIVIDEO import HAMIVIDEO

    return Movie(
        id_="246796",
        service=HAMIVIDEO,
        name="測試電影",
        year=2024,
        language=Language.get("eng"),
        data={},
    )


def _register_content_url(responses_mock, body):
    responses_mock.add(
        responses_mock.POST,
        "https://scc.ott.hinet.net/api/content_authorization/getContentURL.php",
        json=body,
    )


def test_get_tracks_hls(responses_mock):
    from unshackle.core.tracks import Tracks

    service = _make_authed_service()
    title = _make_title()
    _register_content_url(
        responses_mock,
        {"returnCode": "1", "contentURL": "https://cdn.example.com/master.m3u8"},
    )
    responses_mock.add(
        responses_mock.GET,
        "https://cdn.example.com/master.m3u8",
        body=_fixture("playlist.m3u8"),
        content_type="application/vnd.apple.mpegurl",
    )

    tracks = service.get_tracks(title)

    assert isinstance(tracks, Tracks)
    assert len(tracks.videos) == 2
    assert len(tracks.audios) == 1

    call = responses_mock.calls[0]
    assert call.request.url == (
        "https://scc.ott.hinet.net/api/content_authorization/getContentURL.php"
    )
    body = _form_body(call)
    assert body["version"] == "2.0"
    assert body["session_id"] == "sess-1"
    assert body["content_pk"] == "246796"
    assert body["conn_type"] == "device"
    assert body["device_type_id"] == "4"
    assert body["device_os"] == "androidtv_11"
    assert body["format_support"] == "hls,da"
    expected_chsm = hashlib.md5(
        (
            body["version"]
            + "device"
            + body["content_pk"]
            + body["session_id"]
            + "ottscccontentauthorizationgetcontenturl"
        ).encode()
    ).hexdigest()
    assert body["chsm"] == expected_chsm


def test_get_tracks_refreshes_expired_session(responses_mock):
    from unshackle.core.tracks import Tracks

    service = _make_authed_service()
    title = _make_title()
    # First attempt: session expired.
    _register_content_url(
        responses_mock,
        {"returnCode": "0", "returnMessage": "session expired"},
    )
    responses_mock.add(
        responses_mock.POST,
        "https://scc.ott.hinet.net/api/auth/refreshDeviceSession.php",
        json={"returnCode": "1", "sessionId": "sess-2"},
    )
    # Second attempt, with the refreshed session: success.
    _register_content_url(
        responses_mock,
        {"returnCode": "1", "contentURL": "https://cdn.example.com/master.m3u8"},
    )
    responses_mock.add(
        responses_mock.GET,
        "https://cdn.example.com/master.m3u8",
        body=_fixture("playlist.m3u8"),
        content_type="application/vnd.apple.mpegurl",
    )

    tracks = service.get_tracks(title)

    assert isinstance(tracks, Tracks)
    assert len(tracks.videos) == 2
    refresh_calls = [
        c
        for c in responses_mock.calls
        if c.request.url
        == "https://scc.ott.hinet.net/api/auth/refreshDeviceSession.php"
    ]
    assert len(refresh_calls) == 1
    refresh_body = _form_body(refresh_calls[0])
    assert refresh_body["session_id"] == "sess-1"  # the old session
    assert refresh_body["serial_no"] == "serial-1"
    assert refresh_body["device_nickname"] == "SHIELD"
    assert refresh_body["app_version"] == "3.1.35"
    expected_chsm = hashlib.md5(
        (
            refresh_body["version"]
            + refresh_body["session_id"]
            + refresh_body["serial_no"]
            + "device"
            + refresh_body["stime"]
            + "ottsccauthrefreshdevicesession@PwZYqJbks"
        ).encode()
    ).hexdigest()
    assert refresh_body["chsm"] == expected_chsm
    assert service.session_id == "sess-2"
    # The retry uses the refreshed session.
    retry_body = _form_body(responses_mock.calls[2])
    assert retry_body["session_id"] == "sess-2"


def test_get_tracks_refresh_failure_raises(responses_mock):
    service = _make_authed_service()
    title = _make_title()
    _register_content_url(
        responses_mock,
        {"returnCode": "0", "returnMessage": "session expired"},
    )
    responses_mock.add(
        responses_mock.POST,
        "https://scc.ott.hinet.net/api/auth/refreshDeviceSession.php",
        json={"returnCode": "0", "returnMessage": "refresh failed"},
    )

    with pytest.raises(OSError, match="refresh failed"):
        service.get_tracks(title)

    content_calls = [
        c for c in responses_mock.calls if "getContentURL" in c.request.url
    ]
    assert len(content_calls) == 1  # no retry after a failed refresh


def test_get_tracks_dash_stores_license_url(responses_mock):
    from unshackle.core.tracks import Tracks

    service = _make_authed_service()
    title = _make_title()
    _register_content_url(
        responses_mock,
        {
            "returnCode": "1",
            "contentURL": "https://cdn.example.com/manifest.mpd",
            "drmInfo": [
                {
                    "licenseServerInfo": {"url": "https://license.example.com"},
                    "drmDeviceId": "dev-123",
                }
            ],
        },
    )
    responses_mock.add(
        responses_mock.GET,
        "https://cdn.example.com/manifest.mpd",
        body=_fixture("manifest.mpd"),
        content_type="application/dash+xml",
    )

    tracks = service.get_tracks(title)

    assert isinstance(tracks, Tracks)
    assert len(tracks.videos) == 2
    assert len(tracks.audios) == 1
    assert title.data["licenseUrl"] == (
        "https://license.example.com:8063?deviceId=dev-123"
    )


def test_get_tracks_unknown_url_raises(responses_mock):
    service = _make_authed_service()
    title = _make_title()
    _register_content_url(
        responses_mock,
        {
            "returnCode": "1",
            "contentURL": "https://cdn.example.com/video.unknown",
        },
    )

    with pytest.raises(OSError, match="未知的视频地址"):
        service.get_tracks(title)


def test_get_titles_defaults_when_year_p_element_missing(responses_mock):
    # F1: the .title block has no <p> at all — the year must default to
    # None instead of raising; the missing <h3> case still raises.
    service = _make_service()
    responses_mock.add(
        responses_mock.GET,
        SHARE_URL,
        body=_fixture("movie_no_year_p.html"),
        content_type="text/html; charset=utf-8",
    )

    titles = service.get_titles()

    assert len(titles) == 1
    assert titles[0].name == "無年份段落電影"
    assert titles[0].year is None
    assert str(titles[0].language) == "eng"


def _make_title_with_license_url():
    """A title as get_tracks leaves it after a DASH getContentURL (Task 4)."""
    title = _make_title()
    title.data["licenseUrl"] = "https://license.example.com:8063?deviceId=dev-123"
    return title


def test_get_widevine_license_posts_challenge(responses_mock):
    service = _make_service()
    title = _make_title_with_license_url()
    responses_mock.add(
        responses_mock.POST,
        "https://license.example.com:8063?deviceId=dev-123",
        body=b"license-bytes",
        content_type="application/octet-stream",
    )

    result = service.get_widevine_license(
        challenge=bytes([8, 4]), title=title, track=None
    )

    assert result == b"license-bytes"
    call = responses_mock.calls[0]
    # `responses` normalizes the URL with a "/" before the query string.
    assert call.request.url == ("https://license.example.com:8063/?deviceId=dev-123")
    assert call.request.body == bytes([8, 4])
    # M-3: the license POST carries the configured license User-Agent.
    assert call.request.headers["User-Agent"] == (
        "HamiVideo/3.1.49(AndroidTV 11;SHIELD Android TV) OKHTTP/3.12.2"
    )


def test_get_widevine_license_raises_without_license_url():
    service = _make_service()
    title = _make_title()  # no licenseUrl in data: get_tracks never stored one

    with pytest.raises(ValueError, match="license"):
        service.get_widevine_license(challenge=bytes([8, 4]), title=title, track=None)


def test_get_widevine_license_uses_session_ua_when_key_absent(responses_mock):
    # M-3 fallback: with no license_user_agent in config, the license
    # POST sends no per-request header and the session's default UA
    # applies instead of raising.
    service = _make_service()
    title = _make_title_with_license_url()
    del service.config["client"]["android_tv"]["license_user_agent"]
    responses_mock.add(
        responses_mock.POST,
        "https://license.example.com:8063?deviceId=dev-123",
        body=b"license-bytes",
        content_type="application/octet-stream",
    )

    result = service.get_widevine_license(
        challenge=bytes([8, 4]), title=title, track=None
    )

    assert result == b"license-bytes"
    assert (
        responses_mock.calls[0]
        .request.headers["User-Agent"]
        .startswith("python-requests/")
    )


def test_get_widevine_license_returns_json_wrapped_license(responses_mock):
    # I-1: the JSON-wrapped branch of get_widevine_license was untested;
    # whether Hami's license server returns raw bytes or a JSON
    # {"license": ...} wrapper is unconfirmed, so pin both branches.
    service = _make_service()
    title = _make_title_with_license_url()
    responses_mock.add(
        responses_mock.POST,
        "https://license.example.com:8063?deviceId=dev-123",
        json={"license": "abc"},
    )

    result = service.get_widevine_license(
        challenge=bytes([8, 4]), title=title, track=None
    )

    assert result == "abc"
    # M-3: the license POST carries the configured license User-Agent.
    call = responses_mock.calls[0]
    assert call.request.headers["User-Agent"] == (
        "HamiVideo/3.1.49(AndroidTV 11;SHIELD Android TV) OKHTTP/3.12.2"
    )


def test_get_tracks_hls_aes128_key_line_needs_no_custom_hook(responses_mock):
    """An HLS playlist with an AES-128 EXT-X-KEY returns tracks as-is.

    The source's custom key fetch (service_hamivideo_m3u8_get_keys: GET
    the key URI, bytes.fromhex(aes_iv[2:])) is already what core does:
    HLS.get_drm -> ClearKey.from_m3u_key(key, session) fetches the key
    URI through the session and parses the IV the same way, and
    HLS.to_tracks() takes no get_keys argument. So get_tracks passes
    no hook; the key fetch is core's job. The stub HLS parser does not
    fetch keys (the real core does), so this test pins only that the
    service accepts the playlist and returns its tracks.
    """
    from unshackle.core.tracks import Tracks

    service = _make_authed_service()
    title = _make_title()
    _register_content_url(
        responses_mock,
        {"returnCode": "1", "contentURL": "https://cdn.example.com/master.m3u8"},
    )
    responses_mock.add(
        responses_mock.GET,
        "https://cdn.example.com/master.m3u8",
        body=_fixture("playlist_aes.m3u8"),
        content_type="application/vnd.apple.mpegurl",
    )

    tracks = service.get_tracks(title)

    assert isinstance(tracks, Tracks)
    assert len(tracks.videos) == 2
    assert len(tracks.audios) == 1
    # No key fetch is made by the service itself: the only GET is the
    # playlist. (Core fetches the EXT-X-KEY URI when it builds the DRM.)
    assert [
        c.request.url for c in responses_mock.calls if c.request.method == "GET"
    ] == ["https://cdn.example.com/master.m3u8"]
