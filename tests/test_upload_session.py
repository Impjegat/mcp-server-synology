"""A file save must not end a sign-in that still works.

What happened on the real NAS (2026-12-21): every `create_file` was answered
119 ("SID not found") while reads and a rename made with the same session a few
seconds earlier worked. The upload carried `_sid` only in its multipart body,
where DSM does not look for it, and the broker took the 119 at its word and
ended the owner's sign-in. Each new sign-in was ended by the next save.

Two changes, each tested here:

1. An upload sends the API and the session in its address, as DSM's own page
   does (and as this code did before September); the upload's own fields stay
   in the body.
2. Before the broker ends a sign-in because one request was refused as if
   signed out, it checks the session with one read. Only a read that works
   keeps it.

Every NAS answer is scripted on the real transport; nothing opens a socket.
"""

import pytest
import requests

from broker.errors import SESSION_STILL_ACTIVE, SESSION_STILL_ACTIVE_MESSAGE
from tests.network_support import ScriptedNas, dsm_error, dsm_ok

NAS = "https://nas.example.test:5001"
UPLOAD = ("SYNO.FileStation.Upload", "upload")
CHECK = ("SYNO.FileStation.Info", "get")
LIST_SHARES = ("SYNO.FileStation.List", "list_share")


def _fs(token="TOK"):
    from filestation.synology_filestation import SynologyFileStation

    return SynologyFileStation(NAS, "LIVE-SID", True, token)


def _body(sent):
    body = sent["body"]
    return body.decode("utf-8", "replace") if isinstance(body, bytes) else body


@pytest.fixture
def nas(monkeypatch):
    def build(script=None):
        return ScriptedNas(script).install(monkeypatch)

    return build


# ---------------------------------------------------------------------------
# 1. Where an upload puts the session
# ---------------------------------------------------------------------------


class TestAnUploadSendsTheSessionWhereDsmReadsIt:
    @pytest.mark.parametrize(
        "upload",
        [
            lambda fs: fs.create_file("/docs/a.txt", "hello", overwrite=True),
            lambda fs: fs._make_upload_request(
                "SYNO.FileStation.Upload",
                "2",
                "upload",
                {"file": ("a.txt", b"hello", "text/plain")},
                path="/docs",
                create_parents="true",
                overwrite="true",
            ),
        ],
        ids=["create_file", "upload-helper"],
    )
    def test_api_and_session_are_in_the_address_and_the_rest_in_the_body(self, nas, upload):
        fake = nas()
        fs = _fs()
        fs._verify_location = lambda path, **_: None  # no folder policy in this test

        upload(fs)

        (sent,) = fake.requests_for(*UPLOAD)
        assert sent["http_method"] == "POST"
        assert sent["query"] == {
            "api": "SYNO.FileStation.Upload",
            "version": "2",
            "method": "upload",
            "_sid": "LIVE-SID",
        }
        body = _body(sent)
        assert 'name="path"\r\n\r\n/docs' in body
        assert 'name="overwrite"\r\n\r\ntrue' in body
        assert 'name="create_parents"\r\n\r\ntrue' in body
        # Said once, in the address; not again in the body.
        assert 'name="_sid"' not in body and "LIVE-SID" not in body
        # The fields come before the file, as DSM wants them.
        assert body.index('name="path"') < body.index('name="file"')
        assert sent["headers"]["X-SYNO-TOKEN"] == "TOK"

    def test_a_network_error_does_not_carry_the_session_from_the_address(self, nas):
        failure = requests.exceptions.ConnectionError(
            f"failed: {NAS}/webapi/entry.cgi?api=SYNO.FileStation.Upload&_sid=LIVE-SID"
        )
        nas({UPLOAD: [failure]})
        fs = _fs()
        fs._verify_location = lambda path, **_: None

        with pytest.raises(Exception) as error:
            fs.create_file("/docs/a.txt", "hello")

        assert "LIVE-SID" not in str(error.value)
        assert "Network error" in str(error.value)


# ---------------------------------------------------------------------------
# 2. One refused request does not end a sign-in that still works
# ---------------------------------------------------------------------------


@pytest.fixture
def broker(monkeypatch):
    from tests.broker_support import Broker

    broker = Broker(
        monkeypatch,
        {
            "alice": {
                "nas": ["nas1"],
                "tools": ["create_file", "list_shares"],
                "folders": {"nas1": ["/docs"]},
            }
        },
        restricted_mode=False,
    )
    return broker


def _skip_folder_check(monkeypatch):
    from filestation.synology_filestation import SynologyFileStation

    monkeypatch.setattr(SynologyFileStation, "_verify_location", lambda self, path, **_: None)


async def _save(broker):
    return await broker.runtime.call_tool(
        "alice",
        "create_file",
        {"nas_name": "nas1", "path": "/docs/a.txt", "content": "x", "overwrite": True},
    )


class TestTheBrokerChecksBeforeEndingASignIn:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("code", [106, 107, 119])
    async def test_a_session_that_still_works_is_kept(self, broker, nas, monkeypatch, code):
        _skip_folder_check(monkeypatch)
        broker.sign_in("alice")
        fake = nas({UPLOAD: [dsm_error(code)], CHECK: dsm_ok({"hostname": "nas"})})

        result = await _save(broker)

        assert result.is_error is True
        assert result.content[0].text == SESSION_STILL_ACTIVE_MESSAGE
        assert result.content[0].text.startswith(SESSION_STILL_ACTIVE)
        assert "AUTHENTICATION_REQUIRED" not in result.content[0].text
        # The check was one read, made with the same session.
        (check,) = fake.requests_for(*CHECK)
        assert check["fields"]["_sid"] == "SID-1"
        # The sign-in is still there, nobody is asked to sign in again...
        assert broker.sessions.get("alice", "nas1", touch=False) is not None
        assert broker.sessions.pending("alice", "nas1") is None
        assert broker.logouts == []
        # ...and the next call works with it.
        fake.script[LIST_SHARES] = [dsm_ok({"shares": []})]
        listed = await broker.runtime.call_tool("alice", "list_shares", {"nas_name": "nas1"})
        assert listed.is_error is False

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "check_reply",
        [
            dsm_error(119),
            dsm_error(106),
            dsm_error(105),  # not a "gone", but not a read that worked either
            requests.exceptions.ConnectionError("the connection was lost"),
            307,
        ],
        ids=["gone-119", "gone-106", "refused-105", "network", "redirect"],
    )
    async def test_otherwise_the_sign_in_ends_as_before(
        self, broker, nas, monkeypatch, check_reply
    ):
        _skip_folder_check(monkeypatch)
        broker.sign_in("alice")
        nas({UPLOAD: [dsm_error(119)], CHECK: check_reply})

        result = await _save(broker)

        assert result.is_error is True
        assert result.content[0].text.startswith("AUTHENTICATION_REQUIRED")
        assert broker.sessions.get("alice", "nas1", touch=False) is None

    @pytest.mark.asyncio
    async def test_with_nobody_signed_in_nothing_is_sent(self, broker, nas, monkeypatch):
        _skip_folder_check(monkeypatch)
        fake = nas()

        result = await _save(broker)

        assert result.content[0].text.startswith("AUTHENTICATION_REQUIRED")
        assert fake.sent == []

    @pytest.mark.asyncio
    async def test_a_save_that_works_is_one_request_and_no_check(self, broker, nas, monkeypatch):
        _skip_folder_check(monkeypatch)
        broker.sign_in("alice")
        fake = nas({UPLOAD: [dsm_ok()]})

        result = await _save(broker)

        assert result.is_error is False
        assert fake.count(*UPLOAD) == 1 and fake.count(*CHECK) == 0
