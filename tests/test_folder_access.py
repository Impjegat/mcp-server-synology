"""What a client may do in each of its folders: read only, write, delete.

The rules: the closest folder decides; a folder with less access keeps it whichever way
it is reached (from the folder around it, through a link, through another share); moving
something is not a way around a folder that does not allow deleting; and a policy file
from before access was kept per folder means what it meant.
"""

import sys

import pytest

from broker.errors import AuthorizationDenied
from broker.file_policy import DELETE, WRITE, FolderPolicy
from broker.policy import (
    DEFAULT_TOOLS,
    DELETE_TOOLS,
    WRITE_TOOLS,
    PolicyError,
    parse_policy,
)
from tests.broker_support import Broker, FakeDSM, future_expiry

URL = "https://nas1.example.test:5001"
BOTH = {WRITE, DELETE}
# "/work" may be written to and deleted from, but not what is in "/work/keep"; in
# "/drafts" nothing may be deleted; "/archive" is only for reading.
ACCESS = {"/work": BOTH, "/work/keep": set(), "/drafts": {WRITE}, "/archive": set()}


def policy(access=None):
    access = ACCESS if access is None else access
    return FolderPolicy({"nas1": list(access)}, access={"nas1": access})


class NAS(FakeDSM):
    """Folders where a path's real place is /volume1 + path, but for the links given."""

    def __init__(self, folders, files=(), links=None):
        real = {path: "/volume1" + path for path in [*folders, *files]}
        super().__init__(real_paths={**real, **(links or {})})
        self.files = set(files)

    def __call__(self, api, version, method, use_post=False, deadline=None, **params):
        answer = super().__call__(api, version, method, use_post, **params)
        for entry in answer.get("files", []):
            if entry["path"] in self.files:
                entry["isdir"] = False
        if method == "create":
            return {"folders": [{"path": f"{params['folder_path']}/{params['name']}"}]}
        if method == "start":
            return {"taskid": "t"}
        if method == "status":
            return {"finished": True}
        return answer

    def changes(self):
        return [
            method
            for api, method, _ in self.calls
            if (api.rpartition(".")[2], method)
            in {
                ("Rename", "rename"),
                ("CreateFolder", "create"),
                ("CopyMove", "start"),
                ("Delete", "start"),
            }
        ]


@pytest.fixture
def station():
    from filestation import SynologyFileStation

    fs = SynologyFileStation(URL, "SID", folder_guard=policy().guard("nas1"))
    fs.nas = fs._make_request = NAS(
        ["/work", "/work/keep", "/work/sub", "/drafts", "/archive"],
        [
            "/work/a.txt",
            "/work/keep/k.txt",
            "/drafts/d.txt",
            "/archive/r.txt",
            "/drafts/also.txt",
        ],
        links={
            "/work/to-archive": "/volume1/archive",
            "/drafts/to-work": "/volume1/work/sub",
        },
    )

    def no_upload(*_, **__):
        raise RuntimeError("uploaded")

    fs._upload_url = no_upload
    return fs


class TestWhatEachFolderAllows:
    @pytest.mark.parametrize(
        "path, write, delete",
        [
            ("/work", True, True),
            ("/work/sub/x", True, True),
            ("/work/keep", False, False),
            ("/work/keep/x/y", False, False),
            ("/work/keepsake", True, True),
            ("/drafts/x", True, False),
            ("/archive/x", False, False),
        ],
    )
    def test_the_closest_folder_decides_and_reading_is_always_allowed(self, path, write, delete):
        guard = policy().guard("nas1")
        assert guard.allows(path)
        assert (guard.allows(path, WRITE), guard.allows(path, DELETE)) == (write, delete)

    def test_a_folder_nothing_is_said_about_is_limited_by_the_tools_alone(self):
        guard = FolderPolicy({"nas1": ["/docs"]}).guard("nas1")
        assert guard.allows("/docs/x", DELETE) and not guard.limits(DELETE)

    def test_one_folder_written_two_ways_gets_what_both_allow(self):
        guard = policy({"/docs": BOTH, "/docs/": {WRITE}}).guard("nas1")
        assert guard.allows("/docs/x", WRITE) and not guard.allows("/docs/x", DELETE)

    def test_the_refusal_says_what_is_not_allowed_and_not_where(self):
        with pytest.raises(AuthorizationDenied, match="may not change anything") as error:
            policy().check("nas1", "/archive/private-name", WRITE)
        assert "private-name" not in str(error.value)
        with pytest.raises(AuthorizationDenied, match="may not delete anything"):
            policy().check("nas1", "/drafts/x", DELETE)


class TestFileStation:
    @pytest.mark.parametrize(
        "call",
        [
            # Only for reading.
            lambda fs: fs.create_file("/archive/new.txt", "x"),
            lambda fs: fs.create_file("/archive/r.txt", "x", overwrite=True),
            lambda fs: fs.create_directory("/archive", "new"),
            lambda fs: fs.rename_file("/archive/r.txt", "b.txt"),
            lambda fs: fs.delete("/archive/r.txt"),
            lambda fs: fs.move_file("/archive/r.txt", "/work"),
            lambda fs: fs.move_file("/work/a.txt", "/archive"),
            lambda fs: fs.move_file("/work/a.txt", "/archive/b.txt"),
            # No deleting.
            lambda fs: fs.delete("/drafts/d.txt"),
            # A read-only folder inside one that is not.
            lambda fs: fs.create_file("/work/keep/new.txt", "x"),
            lambda fs: fs.delete("/work/keep/k.txt"),
            lambda fs: fs.delete("/work/keep"),
            lambda fs: fs.rename_file("/work/keep", "other"),
            lambda fs: fs.move_file("/work/keep", "/drafts"),
            lambda fs: fs.move_file("/work/a.txt", "/work/keep"),
            # Through a link to where less is allowed.
            lambda fs: fs.create_file("/work/to-archive/new.txt", "x"),
            lambda fs: fs.delete("/work/to-archive"),
            lambda fs: fs.rename_file("/work/keep/k.txt", "z.txt"),
            # One of the client's folders cannot be renamed out of the policy.
            lambda fs: fs.rename_file("/work", "other"),
        ],
    )
    def test_what_a_folder_does_not_allow_never_reaches_the_nas(self, station, call):
        with pytest.raises(AuthorizationDenied):
            call(station)
        assert station.nas.changes() == []

    def test_what_holds_a_read_only_folder_cannot_be_moved_or_deleted_whole(self):
        from filestation import SynologyFileStation

        access = {"/share": BOTH, "/share/a/b/keep": set()}
        fs = SynologyFileStation(URL, "SID", folder_guard=policy(access).guard("nas1"))
        folders = ["/share", "/share/a", "/share/a/b", "/share/a/b/keep", "/share/c"]
        fs._make_request = nas = NAS(folders)
        for call in (
            lambda: fs.delete("/share/a"),
            lambda: fs.rename_file("/share/a/b", "c"),
            lambda: fs.move_file("/share/a", "/share/c"),
        ):
            with pytest.raises(AuthorizationDenied):
                call()
        assert nas.changes() == []
        # Beside it, and into the folder around it, is fine.
        assert fs.create_directory("/share/a", "new")["success"]
        assert fs.delete("/share/c")["success"]

    @pytest.mark.parametrize(
        "call, done",
        [
            (lambda fs: fs.delete("/work/a.txt"), "start"),
            (lambda fs: fs.create_directory("/drafts", "new"), "create"),
            (lambda fs: fs.rename_file("/drafts/d.txt", "e.txt"), "rename"),
        ],
    )
    def test_what_a_folder_allows_is_done(self, station, call, done):
        assert call(station)["success"]
        assert station.nas.changes() == [done]

    def test_a_file_is_saved_where_writing_is_allowed(self, station):
        with pytest.raises(RuntimeError, match="uploaded"):
            station.create_file("/drafts/new.txt", "x")

    def test_reading_works_everywhere(self, station):
        for path in ("/archive/r.txt", "/work/keep/k.txt", "/drafts/d.txt"):
            assert station.get_file_info(path)["path"] == path


class TestMovingIsNoWayAroundDeleting:
    def test_to_where_it_could_be_deleted_takes_the_right_to_delete(self, station):
        with pytest.raises(AuthorizationDenied, match="may not delete"):
            station.move_file("/drafts/d.txt", "/work")
        # Nor through a link: one may not lead out of the folder it is in at all.
        with pytest.raises(AuthorizationDenied):
            station.move_file("/drafts/d.txt", "/drafts/to-work")
        assert station.nas.changes() == []

    @pytest.mark.parametrize(
        "source, folder", [("/work/a.txt", "/drafts"), ("/drafts/d.txt", "/drafts/sub")]
    )
    def test_any_other_move_between_folders_that_can_be_written_to_starts(
        self, station, source, folder
    ):
        station.nas.real_paths["/drafts/sub"] = "/volume1/drafts/sub"
        station._moved = lambda *a: {"success": True}
        assert station.move_file(source, folder)["success"]
        assert station.nas.changes() == ["start"]


class TestRealPlaces:
    def judge(self, access, real, need, lookup, whole=False):
        reals = {path: lookup.get(path) for path in access}
        guard = policy(access).guard("nas1")
        guard.verify_real(
            guard.check("/work/x"),
            real,
            reals.get,
            lambda path: (path in lookup, lookup.get(path)),
            need=need,
            whole=whole,
        )

    def test_a_second_share_over_a_read_only_place_does_not_open_it(self):
        access = {"/work": BOTH, "/safe": set()}
        lookup = {"/work": "/volume1/all", "/safe": "/volume1/all/safe"}
        self.judge(access, "/volume1/all/x", WRITE, lookup)
        for real in ("/volume1/all/safe/x", "/volume1/all/Safe"):
            with pytest.raises(AuthorizationDenied):
                self.judge(access, real, WRITE, lookup)
        with pytest.raises(AuthorizationDenied):
            self.judge(access, "/volume1/all", DELETE, lookup, whole=True)

    def test_two_folders_at_one_place_get_what_both_allow(self):
        lookup = {"/work": "/volume1/all", "/safe": "/volume1/all"}
        with pytest.raises(AuthorizationDenied):
            self.judge({"/work": BOTH, "/safe": set()}, "/volume1/all/x", WRITE, lookup)

    def test_a_read_only_folder_that_cannot_be_located_refuses_every_change(self):
        access = {"/work": BOTH, "/safe": set()}
        with pytest.raises(AuthorizationDenied):
            self.judge(access, "/volume1/work/x", WRITE, {"/work": "/volume1/work", "/safe": None})
        # One that does not exist protects nothing.
        self.judge(access, "/volume1/work/x", WRITE, {"/work": "/volume1/work"})

    def test_nothing_more_is_asked_when_every_folder_allows_it(self, station):
        def never(path):
            raise AssertionError(path)

        guard = policy({"/work": BOTH, "/drafts": BOTH}).guard("nas1")
        guard.verify_real(
            "/work/x", "/volume1/work/x", {"/work": "/volume1/work"}.get, never, (), need=DELETE
        )


class TestDownloads:
    def test_a_download_needs_a_folder_that_can_be_written_to(self, monkeypatch):
        from downloadstation import SynologyDownloadStation

        ds = SynologyDownloadStation(URL, "SID", folder_guard=policy().guard("nas1"))
        monkeypatch.setattr(ds, "_check_destination_exists", lambda d: pytest.fail("asked"))
        with pytest.raises(AuthorizationDenied, match="may not change"):
            ds.create_task("https://example.com/file.iso", destination="archive")


KNOWN = {*DEFAULT_TOOLS, *WRITE_TOOLS, *DELETE_TOOLS, "ds_create_task"}


def parse(**fields):
    client = {"token_sha256": "a" * 64, "expires": future_expiry(), "nas": ["nas1", "nas2"]}
    document = {"clients": {"alice": {**client, **fields}}}
    return parse_policy(document, known_nas=["nas1", "nas2"], known_tools=KNOWN)


class TestPolicyFile:
    def test_each_folder_says_what_is_allowed_in_it(self):
        made = parse(
            folders={
                "nas1": [
                    {"path": "/work", "write": True, "delete": True},
                    {"path": "/drafts", "write": True},
                    {"path": "/archive"},
                ]
            }
        )
        alice = made.clients["alice"]
        assert alice.folders == {"nas1": ("/work", "/drafts", "/archive")}
        # The tools follow, and only on the NAS where a folder allows them.
        assert alice.tools_on("nas1") == DEFAULT_TOOLS | WRITE_TOOLS | DELETE_TOOLS
        assert alice.tools_on("nas2") == DEFAULT_TOOLS
        guard = made.folder_policy_for(alice).guard("nas1")
        assert guard.allows("/work/x", DELETE)
        assert guard.allows("/drafts/x", WRITE) and not guard.allows("/drafts/x", DELETE)
        assert not guard.allows("/archive/x", WRITE)

    def test_a_file_from_before_means_what_it_meant(self):
        tools = sorted(DEFAULT_TOOLS | WRITE_TOOLS)
        made = parse(tools=tools, folders={"nas1": ["/docs", "/photos"]})
        alice = made.clients["alice"]
        guard = made.folder_policy_for(alice).guard("nas1")
        assert alice.tools == set(tools) and not guard.limits(WRITE)

    def test_one_folders_access_does_not_spread_to_a_plain_one_beside_it(self):
        made = parse(folders={"nas1": ["/docs", {"path": "/work", "write": True, "delete": True}]})
        guard = made.folder_policy_for(made.clients["alice"]).guard("nas1")
        assert guard.allows("/work/x", DELETE) and not guard.allows("/docs/x", WRITE)

    @pytest.mark.parametrize(
        "listed",
        [
            "/docs",
            [5],
            [{}],
            [{"path": ""}],
            [{"path": "docs"}],
            [{"path": "/"}],
            [{"path": "/docs/.."}],
            [{"path": "/docs", "write": "yes"}],
            [{"path": "/docs", "delete": 1, "write": True}],
            [{"path": "/docs", "delete": True}],
            [{"path": "/docs", "read": True}],
        ],
    )
    def test_mistakes_are_refused(self, listed):
        with pytest.raises(PolicyError):
            parse(folders={"nas1": listed})


class TestThroughTheBroker:
    @pytest.mark.asyncio
    async def test_a_client_is_offered_the_tools_and_held_to_the_folder(self, monkeypatch):
        folders = [{"path": "/work", "write": True, "delete": False}, {"path": "/archive"}]
        clients = {
            "alice": {"nas": ["nas1"], "folders": {"nas1": folders}},
            "bob": {"nas": ["nas1"], "folders": {"nas1": [{"path": "/work"}]}},
        }
        broker = Broker(monkeypatch, clients, restricted_mode=False)
        offered = {t.name for t in await broker.runtime.list_tools("alice")}
        assert WRITE_TOOLS <= offered and not DELETE_TOOLS & offered
        assert not WRITE_TOOLS & {t.name for t in await broker.runtime.list_tools("bob")}

        broker.sign_in("alice", "nas1")
        nas = NAS(["/work", "/archive"])
        station = sys.modules["mcp_server"].SynologyFileStation
        monkeypatch.setattr(station, "_make_request", lambda self, *a, **k: nas(*a, **k))

        async def make(folder):
            arguments = {"folder_path": folder, "name": "new", "nas_name": "nas1"}
            return await broker.runtime.call_tool("alice", "create_directory", arguments)

        done, refused = await make("/work"), await make("/archive")
        assert not done.is_error, done.content[0].text
        assert refused.is_error and "may not change anything" in refused.content[0].text
        assert nas.changes() == ["create"]
