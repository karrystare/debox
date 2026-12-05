"""SFTP, FTP, SMB, S3, Azure Blob, GCS and WebHDFS."""

from __future__ import annotations

import ftplib
import stat as stat_module
import types
from contextlib import contextmanager

import pytest

from tool_harness import FakeRequests, FakeResponse, isolate, load_script, run_json

SECRET = "s3cret#pw x"


def items(data, section):
    return {i["name"]: i["value"] for i in data[section]}


def steps(data):
    return {s["name"]: s["detail"] for s in data["steps"]}


def rule_case(module, env, driver, code, exit_code, monkeypatch, tmp_path):
    isolate(monkeypatch, module, tmp_path)
    got, data = run_json(module, env, driver)
    assert (data["error"]["code"], got) == (code, exit_code), data
    assert SECRET not in str(data)


# -- SFTP ------------------------------------------------------------------------------

sftp = load_script("sftp")
SFTP_ENV = {
    "SFTP_HOST": "files.example",
    "SFTP_USER": "kit",
    "SFTP_PASSWORD": SECRET,
    "SFTP_HOST_KEY_POLICY": "accept-new",
}


class Key:
    def __init__(self, blob=b"server-key"):
        self.blob = blob

    def get_name(self):
        return "ssh-ed25519"

    def asbytes(self):
        return self.blob


class BadAuthenticationType(Exception):
    def __init__(self, allowed):
        super().__init__("Bad authentication type")
        self.allowed_types = allowed


def sftp_driver(allowed=("password", "publickey"), known=None, error=None, listing=None):
    calls = []

    class Transport:
        remote_version = "SSH-2.0-OpenSSH_9.6"
        remote_cipher = "aes256-gcm@openssh.com"
        remote_mac = "hmac-sha2-256"

        def __init__(self, sock):
            calls.append("transport")

        def start_client(self, timeout):
            pass

        def get_remote_server_key(self):
            return Key()

        def auth_none(self, user):
            raise BadAuthenticationType(list(allowed))

        def auth_password(self, user, password):
            if error:
                raise error
            calls.append(("password", user, password))

        def auth_publickey(self, user, pkey):
            calls.append(("publickey", user, pkey))
            return []

        def auth_interactive(self, user, handler):
            calls.append(("interactive", handler("", "", ["Password: "])))

        def close(self):
            calls.append("close")

    class HostKeys:
        def load(self, path):
            calls.append(("load", path))

        def lookup(self, name):
            calls.append(("lookup", name))
            return known

    attrs = types.SimpleNamespace(st_mode=stat_module.S_IFDIR | 0o755, st_uid=1, st_gid=1)

    class Sftp:
        def get_channel(self):
            return types.SimpleNamespace(settimeout=lambda t: None)

        def normalize(self, path):
            return "/home/kit" if path == "." else f"/home/kit/{path}"

        def listdir_attr(self, path):
            calls.append(("listdir", path))
            return (
                listing
                if listing is not None
                else [
                    types.SimpleNamespace(filename="in", st_mode=stat_module.S_IFDIR),
                    types.SimpleNamespace(filename="a.csv", st_mode=stat_module.S_IFREG),
                ]
            )

        def stat(self, path):
            return attrs

        @contextmanager
        def open(self, name, mode):
            calls.append(("open", name))
            yield types.SimpleNamespace(write=lambda data: None)

        def remove(self, name):
            calls.append(("remove", name))

        def close(self):
            pass

    return types.SimpleNamespace(
        __version__="3.4",
        Transport=Transport,
        HostKeys=HostKeys,
        BadAuthenticationType=BadAuthenticationType,
        SSHException=RuntimeError,
        PKey=types.SimpleNamespace(from_path=lambda path, passphrase: ("pkey", path, passphrase)),
        SFTPClient=types.SimpleNamespace(from_transport=lambda t: Sftp()),
        calls=calls,
    )


def test_sftp_ok_all_with_write_test(monkeypatch, tmp_path):
    isolate(monkeypatch, sftp, tmp_path)
    driver = sftp_driver()
    env = SFTP_ENV | {"SFTP_PATH": "upload", "SFTP_WRITE_TEST": "1"}
    code, data = run_json(sftp, env, driver, "--all")
    assert code == 0, data
    assert ("password", "kit", SECRET) in driver.calls and "close" in driver.calls
    assert steps(data)["list"] == "upload: 2 entries"
    assert steps(data)["write test"].startswith("wrote and deleted ")
    assert items(data, "permissions")["entries"] == ["a.csv", "in/"]
    assert any(
        c[0] == "remove" and c[1].startswith("upload/.debox-kit-")
        for c in driver.calls
        if isinstance(c, tuple)
    )
    assert any("not in known_hosts" in w for w in data["warnings"])
    assert items(data, "info")["home"] == "/home/kit"


def test_sftp_strict_unknown_key_fails(monkeypatch, tmp_path):
    isolate(monkeypatch, sftp, tmp_path)
    env = SFTP_ENV | {"SFTP_HOST_KEY_POLICY": "strict", "SFTP_KNOWN_HOSTS": str(tmp_path / "kh")}
    code, data = run_json(sftp, env, sftp_driver())
    assert (code, data["error"]["code"]) == (2, "UNKNOWN_HOST_KEY")


def test_sftp_known_hosts_match_and_change(monkeypatch, tmp_path):
    isolate(monkeypatch, sftp, tmp_path)
    kh = tmp_path / "kh"
    kh.write_text("x")
    env = SFTP_ENV | {
        "SFTP_HOST_KEY_POLICY": "strict",
        "SFTP_KNOWN_HOSTS": str(kh),
        "SFTP_PORT": "2222",
    }
    driver = sftp_driver(known={"ssh-ed25519": Key()})
    code, data = run_json(sftp, env, driver)
    assert code == 0 and "matches known_hosts" in steps(data)["host key"]
    assert ("lookup", "[files.example]:2222") in driver.calls
    code, data = run_json(sftp, env, sftp_driver(known={"ssh-ed25519": Key(b"other")}))
    assert (code, data["error"]["code"]) == (2, "HOST_KEY_CHANGED")


def test_sftp_fingerprint(monkeypatch, tmp_path):
    isolate(monkeypatch, sftp, tmp_path)
    good = sftp.fingerprint_of(Key())
    code, data = run_json(sftp, SFTP_ENV | {"SFTP_FINGERPRINT": good}, sftp_driver())
    assert code == 0 and "matches SFTP_FINGERPRINT" in steps(data)["host key"]
    code, data = run_json(sftp, SFTP_ENV | {"SFTP_FINGERPRINT": "SHA256:nope"}, sftp_driver())
    assert (code, data["error"]["code"]) == (2, "HOST_KEY_MISMATCH")


def test_sftp_key_file_and_interactive(monkeypatch, tmp_path):
    isolate(monkeypatch, sftp, tmp_path)
    key = tmp_path / "id"
    key.write_text("k")
    env = SFTP_ENV | {"SFTP_PASSWORD": "", "SFTP_KEY": str(key), "SFTP_KEY_PASSPHRASE": "pp"}
    driver = sftp_driver()
    code, data = run_json(sftp, env, driver)
    assert code == 0 and ("publickey", "kit", ("pkey", str(key), b"pp")) in driver.calls
    driver = sftp_driver(allowed=("keyboard-interactive",))
    code, data = run_json(sftp, SFTP_ENV, driver)
    assert code == 0 and ("interactive", [SECRET]) in driver.calls
    code, data = run_json(sftp, SFTP_ENV, sftp_driver(allowed=("publickey",)))
    assert (code, data["error"]["code"]) == (3, "AUTH_METHOD")


@pytest.mark.parametrize(
    ("error", "code", "exit_code"),
    [
        (RuntimeError("AuthenticationException: Authentication failed."), "AUTH_FAILED", 3),
        (RuntimeError("SSHException: Error reading SSH protocol banner"), "NOT_SSH", 2),
    ],
)
def test_sftp_rules(error, code, exit_code, monkeypatch, tmp_path):
    rule_case(sftp, SFTP_ENV, sftp_driver(error=error), code, exit_code, monkeypatch, tmp_path)


def test_sftp_needs_a_secret(monkeypatch, tmp_path):
    isolate(monkeypatch, sftp, tmp_path)
    code, data = run_json(sftp, {"SFTP_HOST": "h", "SFTP_USER": "u"}, sftp_driver())
    assert (code, data["error"]["code"]) == (2, "MISSING_SETTING")


# -- FTP -------------------------------------------------------------------------------

ftp = load_script("ftp")
FTP_ENV = {"FTP_HOST": "ftp.example", "FTP_USER": "kit", "FTP_PASSWORD": SECRET}


def ftp_driver(login_error=None, mlsd=True, cwd_error=None):
    calls = []

    class Client:
        def __init__(self, context=None, timeout=None):
            calls.append((type(self).__name__, context is not None))

        def connect(self, host, port):
            calls.append(("connect", host, port))

        def auth(self):
            calls.append("auth")

        def login(self, user, password):
            if login_error:
                raise login_error
            calls.append(("login", user, password))

        def prot_p(self):
            calls.append("prot_p")

        def set_pasv(self, value):
            calls.append(("pasv", value))

        def cwd(self, path):
            if cwd_error:
                raise cwd_error
            calls.append(("cwd", path))

        def pwd(self):
            return "/data"

        def mlsd(self):
            if not mlsd:
                raise ftplib.error_perm("500 Unknown command MLSD")
            return [(".", {"type": "cdir"}), ("in", {"type": "dir"}), ("a.csv", {"type": "file"})]

        def nlst(self):
            return [".", "a.csv", "in"]

        def getwelcome(self):
            return "220 Welcome"

        def sendcmd(self, cmd):
            return {"SYST": "215 UNIX Type: L8", "FEAT": "211-Features:\n MLSD\n UTF8\n211 End"}[
                cmd
            ]

        def storbinary(self, cmd, data):
            calls.append(("stor", cmd))

        def delete(self, name):
            calls.append(("delete", name))

        def close(self):
            calls.append("close")

    class FTP(Client):
        pass

    class ReusingFTPTLS(Client):
        pass

    class ImplicitFTPTLS(Client):
        pass

    return types.SimpleNamespace(
        FTP=FTP, ReusingFTPTLS=ReusingFTPTLS, ImplicitFTPTLS=ImplicitFTPTLS, calls=calls
    )


def test_ftp_explicit_tls_default(monkeypatch, tmp_path):
    isolate(monkeypatch, ftp, tmp_path)
    driver = ftp_driver()
    env = FTP_ENV | {"FTP_PATH": "data", "FTP_WRITE_TEST": "1"}
    code, data = run_json(ftp, env, driver, "--all")
    assert code == 0, data
    assert driver.calls[0] == ("ReusingFTPTLS", True)
    assert ("connect", "ftp.example", 21) in driver.calls
    assert driver.calls.index("auth") < driver.calls.index(("login", "kit", SECRET))
    assert "prot_p" in driver.calls and ("pasv", True) in driver.calls
    assert items(data, "permissions")["entries"] == ["a.csv", "in/"]
    assert items(data, "info")["features"] == ["MLSD", "UTF8"]
    assert any(c[0] == "delete" for c in driver.calls if isinstance(c, tuple))


def test_ftp_implicit_and_plain(monkeypatch, tmp_path):
    isolate(monkeypatch, ftp, tmp_path)
    driver = ftp_driver()
    code, data = run_json(ftp, FTP_ENV | {"FTP_TLS": "implicit"}, driver)
    assert code == 0 and driver.calls[0] == ("ImplicitFTPTLS", True)
    assert ("connect", "ftp.example", 990) in driver.calls and "auth" not in driver.calls
    driver = ftp_driver(mlsd=False)
    plain = FTP_ENV | {"FTP_TLS": "none", "FTP_PASSIVE": "0"}
    code, data = run_json(ftp, plain, ftp_driver(mlsd=False), "--perms")
    assert code == 2 and data["error"]["code"] == "PLAIN_PASSWORD"
    code, data = run_json(ftp, plain | {"FTP_ALLOW_PLAIN": "1"}, driver, "--perms")
    assert code == 0 and driver.calls[0] == ("FTP", False) and ("pasv", False) in driver.calls
    assert items(data, "permissions")["entries"] == ["a.csv", "in"]
    assert any("unencrypted" in w for w in data["warnings"])


@pytest.mark.parametrize(
    ("kw", "code", "exit_code"),
    [
        ({"login_error": ftplib.error_perm("530 Login incorrect.")}, "AUTH_FAILED", 3),
        (
            {"login_error": ftplib.error_perm("530 Non-anonymous sessions must use encryption.")},
            "TLS_REQUIRED",
            2,
        ),
        ({"cwd_error": ftplib.error_perm("550 Failed to change directory.")}, "NO_PATH", 2),
        (
            {"cwd_error": ftplib.error_temp("425 Can't open data connection.")},
            "DATA_CONNECTION_FAILED",
            1,
        ),
    ],
)
def test_ftp_rules(kw, code, exit_code, monkeypatch, tmp_path):
    env = FTP_ENV | {"FTP_PATH": "x"}
    rule_case(ftp, env, ftp_driver(**kw), code, exit_code, monkeypatch, tmp_path)


# -- SMB -------------------------------------------------------------------------------

smb = load_script("smb")
SMB_ENV = {
    "SMB_HOST": "fs01",
    "SMB_SHARE": "Public",
    "SMB_USER": r"CORP\kit",
    "SMB_PASSWORD": SECRET,
}


def smb_driver(error=None):
    calls = []

    class Entry:
        def __init__(self, name, folder):
            self.name, self.folder = name, folder

        def is_dir(self):
            return self.folder

    def register_session(host, **kw):
        calls.append(("session", host, kw))
        if error:
            raise error
        return types.SimpleNamespace(
            connection=types.SimpleNamespace(dialect=0x0311, server_name="fs01"),
            signing_required=True,
            encrypt_data=False,
        )

    def scandir(path, port):
        calls.append(("scandir", path, port))
        return [Entry("Reports", True), Entry("a.txt", False)]

    @contextmanager
    def open_file(path, mode, port):
        calls.append(("open", path))
        yield types.SimpleNamespace(write=lambda data: None)

    return types.SimpleNamespace(
        __version__="1.13",
        register_session=register_session,
        scandir=scandir,
        open_file=open_file,
        remove=lambda path, port: calls.append(("remove", path)),
        delete_session=lambda host, port: calls.append(("delete_session", host)),
        calls=calls,
    )


def test_smb_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, smb, tmp_path)
    driver = smb_driver()
    env = SMB_ENV | {"SMB_PATH": "Team/2026", "SMB_WRITE_TEST": "1", "SMB_ENCRYPT": "1"}
    code, data = run_json(smb, env, driver, "--all")
    assert code == 0, data
    kw = driver.calls[0][2]
    assert kw["username"] == r"CORP\kit" and kw["password"] == SECRET and kw["encrypt"] is True
    assert ("scandir", r"\\fs01\Public\Team\2026", 445) in driver.calls
    assert items(data, "info")["dialect"] == "SMB 3.1.1"
    assert items(data, "permissions")["entries"] == ["Reports\\", "a.txt"]
    assert ("delete_session", "fs01") in driver.calls
    assert any(c[0] == "remove" for c in driver.calls)


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"SMB_HOST": "h", "SMB_SHARE": r"\\h\share\x", "SMB_USER": "u"}, "BAD_SETTING"),
        ({"SMB_HOST": "h", "SMB_SHARE": "s"}, "MISSING_SETTING"),
    ],
)
def test_smb_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, smb, tmp_path)
    got, data = run_json(smb, env, smb_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ("LogonFailure: STATUS_LOGON_FAILURE: 0xc000006d", "AUTH_FAILED", 3),
        ("STATUS_ACCOUNT_LOCKED_OUT", "ACCOUNT_LOCKED", 3),
        ("STATUS_PASSWORD_EXPIRED", "PASSWORD_EXPIRED", 3),
        ("BadNetworkName: STATUS_BAD_NETWORK_NAME", "NO_SHARE", 2),
        ("SMBOSError: [NtStatus 0xc0000022] STATUS_ACCESS_DENIED", "ACCESS_DENIED", 3),
    ],
)
def test_smb_rules(text, code, exit_code, monkeypatch, tmp_path):
    rule_case(smb, SMB_ENV, smb_driver(RuntimeError(text)), code, exit_code, monkeypatch, tmp_path)


# -- S3 --------------------------------------------------------------------------------

s3 = load_script("s3")
S3_ENV = {"S3_BUCKET": "data", "S3_ACCESS_KEY_ID": "AKIA1", "S3_SECRET_ACCESS_KEY": SECRET}


def s3_driver(head_error=None, list_error=None):
    calls = []

    class Client:
        def __init__(self, name, kw):
            calls.append(("client", name, kw))

        def head_bucket(self, Bucket):  # noqa: N803 - boto3 names
            calls.append(("head", Bucket))
            if head_error:
                raise head_error

        def list_objects_v2(self, **kw):
            calls.append(("list", kw))
            if list_error:
                raise list_error
            return {"CommonPrefixes": [{"Prefix": "in/"}], "Contents": [{"Key": "a.csv"}]}

        def list_buckets(self):
            return {"Buckets": [{"Name": "data"}, {"Name": "logs"}]}

        def get_bucket_location(self, Bucket):  # noqa: N803
            return {"LocationConstraint": None}

        def get_bucket_versioning(self, Bucket):  # noqa: N803
            return {"Status": "Enabled"}

        def get_caller_identity(self):
            return {"Arn": "arn:aws:iam::1:user/kit"}

        def put_object(self, **kw):
            calls.append(("put", kw["Key"]))

        def delete_object(self, **kw):
            calls.append(("delete", kw["Key"]))

        def close(self):
            pass

    class Session:
        def __init__(self, **kw):
            calls.append(("session", kw))

        def client(self, name, **kw):
            return Client(name, kw)

    config = types.SimpleNamespace(Config=lambda **kw: ("config", kw["s3"]["addressing_style"]))
    return types.SimpleNamespace(__version__="1.34", Session=Session, config=config, calls=calls)


def test_s3_bucket_ok_all_with_write(monkeypatch, tmp_path):
    isolate(monkeypatch, s3, tmp_path)
    driver = s3_driver()
    env = S3_ENV | {"S3_PREFIX": "exports/", "S3_WRITE_TEST": "1", "S3_REGION": "eu-west-1"}
    code, data = run_json(s3, env, driver, "--all")
    assert code == 0, data
    assert steps(data)["network"] == "s3.eu-west-1.amazonaws.com:443 reachable"
    assert steps(data)["list"] == "data/exports/: 1 folders, 1 objects"
    info, perms = items(data, "info"), items(data, "permissions")
    assert info["bucket_region"] == "us-east-1" and info["identity"] == "arn:aws:iam::1:user/kit"
    assert perms["entries"] == ["in/", "a.csv"] and perms["visible_buckets"] == ["data", "logs"]
    puts = [c[1] for c in driver.calls if c[0] == "put"]
    assert puts and puts[0].startswith("exports/.debox-kit-")
    assert ("delete", puts[0]) in driver.calls


def test_s3_endpoint_lists_buckets_path_style(monkeypatch, tmp_path):
    isolate(monkeypatch, s3, tmp_path)
    driver = s3_driver()
    env = {
        "S3_ENDPOINT": "http://minio:9000",
        "S3_ACCESS_KEY_ID": "a",
        "S3_SECRET_ACCESS_KEY": SECRET,
    }
    code, data = run_json(s3, env, driver, "--perms")
    assert code == 0 and steps(data)["list buckets"] == "2 visible"
    client_kw = next(c[2] for c in driver.calls if c[0] == "client")
    assert client_kw["endpoint_url"] == "http://minio:9000" and client_kw["config"] == (
        "config",
        "path",
    )


def test_s3_bare_403_asks_again_for_the_reason(monkeypatch, tmp_path):
    isolate(monkeypatch, s3, tmp_path)
    driver = s3_driver(
        head_error=RuntimeError("An error occurred (403) when calling the HeadBucket operation"),
        list_error=RuntimeError("An error occurred (SignatureDoesNotMatch) when calling ..."),
    )
    code, data = run_json(s3, S3_ENV, driver)
    assert (code, data["error"]["code"]) == (3, "BAD_SECRET")


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"S3_BUCKET": "data/x"}, "BAD_SETTING"),
        ({"S3_ACCESS_KEY_ID": "a"}, "MISSING_SETTING"),
        ({"S3_WRITE_TEST": "1"}, "MISSING_SETTING"),
        ({"S3_ENDPOINT": "minio:9000"}, "BAD_SETTING"),
    ],
)
def test_s3_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, s3, tmp_path)
    got, data = run_json(s3, env, s3_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ("An error occurred (InvalidAccessKeyId) when calling", "AUTH_FAILED", 3),
        (
            "An error occurred (404) when calling the HeadBucket operation: Not Found",
            "NO_BUCKET",
            2,
        ),
        ("An error occurred (PermanentRedirect) when calling", "WRONG_REGION", 2),
        ("EndpointConnectionError: Could not connect to the endpoint URL", "CANNOT_CONNECT", 1),
    ],
)
def test_s3_rules(text, code, exit_code, monkeypatch, tmp_path):
    driver = s3_driver(head_error=RuntimeError(text))
    rule_case(s3, S3_ENV, driver, code, exit_code, monkeypatch, tmp_path)


# -- Azure Blob ------------------------------------------------------------------------

azb = load_script("azureblob")
AZ_URL = "https://acct.blob.core.windows.net"


def azb_driver(error=None):
    calls = []

    class Container:
        def get_container_properties(self):
            if error:
                raise error
            return types.SimpleNamespace(
                public_access=None, lease=types.SimpleNamespace(state="available")
            )

        def walk_blobs(self, name_starts_with, delimiter):
            calls.append(("walk", name_starts_with))
            return [types.SimpleNamespace(name="in/"), types.SimpleNamespace(name="a.csv")]

    class Blob:
        def __init__(self, container, name):
            self.name = name

        def upload_blob(self, data, overwrite):
            calls.append(("upload", self.name))

        def delete_blob(self):
            calls.append(("delete", self.name))

    class Service:
        def __init__(self, url, credential=None, **kw):
            calls.append(("service", url, credential))

        @classmethod
        def from_connection_string(cls, conn, **kw):
            calls.append(("conn", conn))
            return cls("conn")

        def get_container_client(self, name):
            return Container()

        def get_blob_client(self, container, name):
            return Blob(container, name)

        def list_containers(self, results_per_page):
            if error:
                raise error
            return [types.SimpleNamespace(name="data")]

        def get_account_information(self):
            return {"account_kind": "StorageV2", "sku_name": "Standard_LRS", "is_hns_enabled": True}

        def close(self):
            calls.append(("close",))

    identity = types.SimpleNamespace(
        ClientSecretCredential=lambda t, c, s: ("sp", t, c),
        DefaultAzureCredential=lambda **kw: ("default",),
    )
    return types.SimpleNamespace(
        __version__="12.19", BlobServiceClient=Service, identity=lambda: identity, calls=calls
    )


def test_azureblob_key_container_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, azb, tmp_path)
    driver = azb_driver()
    env = {
        "AZBLOB_ACCOUNT_URL": AZ_URL,
        "AZBLOB_KEY": SECRET,
        "AZBLOB_CONTAINER": "data",
        "AZBLOB_PREFIX": "in/",
        "AZBLOB_WRITE_TEST": "1",
    }
    code, data = run_json(azb, env, driver, "--all")
    assert code == 0, data
    assert driver.calls[0] == ("service", AZ_URL, {"account_name": "acct", "account_key": SECRET})
    assert ("walk", "in/") in driver.calls
    assert items(data, "info")["account_info"] == "StorageV2 Standard_LRS (Data Lake Gen2)"
    assert items(data, "permissions")["entries"] == ["in/", "a.csv"]
    assert any(c[0] == "delete" for c in driver.calls)


def test_azureblob_connection_string_and_sas(monkeypatch, tmp_path):
    isolate(monkeypatch, azb, tmp_path)
    driver = azb_driver()
    conn = (
        f"DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={SECRET};"
        "EndpointSuffix=core.windows.net"
    )
    code, data = run_json(azb, {"AZBLOB_CONNECTION_STRING": conn}, driver, "--perms")
    assert code == 0 and driver.calls[0] == ("conn", conn)
    assert steps(data)["settings"] == f"connection-string @ {AZ_URL}"
    assert items(data, "permissions")["visible_containers"] == ["data"]
    driver = azb_driver()
    code, _ = run_json(azb, {"AZBLOB_ACCOUNT_URL": AZ_URL, "AZBLOB_SAS": "?sv=1&sig=x"}, driver)
    assert code == 0 and driver.calls[0][2] == "sv=1&sig=x"


def test_azureblob_entra(monkeypatch, tmp_path):
    isolate(monkeypatch, azb, tmp_path)
    driver = azb_driver()
    env = {
        "AZBLOB_ACCOUNT_URL": AZ_URL,
        "AZBLOB_TENANT_ID": "t",
        "AZBLOB_CLIENT_ID": "c",
        "AZBLOB_CLIENT_SECRET": SECRET,
    }
    code, _ = run_json(azb, env, driver)
    assert code == 0 and driver.calls[0][2] == ("sp", "t", "c")


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"AZBLOB_ACCOUNT_URL": "acct.blob.core.windows.net"}, "BAD_SETTING"),
        ({"AZBLOB_ACCOUNT_URL": AZ_URL + "?sv=1"}, "BAD_SETTING"),
        ({"AZBLOB_ACCOUNT_URL": AZ_URL, "AZBLOB_WRITE_TEST": "1"}, "MISSING_SETTING"),
        ({"AZBLOB_CONNECTION_STRING": "junk"}, "BAD_SETTING"),
    ],
)
def test_azureblob_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, azb, tmp_path)
    got, data = run_json(azb, env, azb_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        (
            "Server failed to authenticate the request. ErrorCode:AuthenticationFailed",
            "AUTH_FAILED",
            3,
        ),
        ("ErrorCode:AuthorizationPermissionMismatch", "ACCESS_DENIED", 3),
        ("ErrorCode:ContainerNotFound", "NO_CONTAINER", 2),
        (
            "ClientAuthenticationError: AADSTS7000215: Invalid client secret",
            "ENTRA_LOGIN_FAILED",
            3,
        ),
    ],
)
def test_azureblob_rules(text, code, exit_code, monkeypatch, tmp_path):
    env = {"AZBLOB_ACCOUNT_URL": AZ_URL, "AZBLOB_KEY": SECRET, "AZBLOB_CONTAINER": "data"}
    rule_case(azb, env, azb_driver(RuntimeError(text)), code, exit_code, monkeypatch, tmp_path)


# -- GCS -------------------------------------------------------------------------------

gcs = load_script("gcs")


class Blobs(list):
    prefixes = {"in/"}


def gcs_driver(error=None):
    calls = []

    class Bucket:
        location, storage_class, requester_pays = "EU", "STANDARD", False

        def __init__(self, name):
            self.name = name

        def reload(self, timeout):
            pass

        def test_iam_permissions(self, permissions, timeout):
            return ["storage.objects.list", "storage.objects.get"]

        def blob(self, name):
            return types.SimpleNamespace(
                upload_from_string=lambda data, timeout: calls.append(("upload", name)),
                delete=lambda timeout: calls.append(("delete", name)),
            )

    class Client:
        def __init__(self, project=None, credentials=None, client_options=None):
            calls.append(("client", project, credentials, client_options))

        def bucket(self, name):
            return Bucket(name)

        def list_blobs(self, name, **kw):
            calls.append(("list", name, kw["prefix"]))
            if error:
                raise error
            return Blobs([types.SimpleNamespace(name="a.csv")])

        def list_buckets(self, max_results, timeout):
            return [types.SimpleNamespace(name="data")]

        def close(self):
            pass

    sa = types.SimpleNamespace(
        Credentials=types.SimpleNamespace(from_service_account_file=lambda path: ("sa", path))
    )
    return types.SimpleNamespace(
        __version__="2.14",
        storage=types.SimpleNamespace(Client=Client),
        service_account=sa,
        auth=types.SimpleNamespace(
            default=lambda: (types.SimpleNamespace(service_account_email="vm@p"), "p")
        ),
        credentials=types.SimpleNamespace(AnonymousCredentials=lambda: "anon"),
        calls=calls,
    )


def key_file(tmp_path):
    path = tmp_path / "key.json"
    path.write_text('{"type": "service_account", "project_id": "p1", "client_email": "kit@p1.iam"}')
    return str(path)


def test_gcs_bucket_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, gcs, tmp_path)
    driver = gcs_driver()
    env = {
        "GCS_BUCKET": "gs://data",
        "GCS_PREFIX": "in/",
        "GCS_KEY_FILE": key_file(tmp_path),
        "GCS_WRITE_TEST": "1",
    }
    code, data = run_json(gcs, env, driver, "--all")
    assert code == 0, data
    assert driver.calls[0][1:3] == ("p1", ("sa", env["GCS_KEY_FILE"]))
    assert steps(data)["list"] == "gs://data/in/: 2 entries"
    info, perms = items(data, "info"), items(data, "permissions")
    assert info["identity"] == "kit@p1.iam" and info["bucket"] == "EU STANDARD"
    assert perms["entries"] == ["in/", "a.csv"]
    assert perms["object_permissions"] == ["storage.objects.list", "storage.objects.get"]
    assert any(c[0] == "delete" for c in driver.calls)


def test_gcs_adc_lists_buckets(monkeypatch, tmp_path):
    isolate(monkeypatch, gcs, tmp_path)
    code, data = run_json(gcs, {"GCS_PROJECT": "p"}, gcs_driver(), "--perms")
    assert code == 0 and items(data, "permissions")["visible_buckets"] == ["data"]
    assert "vm@p" in steps(data)["login"]


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({}, "MISSING_SETTING"),
        ({"GCS_BUCKET": "data/x"}, "BAD_SETTING"),
        ({"GCS_BUCKET": "b", "GCS_KEY_FILE": "{bad}"}, "BAD_KEY_FILE"),
    ],
)
def test_gcs_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, gcs, tmp_path)
    bad = tmp_path / "bad.json"
    bad.write_text('{"type": "authorized_user"}')
    env = {k: v.replace("{bad}", str(bad)) for k, v in env.items()}
    got, data = run_json(gcs, env, gcs_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ("403 GET ...: kit@p1.iam does not have storage.objects.list access", "ACCESS_DENIED", 3),
        ("NotFound: 404 GET .../b/data/o: The specified bucket does not exist.", "NO_BUCKET", 2),
        ("RefreshError: invalid_grant: Invalid JWT Signature.", "AUTH_FAILED", 3),
    ],
)
def test_gcs_rules(text, code, exit_code, monkeypatch, tmp_path):
    env = {"GCS_BUCKET": "data", "GCS_KEY_FILE": key_file(tmp_path)}
    rule_case(gcs, env, gcs_driver(RuntimeError(text)), code, exit_code, monkeypatch, tmp_path)


# -- WebHDFS ---------------------------------------------------------------------------

hdfs = load_script("webhdfs")
HDFS_ENV = {"WEBHDFS_URL": "http://nn1:9870", "WEBHDFS_USER": "kit"}
BASE = "/webhdfs/v1"


def remote(status, exception, message="boom\n\tat java.stack"):
    return FakeResponse(status, {"RemoteException": {"exception": exception, "message": message}})


def hdfs_routes(**extra):
    routes = {
        f"{BASE}/?op=GETHOMEDIRECTORY": FakeResponse(200, {"Path": "/user/kit"}),
        f"{BASE}/user/kit?op=GETFILESTATUS": FakeResponse(
            200,
            {
                "FileStatus": {
                    "type": "DIRECTORY",
                    "owner": "kit",
                    "group": "hdfs",
                    "permission": "750",
                }
            },
        ),
        f"{BASE}/user/kit?op=LISTSTATUS": FakeResponse(
            200,
            {
                "FileStatuses": {
                    "FileStatus": [
                        {"pathSuffix": "in", "type": "DIRECTORY"},
                        {"pathSuffix": "a.csv", "type": "FILE"},
                    ]
                }
            },
        ),
        f"{BASE}/user/kit?op=GETCONTENTSUMMARY": FakeResponse(
            200, {"ContentSummary": {"directoryCount": 2, "fileCount": 1, "length": 9}}
        ),
        f"{BASE}/user/kit?op=CHECKACCESS": FakeResponse(200, None),
    }
    routes.update(extra)
    return routes


def test_webhdfs_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, hdfs, tmp_path)
    driver = FakeRequests(hdfs_routes())
    code, data = run_json(hdfs, HDFS_ENV, driver, "--all")
    assert code == 0, data
    assert steps(data)["status"] == "/user/kit: directory kit:hdfs 750"
    perms = items(data, "permissions")
    assert perms["entries"] == ["a.csv", "in/"] and perms["access r--"] == "allowed"
    assert items(data, "info")["content_summary"] == "2 folders, 1 files, 9 bytes"
    assert driver.calls[0][2]["params"]["user.name"] == "kit"


def test_webhdfs_picks_the_active_namenode(monkeypatch, tmp_path):
    isolate(monkeypatch, hdfs, tmp_path)
    routes = hdfs_routes()
    standby = FakeRequests({f"{BASE}/?op=GETHOMEDIRECTORY": remote(403, "StandbyException")})

    class Both(FakeRequests):
        def Session(self):  # noqa: N802
            session = super().Session()
            original = session.request

            def request(method, url, **kw):
                if "nn1" in url:
                    return standby.Session().request(method, url, **kw)
                return original(method, url, **kw)

            session.request = request
            return session

    env = HDFS_ENV | {"WEBHDFS_URL": "http://nn1:9870,http://nn2:9870"}
    code, data = run_json(hdfs, env, Both(routes))
    assert code == 0, data
    assert any("standby" in w for w in data["warnings"])


def test_webhdfs_write_test_and_unreachable_datanode(monkeypatch, tmp_path):
    isolate(monkeypatch, hdfs, tmp_path)
    location = "http://dn1:9864/webhdfs/v1/user/kit/x?op=CREATE"
    routes = hdfs_routes(
        **{
            f"{BASE}/user/kit/.debox-kit-0.tmp?op=CREATE": FakeResponse(
                200, {"Location": location}
            ),
        }
    )
    monkeypatch.setattr(hdfs.time, "time", lambda: 0)
    routes["/webhdfs/v1/user/kit/x"] = FakeResponse(201, None)
    routes[f"{BASE}/user/kit/.debox-kit-0.tmp?op=DELETE"] = FakeResponse(200, {"boolean": True})
    driver = FakeRequests(routes)
    code, data = run_json(hdfs, HDFS_ENV | {"WEBHDFS_WRITE_TEST": "1"}, driver)
    assert code == 0, data
    assert steps(data)["write test"] == "created and deleted /user/kit/.debox-kit-0.tmp"

    class DeadDataNode(FakeRequests):
        def Session(self):  # noqa: N802
            session = super().Session()
            session.put = lambda url, **kw: (_ for _ in ()).throw(ConnectionError("refused"))
            return session

    code, data = run_json(hdfs, HDFS_ENV | {"WEBHDFS_WRITE_TEST": "1"}, DeadDataNode(routes))
    assert (code, data["error"]["code"]) == (1, "DATANODE_UNREACHABLE")
    assert "dn1:9864" in data["error"]["message"]


@pytest.mark.parametrize(
    ("response", "code", "exit_code"),
    [
        (remote(404, "FileNotFoundException", "File does not exist: /nope"), "NO_PATH", 2),
        (
            remote(403, "AccessControlException", "Permission denied: user=kit\n\tat x"),
            "ACCESS_DENIED",
            3,
        ),
        (FakeResponse(401, None), "AUTH_FAILED", 3),
        (FakeResponse(404, None), "NOT_WEBHDFS", 2),
    ],
)
def test_webhdfs_errors(response, code, exit_code, monkeypatch, tmp_path):
    isolate(monkeypatch, hdfs, tmp_path)
    routes = hdfs_routes(**{f"{BASE}/user/kit?op=GETFILESTATUS": response})
    got, data = run_json(hdfs, HDFS_ENV, FakeRequests(routes))
    assert (got, data["error"]["code"]) == (exit_code, code)
    assert "\tat" not in data["error"]["message"]


def test_webhdfs_bad_settings(monkeypatch, tmp_path):
    isolate(monkeypatch, hdfs, tmp_path)
    got, data = run_json(hdfs, {"WEBHDFS_URL": "nn1:9870", "WEBHDFS_USER": "u"}, FakeRequests({}))
    assert (got, data["error"]["code"]) == (2, "BAD_SETTING")
    got, data = run_json(hdfs, {"WEBHDFS_URL": "http://nn1"}, FakeRequests({}))
    assert (got, data["error"]["code"]) == (2, "MISSING_SETTING")
    assert (
        hdfs.base_url("https://knox/gateway/default/webhdfs/v1/")
        == "https://knox/gateway/default/webhdfs/v1"
    )
