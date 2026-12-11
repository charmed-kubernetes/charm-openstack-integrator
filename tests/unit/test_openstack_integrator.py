import os
import pytest
import tempfile
from base64 import b64encode
from pathlib import Path
from unittest import mock

# patched
import subprocess
from urllib.request import urlopen
from urllib.error import HTTPError
import charms.layer

from charms.unit_test import patch_fixture
from loadbalancer_interface.schemas.v1 import HealthCheck
import reactive.openstack

openstack = charms.layer.openstack
status = charms.layer.status

subprocess: mock.Mock

log_err = patch_fixture("charms.layer.openstack.log_err")
_load_creds = patch_fixture("charms.layer.openstack._load_creds")
detect_octavia = patch_fixture("charms.layer.openstack.detect_octavia")
_run_with_creds = patch_fixture("charms.layer.openstack._run_with_creds")
_openstack = patch_fixture("charms.layer.openstack._openstack")
_neutron = patch_fixture("charms.layer.openstack._neutron")
LoadBalancerClient = patch_fixture("charms.layer.openstack.LoadBalancerClient")
OctaviaLBClient = patch_fixture("charms.layer.openstack.OctaviaLBClient")
NeutronLBClient = patch_fixture("charms.layer.openstack.NeutronLBClient")
_default_subnet = patch_fixture("charms.layer.openstack._default_subnet")
kv = patch_fixture("charms.layer.openstack.kv")
config = patch_fixture("charms.layer.openstack.config", {})
get_port_sec_enabled = patch_fixture(
    "charms.layer.openstack.BaseLBImpl" ".get_port_sec_enabled",
    patch_opts={"return_value": True},
    fixture_opts={"autouse": True},
)
_normalize_creds = patch_fixture("charms.layer.openstack._normalize_creds")
_save_creds = patch_fixture("charms.layer.openstack._save_creds")
_determine_version = patch_fixture("charms.layer.openstack._determine_version")
PROXY_EXAMPLE_COM = "https://proxy.example.com:8080"
NO_PROXY = "127.0.0.1,localhost.::1,example.com"


class MockCalledProcessError(Exception):
    def __init__(self, return_code, stderr):
        self.stderr = stderr


subprocess.CalledProcessError = MockCalledProcessError


@pytest.fixture(autouse=True)
def clean():
    with tempfile.TemporaryDirectory() as tmpdir:
        cert_file = Path(tmpdir) / "test.crt"
        openstack.CA_CERT_FILE = cert_file
        openstack.config = {}
        yield


@pytest.fixture(autouse=True)
def mock_getenv():
    """Mock environment variables."""

    def wrapped(name, default=None):
        """Return a mock value for environment variables."""
        if value := getenv.override.get(name):
            return value
        if name.upper().endswith("HTTPS_PROXY"):
            return PROXY_EXAMPLE_COM
        elif name.upper().endswith("HTTP_PROXY"):
            return PROXY_EXAMPLE_COM
        elif name.upper().endswith("NO_PROXY"):
            return NO_PROXY
        if value := os.environ.get(name):
            return value
        return default

    with mock.patch("os.getenv") as getenv:
        getenv.override = {}
        getenv.side_effect = wrapped
        yield getenv


@pytest.fixture
def impl():
    with mock.patch.object(openstack.LoadBalancer, "_get_impl") as _get_impl:
        _get_impl.return_value = mock.Mock(spec=openstack.BaseLBImpl)
        yield _get_impl()


def test_determine_version_by_attr(log_err):
    # Determine by existing version attr
    assert openstack._determine_version({"version": 3}, None, None) == "3"
    urlopen.assert_not_called()
    log_err.assert_not_called()


def test_determine_version_by_url(log_err):
    # Determine through url inspection
    assert openstack._determine_version({}, "https://endpoint/2", None) == "2"
    assert openstack._determine_version({}, "https://endpoint/v2", None) == "2"
    assert openstack._determine_version({}, "https://endpoint/v2.0", None) == "2.0"
    urlopen.assert_not_called()
    log_err.assert_not_called()


def test_cached_openstack_proxied_valid():
    # Test cached_openstack_proxied
    openstack.hookenv.config.return_value = {"web-proxy-enable": True}
    openstack.cached_openstack_proxied.cache_clear()
    settings = openstack.cached_openstack_proxied()
    assert isinstance(settings, dict)
    assert settings["HTTP_PROXY"] == PROXY_EXAMPLE_COM
    assert settings["HTTPS_PROXY"] == PROXY_EXAMPLE_COM
    assert settings["NO_PROXY"] == NO_PROXY
    assert settings["http_proxy"] == PROXY_EXAMPLE_COM
    assert settings["https_proxy"] == PROXY_EXAMPLE_COM
    assert settings["no_proxy"] == NO_PROXY


def test_cached_openstack_proxied_invalid(mock_getenv):
    # Test cached_openstack_proxied
    mock_getenv.override = {"JUJU_CHARM_HTTPS_PROXY": "invalid-url"}
    openstack.hookenv.config.return_value = {"web-proxy-enable": True}
    openstack.cached_openstack_proxied.cache_clear()
    settings = openstack.cached_openstack_proxied()
    assert settings == {}


@pytest.mark.parametrize(
    "http_failure",
    [
        ValueError("foo"),
        b".",
        b"\xff",
        b"{}",
        HTTPError("url", 400, "Not Found", {}, None),
    ],
    ids=["value error", "invalid json", "invalid bytes", "empty json", "http error"],
)
def test_determine_version_fetch_with_failure(log_err, http_failure):
    # Determine through http fetch
    openstack.cached_openstack_proxied.cache_clear()
    log_err.reset_mock()
    urlopen.side_effect = None
    read = urlopen.return_value.__enter__().read
    read.return_value = (
        b'{"version": {"id": "v3.12", "status": "stable", '
        b'"updated": "2019-01-22T00:00:00Z", "links": [{"rel": "self", '
        b'"href": "http://10.244.40.88:5000/v3/"}], "media-types": [{'
        b'"base": "application/json", '
        b'"type": "application/vnd.openstack.identity-v3+json"}]}}'
    )

    args = {}, "https://endpoint/", None
    openstack.hookenv.config.return_value = {"web-proxy-enable": False}
    assert openstack._determine_version(*args) == "3"
    log_err.assert_not_called()

    if isinstance(http_failure, Exception):
        urlopen.side_effect = http_failure
    else:
        read.return_value = http_failure
    assert openstack._determine_version(*args) is None
    log_err.assert_called_once()


def _b64(s):
    return b64encode(s.encode("utf8")).decode("utf8")


def test_run_with_creds(_load_creds):
    openstack.hookenv.config.return_value = {"web-proxy-enable": True}
    _load_creds.return_value = {
        "auth_url": "auth_url",
        "region": "region",
        "username": "username",
        "password": "password",
        "application_credential_id": "",
        "application_credential_name": "",
        "application_credential_secret": "",
        "auth_type": "",
        "user_domain_name": "user_domain_name",
        "project_domain_name": "project_domain_name",
        "project_id": "project_id",
        "project_name": "project_name",
        "endpoint_tls_ca": _b64("endpoint_tls_ca"),
        "version": "3",
    }
    proxy_settings = {
        "JUJU_CHARM_HTTP_PROXY": "http://proxy.example.com:8080",
        "JUJU_CHARM_HTTPS_PROXY": "https://proxy.example.com:8080",
        "JUJU_CHARM_NO_PROXY": "",
    }
    with mock.patch(
        "charms.proxylib.model.raw",
        return_value=proxy_settings,
    ), mock.patch.dict(os.environ, {"PATH": "path"}):
        openstack._run_with_creds("my", "args")
    assert openstack.CA_CERT_FILE.exists()
    assert openstack.CA_CERT_FILE.read_text() == "endpoint_tls_ca\n"
    subprocess.run.assert_called_with(
        ("my", "args"),
        env={
            "PATH": "/snap/bin:path",
            "OS_AUTH_URL": "auth_url",
            "OS_USERNAME": "username",
            "OS_PASSWORD": "password",
            "OS_REGION_NAME": "region",
            "OS_USER_DOMAIN_NAME": "user_domain_name",
            "OS_PROJECT_NAME": "project_name",
            "OS_PROJECT_ID": "project_id",
            "OS_PROJECT_DOMAIN_NAME": "project_domain_name",
            "OS_IDENTITY_API_VERSION": "3",
            "OS_CACERT": str(openstack.CA_CERT_FILE),
            "HTTP_PROXY": "http://proxy.example.com:8080",
            "HTTPS_PROXY": "https://proxy.example.com:8080",
            "NO_PROXY": "",
            "http_proxy": "http://proxy.example.com:8080",
            "https_proxy": "https://proxy.example.com:8080",
            "no_proxy": "",
        },
        check=True,
        stdout=mock.ANY,
        timeout=30.0,
    )

    _load_creds.return_value["endpoint_tls_ca"] = _b64("foo")
    openstack._run_with_creds("my", "args")
    assert openstack.CA_CERT_FILE.read_text() == "foo\n"

    _load_creds.return_value["endpoint_tls_ca"] = None
    del openstack._load_creds.return_value["version"]
    openstack._run_with_creds("my", "args")
    env = subprocess.run.call_args[1]["env"]
    assert env["OS_CACERT"] == str(openstack.CA_CERT_FILE)
    assert "OS_IDENTITY_API_VERSION" not in env


def test_run_with_creds_custom_endpoint_timeout(_load_creds):
    openstack.hookenv.config.return_value = {
        "web-proxy-enable": True,
        "endpoint-timeout": 12.5,
    }
    _load_creds.return_value = {
        "auth_url": "auth_url",
        "region": "region",
        "username": "username",
        "password": "password",
        "application_credential_id": "",
        "application_credential_name": "",
        "application_credential_secret": "",
        "auth_type": "",
        "user_domain_name": "user_domain_name",
        "project_domain_name": "project_domain_name",
        "project_id": "project_id",
        "project_name": "project_name",
        "endpoint_tls_ca": None,
        "version": "3",
    }

    with mock.patch.dict(os.environ, {"PATH": "path"}):
        openstack._run_with_creds("my", "args")

    assert subprocess.run.call_args[1]["timeout"] == 12.5


def test_run_with_creds_invalid_endpoint_timeout_uses_default(_load_creds, log_err):
    openstack.hookenv.config.return_value = {
        "web-proxy-enable": True,
        "endpoint-timeout": "not-a-number",
    }
    _load_creds.return_value = {
        "auth_url": "auth_url",
        "region": "region",
        "username": "username",
        "password": "password",
        "application_credential_id": "",
        "application_credential_name": "",
        "application_credential_secret": "",
        "auth_type": "",
        "user_domain_name": "user_domain_name",
        "project_domain_name": "project_domain_name",
        "project_id": "project_id",
        "project_name": "project_name",
        "endpoint_tls_ca": None,
        "version": "3",
    }

    with mock.patch.dict(os.environ, {"PATH": "path"}):
        openstack._run_with_creds("my", "args")

    assert subprocess.run.call_args[1]["timeout"] == openstack.DEFAULT_ENDPOINT_TIMEOUT
    assert log_err.call_count >= 1

    if openstack.CA_CERT_FILE.exists():
        openstack.CA_CERT_FILE.unlink()
    _load_creds.return_value["version"] = None
    openstack._run_with_creds("my", "args")
    env = subprocess.run.call_args[1]["env"]
    assert "OS_CACERT" not in env
    assert "OS_IDENTITY_API_VERSION" not in env


def test_run_with_app_creds(_load_creds):
    _load_creds.return_value = {
        "auth_url": "auth_url",
        "region": "region",
        "username": "",
        "password": "",
        "application_credential_id": "app-cred-id",
        "application_credential_name": "",
        "application_credential_secret": "app-cred-secret",
        "auth_type": "v3applicationcredential",
        "user_domain_name": "",
        "project_domain_name": "",
        "project_id": "",
        "project_name": "",
        "endpoint_tls_ca": None,
        "version": "3",
    }
    with mock.patch.dict(os.environ, {"PATH": "path"}):
        openstack._run_with_creds("my", "args")

    env = subprocess.run.call_args[1]["env"]
    assert env["OS_AUTH_TYPE"] == "v3applicationcredential"
    assert env["OS_APPLICATION_CREDENTIAL_ID"] == "app-cred-id"
    assert env["OS_APPLICATION_CREDENTIAL_SECRET"] == "app-cred-secret"
    assert "OS_USERNAME" not in env
    assert "OS_PASSWORD" not in env


def test_default_subnet(_openstack):
    members = [("192.168.0.1", 80), ("10.0.0.1", 80)]
    endpoint = "unused"
    _openstack.return_value = [
        {"Name": "a", "Subnet": "192.168.0.0/24"},
        {"Name": "b", "Subnet": "10.0.0.0/16"},
    ]
    openstack.hookenv.unit_get.return_value = "192.168.0.2"
    openstack.hookenv.network_get.side_effect = [
        {},
        {"ingress-addresses": ["10.0.0.2", "252.0.162.1"]},
    ]

    assert openstack._default_subnet(members, endpoint) == "a"
    assert openstack._default_subnet([], endpoint) == "a"
    assert openstack._default_subnet([], endpoint) == "b"
    assert openstack._default_subnet(list(reversed(members)), endpoint) == "b"
    with pytest.raises(openstack.OpenStackLBError):
        openstack._default_subnet([("10.1.0.1", 80)], endpoint)


@mock.patch.object(openstack, "_default_subnet")
@mock.patch.object(openstack, "LoadBalancer")
def test_manage_loadbalancer(mock_lb, mock_subnet):
    lb_method = "ROUND_ROBIN"
    lb_proto = "TCP"
    lb_port = "6443"
    openstack.hookenv.config.return_value = {
        "lb-subnet": "",
        "lb-floating-network": "fip-network",
        "lb-port": lb_port,
        "lb-method": lb_method,
        "manage-security-groups": False,
    }
    lb_manager = mock_lb.get_or_create.return_value
    members = [("1.2.3.4", 80)]
    assert (
        openstack.manage_loadbalancer(
            "my-ha-app", members, lb_port, lb_method, lb_proto, None, "lb-consumers"
        )
        is lb_manager
    )
    mock_subnet.assert_called_once_with(members, "lb-consumers")
    mock_lb.get_or_create.assert_called_once_with(
        "my-ha-app",
        lb_port,
        mock_subnet.return_value,
        lb_method,
        lb_proto,
        None,
        "fip-network",
        False,
    )
    lb_manager.update_members.assert_called_once_with([("1.2.3.4", "80")])


@mock.patch.object(openstack.LoadBalancer, "create")
def test_get_or_create(create, kv):
    args = ("app", "80", "subnet", "alg", "proto", None, None, False)
    kv().get.return_value = {
        "sg_id": "sg_id",
        "member_sg_id": "member_sg_id",
        "fip": "fip",
        "address": "address",
        "members": [[1, 2], [3, 4]],
        "sg_members": [[1, 2], [3, 4]],
    }
    lb = openstack.LoadBalancer.get_or_create(*args)
    create.assert_not_called()
    assert lb.name == "openstack-integrator-1234-app"
    assert lb.port == "80"
    assert lb.subnet == "subnet"
    assert lb.algorithm == "alg"
    assert lb.fip_net is None
    assert lb.manage_secgrps is False
    assert lb.key == "created_lbs.openstack-integrator-1234-app"
    assert lb.sg_id == "sg_id"
    assert lb.member_sg_id == "member_sg_id"
    assert lb.fip == "fip"
    assert lb.address == "address"
    assert lb.members == {(1, 2), (3, 4)}
    assert lb.sg_members == {(1, 2), (3, 4)}
    assert lb.is_created is True

    del kv().get.return_value["member_sg_id"]
    del kv().get.return_value["sg_members"]
    lb = openstack.LoadBalancer.get_or_create(*args)
    assert lb.member_sg_id is None
    assert lb.sg_members == set()

    kv().get.return_value = None
    lb = openstack.LoadBalancer.get_or_create(*args)
    create.assert_called_once()
    assert lb.sg_id is None
    assert lb.fip is None
    assert lb.address is None
    assert lb.members == set()
    assert lb.sg_members == set()

    create.side_effect = subprocess.CalledProcessError(1, "cmd")
    with pytest.raises(openstack.OpenStackLBError):
        openstack.LoadBalancer.get_or_create(*args)


def test_create_new(impl, log_err, kv):
    kv().get.return_value = None
    lb = openstack.LoadBalancer(
        "app", "80", "subnet", "alg", "proto", None, None, False
    )
    assert not lb.is_created
    impl.list_loadbalancers.return_value = []
    impl.create_loadbalancer.return_value = {
        "id": "1234",
        "vip_address": "1.1.1.1",
        "vip_port_id": "4321",
        "provider": "amphora",
    }
    impl.show_loadbalancer.return_value = {"provisioning_status": "ACTIVE"}
    impl.show_pool.return_value = {"provisioning_status": "ACTIVE"}
    impl.find_secgrp.side_effect = ["sg_id", "member_sg_id"]
    impl.list_listeners.return_value = []
    impl.list_pools.return_value = []
    impl.list_healthmonitors.return_value = []
    impl.create_healthmonitor.return_value = {"id": "1234"}
    impl.list_members.return_value = [("member", "6443")]
    impl.list_sg_rules.return_value = []
    impl.get_port_sec_enabled.return_value = True
    impl.get_subnet_cidr.return_value = "1.1.1.1/32"
    impl.create_secgrp.return_value = "member_sg_id"
    lb.create()
    assert lb.sg_id is None
    assert lb.member_sg_id == "member_sg_id"
    assert lb.fip is None
    assert lb.address == "1.1.1.1"
    assert lb.members == [("member", "6443")]
    assert lb.is_created
    impl.create_loadbalancer.assert_called_once()
    impl.create_secgrp.assert_not_called()
    impl.set_port_secgrp.assert_not_called()
    impl.create_listener.assert_called_once()
    impl.create_pool.assert_called_once()
    impl.list_fips.assert_not_called()
    impl.create_fip.assert_not_called()

    impl.find_secgrp.side_effect = ["sg_id", None]
    lb.create()
    impl.create_secgrp.assert_called_with("openstack-integrator-1234-app-members")

    impl.find_secgrp.side_effect = None
    impl.find_secgrp.return_value = None
    with pytest.raises(openstack.OpenStackLBError):
        lb.create()
    openstack.log_err.assert_called_with("Unable to find default " "security group")

    lb.fip_net = "net"
    lb.manage_secgrps = True
    impl.create_secgrp.return_value = "sg_id"
    impl.list_fips.return_value = []
    lb.create()
    assert lb.sg_id == "sg_id"
    impl.create_healthmonitor.assert_has_calls([mock.call(openstack.DEFAULT_HC_REQ, 0)])
    impl.create_secgrp.assert_has_calls(
        [
            mock.call("openstack-integrator-1234-app"),
            mock.call("openstack-integrator-1234-app-members"),
        ]
    )
    impl.set_port_secgrp.assert_called_with("4321", "sg_id")
    impl.create_fip.assert_called_with("1.1.1.1", "4321")


def test_create_recover(impl, kv):
    kv().get.return_value = None
    lb = openstack.LoadBalancer(
        "app", "80", "subnet", "alg", "proto", None, "net", True
    )
    impl.list_loadbalancers.return_value = [{"name": "openstack-integrator-1234-app"}]
    impl.show_loadbalancer.return_value = {
        "id": "2345",
        "provisioning_status": "ACTIVE",
        "vip_address": "1.1.1.1",
        "vip_port_id": "4321",
    }
    impl.list_healthmonitors.return_value = [{"name": "openstack-integrator-1234-app"}]
    impl.create_healthmonitor.return_value = {"id": "1234"}
    impl.find_secgrp.return_value = "sg_id"
    impl.list_sg_rules.return_value = [{"Port Range": "", "IP Range": ""}]
    impl.get_port_sec_enabled.return_value = False
    impl.list_listeners.return_value = [{"name": "openstack-integrator-1234-app"}]
    impl.list_pools.return_value = [{"name": "openstack-integrator-1234-app"}]
    impl.list_fips.return_value = [
        {"Fixed IP Address": "2.2.2.2", "Floating IP Address": "3.3.3.3"},
        {"Fixed IP Address": "1.1.1.1", "Floating IP Address": "4.4.4.4"},
    ]
    impl.list_members.return_value = ["members"]
    lb.create()
    assert lb.sg_id is None
    assert lb.fip == "4.4.4.4"
    assert lb.address == "1.1.1.1"
    assert lb.members == ["members"]
    assert lb.is_created
    impl.create_loadbalancer.assert_not_called()
    impl.create_secgrp.assert_not_called()
    impl.create_listener.assert_not_called()
    impl.create_pool.assert_not_called()
    impl.create_fip.assert_not_called()
    impl.create_healthmonitor.assert_not_called()


def test_load_from_cache(impl, kv):
    kv().get.return_value = cached_info = {
        "app_name": "app",
        "port": "80",
        "subnet": "subnet",
        "algorithm": "alg",
        "fip_net": "net",
        "manage_secgrps": False,
        "sg_id": None,
        "fip": "4.4.4.4",
        "address": "1.1.1.1",
        "members": [],
    }
    lb = openstack.LoadBalancer.load_from_cached(cached_info)
    assert lb.name == "openstack-integrator-1234-app"
    assert lb.key == "created_lbs.openstack-integrator-1234-app"
    assert lb.app_name == "app"
    assert lb.port == "80"
    assert lb.subnet == "subnet"
    assert lb.algorithm == "alg"
    assert lb.fip_net == "net"
    assert lb.manage_secgrps is False
    assert lb.sg_id is None
    assert lb.fip == "4.4.4.4"
    assert lb.address == "1.1.1.1"
    assert lb.members == set()
    assert lb.is_created

    impl.get_port_sec_enabled.assert_called_once()
    assert lb.sg_members == set()


def test_delete_loadbalancer(impl, kv):
    kv().get.return_value = None
    lb = openstack.LoadBalancer(
        "app", "80", "subnet", "alg", "proto", None, "net", True
    )
    lb.delete()

    impl.get_port_sec_enabled.assert_called_once()
    impl.delete_loadbalancer.assert_called_once()
    openstack.kv().unset.assert_called_with("created_lbs.openstack-integrator-1234-app")


def test_wait_not_pending(impl):
    lb = openstack.LoadBalancer(
        "app", "80", "subnet", "alg", "proto", None, None, False
    )
    test_func = mock.Mock(
        side_effect=[
            {"provisioning_status": "PENDING_CREATE"},
            {"provisioning_status": "PENDING_UPDATE"},
            {"provisioning_status": "PENDING_DELETE"},
            {"provisioning_status": "ACTIVE"},
        ]
    )
    with mock.patch.object(openstack, "sleep") as sleep:
        lb._wait_not_pending(test_func)
    assert sleep.call_count == 3

    test_func = mock.Mock(
        return_value={
            "provisioning_status": "PENDING_DELETE",
        }
    )
    with pytest.raises(openstack.OpenStackLBError):
        lb._wait_not_pending(test_func)


def test_find_matching_sg_rule(impl):
    lb = openstack.LoadBalancer(
        "app", "80", "subnet", "alg", "proto", None, None, False
    )
    lb.address = "1.1.1.1"

    impl.list_sg_rules.return_value = [{"Port Range": None, "IP Range": None}]
    assert lb._find_matching_sg_rule("sg_id", lb.address, lb.port)

    impl.list_sg_rules.return_value = [{"Port Range": "60:90", "IP Range": ""}]
    assert lb._find_matching_sg_rule("sg_id", lb.address, lb.port)

    impl.list_sg_rules.return_value = [{"Port Range": "", "IP Range": "1.0.0.0/8"}]
    assert lb._find_matching_sg_rule("sg_id", lb.address, lb.port)

    impl.list_sg_rules.return_value = [
        {"Port Range": "81:90", "IP Range": ""},
        {"Port Range": "", "IP Range": "2.0.0.0/8"},
    ]
    assert not lb._find_matching_sg_rule("sg_id", lb.address, lb.port)

    impl.list_sg_rules.return_value = []
    assert not lb._find_matching_sg_rule("sg_id", lb.address, lb.port)


def test_find(impl, log_err):
    lb = openstack.LoadBalancer(
        "app", "80", "subnet", "alg", "proto", None, None, False
    )
    item1 = {"id": 1, "name": "not-lb"}
    item2 = {"id": 2, "name": "openstack-integrator-1234-app"}
    item3 = {"id": 3, "name": "openstack-integrator-1234-app"}
    assert lb._find("foo", [item1]) is None
    assert lb._find("foo", [item1, item2]) == item2
    with pytest.raises(openstack.OpenStackLBError):
        lb._find("foo", [item1, item2, item3])
    log_err.assert_called_with(
        "Multiple {} found: {}", "foo", "openstack-integrator-1234-app"
    )


def test_member_sg_failure(impl, _openstack):
    impl.find_port.return_value = None
    impl.show_pool.return_value = {"provisioning_status": "ACTIVE"}
    lb = openstack.LoadBalancer(
        "app", "80", "subnet", "alg", "proto", None, None, False
    )
    lb.address = "1.1.1.1"
    lb.members = {("10.0.0.1", "80")}
    lb.sg_members = {("10.0.0.1", "80")}
    with pytest.raises(openstack.OpenStackLBError) as excinfo:
        lb.update_members({("10.0.0.1", "80"), ("10.0.0.2", "80")})
    assert "Error while member-adding load balancer:" in str(excinfo.value)
    assert "no Neutron port found for 10.0.0.2" in str(excinfo.value)
    assert lb.members == {("10.0.0.1", "80"), ("10.0.0.2", "80")}
    assert lb.sg_members == {("10.0.0.1", "80")}


def test_update_members(impl, _openstack):
    lb = openstack.LoadBalancer(
        "app", "80", "subnet", "alg", "proto", None, None, False
    )
    lb.address = "1.1.1.1"
    impl.show_pool.return_value = {"provisioning_status": "ACTIVE"}
    impl.list_sg_rules.return_value = []
    impl.get_subnet_cidr.return_value = "1.1.1.0/24"
    _openstack.return_value = {
        "port_security_enabled": True,
        "security_group_ids": [],
    }

    lb.members = {("1", "2"), ("3", "4")}
    lb.sg_members = {("1", "2"), ("3", "4")}
    lb.update_members({("1", "2"), ("3", "4")})
    impl.delete_member.assert_not_called()
    impl.create_member.assert_not_called()
    impl.create_sg_rule.assert_not_called()

    lb.members = {("1", "2"), ("3", "4")}
    lb.sg_members = {("1", "2"), ("3", "4")}
    lb.update_members({("1", "2"), ("3", "4"), ("5", "6")})
    impl.delete_member.assert_not_called()
    impl.create_member.assert_called_once()
    assert lb.members == {("1", "2"), ("3", "4"), ("5", "6")}
    assert lb.sg_members == {("1", "2"), ("3", "4"), ("5", "6")}
    impl.create_sg_rule.assert_called_once()

    impl.create_member.reset_mock()
    impl.create_sg_rule.reset_mock()
    lb.members = {("1", "2"), ("3", "4")}
    lb.sg_members = {("1", "2"), ("3", "4")}
    lb.update_members({("1", "2")})
    impl.delete_member.assert_called_once()
    impl.create_member.assert_not_called()
    impl.create_sg_rule.assert_not_called()
    assert lb.sg_members == {("1", "2")}

    impl.delete_member.reset_mock()
    lb.members = {("1", "2"), ("3", "4")}
    lb.sg_members = {("1", "2"), ("3", "4")}
    lb.update_members({("5", "6")})
    impl.delete_member.assert_called()
    impl.create_member.assert_called()
    assert lb.sg_members == {("5", "6")}

    impl.delete_member.side_effect = subprocess.CalledProcessError(1, "cmd")
    lb.members = {("1", "2"), ("3", "4")}
    lb.sg_members = {("1", "2"), ("3", "4")}
    with pytest.raises(openstack.OpenStackLBError):
        lb.update_members(set())

    impl.delete_member.side_effect = AssertionError("should not be called")
    impl.create_member.side_effect = subprocess.CalledProcessError(1, "cmd")
    impl.list_members.return_value = set()
    lb.members = set()
    lb.sg_members = set()
    with pytest.raises(openstack.OpenStackLBError):
        lb.update_members({("1", "2")})


def test_find_port_cross_subnet(_openstack):
    lb_impl = openstack.OctaviaLBImpl(
        "app", "6443", "vip-subnet-a", "ROUND_ROBIN", "TCP", None, False
    )
    _openstack.return_value = [
        {
            "ID": "port-on-b",
            "Fixed IP Addresses": [
                {"subnet_id": "vm-subnet-b", "ip_address": "192.0.2.10"}
            ],
        }
    ]
    assert lb_impl.find_port("192.0.2.10") == "port-on-b"
    _openstack.assert_called_once_with(
        "port", "list", "--fixed-ip", "ip-address=192.0.2.10"
    )

    _openstack.reset_mock()
    _openstack.return_value = []
    assert lb_impl.find_port("192.0.2.99") is None


def test_find_port_ambiguous(_openstack):
    lb_impl = openstack.OctaviaLBImpl(
        "app", "6443", "vip-subnet-a", "ROUND_ROBIN", "TCP", None, False
    )
    _openstack.return_value = [
        {"ID": "port-a", "Fixed IP Addresses": [{"subnet_id": "vip-subnet-a"}]},
        {"ID": "port-b", "Fixed IP Addresses": [{"subnet_id": "other-subnet"}]},
    ]
    assert lb_impl.find_port("10.0.0.5") == "port-a"

    _openstack.return_value = [
        {"ID": "port-b", "Fixed IP Addresses": [{"subnet_id": "subnet-b"}]},
        {"ID": "port-c", "Fixed IP Addresses": [{"subnet_id": "subnet-c"}]},
    ]
    _openstack.side_effect = [
        _openstack.return_value,
        {"id": "vip-subnet-a-uuid"},
    ]
    with pytest.raises(openstack.OpenStackLBError) as excinfo:
        lb_impl.find_port("10.0.0.5")
    assert "ambiguous Neutron ports for 10.0.0.5" in str(excinfo.value)


def test_update_members_cross_subnet_and_retry(impl, _openstack, kv):
    kv().get.return_value = None
    lb = openstack.LoadBalancer(
        "app", "6443", "vip-subnet-a", "ROUND_ROBIN", "TCP", None, None, False
    )
    lb.address = "198.51.100.10"
    lb.member_sg_id = "member-sg-id"
    impl.list_members.return_value = set()
    impl.show_pool.return_value = {"provisioning_status": "ACTIVE"}
    impl.list_sg_rules.return_value = []
    impl.get_subnet_cidr.return_value = "198.51.100.0/24"

    # Run 1: member created in Octavia, but port lookup fails for 192.0.2.20
    impl.find_port.side_effect = ["port-10", None, "port-30"]
    _openstack.return_value = {
        "port_security_enabled": True,
        "security_group_ids": [],
    }
    members = {
        ("192.0.2.10", "6443"),
        ("192.0.2.20", "6443"),
        ("192.0.2.30", "6443"),
    }
    with pytest.raises(openstack.OpenStackLBError) as excinfo:
        lb.update_members(members)
    assert "192.0.2.20:6443: no Neutron port found" in str(excinfo.value)
    assert impl.create_member.call_count == 3
    assert lb.members == members
    assert lb.sg_members == {("192.0.2.10", "6443"), ("192.0.2.30", "6443")}
    impl.create_sg_rule.assert_called_with("member-sg-id", "198.51.100.0/24", "6443")

    # Run 2: Octavia already has all members; only missing SG member is reconciled
    impl.create_member.reset_mock()
    impl.set_port_secgrp.reset_mock()
    impl.find_port.side_effect = None
    impl.find_port.return_value = "port-20"
    lb.update_members(members)
    impl.create_member.assert_not_called()
    impl.set_port_secgrp.assert_called_once_with("port-20", "member-sg-id")
    assert lb.sg_members == members


def test_update_members_port_security_asymmetric(impl, _openstack, kv):
    kv().get.return_value = None
    impl.get_port_sec_enabled.return_value = False
    lb = openstack.LoadBalancer(
        "app", "6443", "vip-subnet-a", "ROUND_ROBIN", "TCP", None, None, False
    )
    lb.address = "198.51.100.10"
    impl.list_members.return_value = set()
    impl.show_pool.return_value = {"provisioning_status": "ACTIVE"}
    impl.list_sg_rules.return_value = []
    impl.get_subnet_cidr.return_value = "198.51.100.0/24"
    impl.find_secgrp.return_value = None
    impl.create_secgrp.return_value = "new-member-sg"

    # VIP port_security_enabled=False, member 1 port_security_enabled=True,
    # member 2 port_security_enabled=False
    impl.find_port.side_effect = ["port-sec-on", "port-sec-off"]
    _openstack.side_effect = [
        {"port_security_enabled": True, "security_group_ids": []},
        {"port_security_enabled": False, "security_group_ids": []},
    ]
    members = {("192.0.2.10", "6443"), ("192.0.2.11", "6443")}
    lb.update_members(members)
    impl.create_secgrp.assert_called_once_with("openstack-integrator-1234-app-members")
    impl.set_port_secgrp.assert_called_once_with("port-sec-on", "new-member-sg")
    assert lb.sg_members == members


def test_is_base64():
    cert = (
        "-----BEGIN CERTIFICATE-----\nMIIDITCCAgmgAwIBAgIUeQxHSsZt6auk1oW+"
        "SRFXC4T6nNcwDQYJKoZIhvcNAQEL\nBQAwIDELMAkGA1UEBhMCVUsxETAPBgNVBAo"
        "MCElubWFyc2F0MB4XDTE5MTEwNDE1\nMTQzOFoXDTI5MTEwMTE1MTQzOFowIDELMA"
        "kGA1UEBhMCVUsxETAPBgNVBAoMCElu\nbWFyc2F0MIIBIjANBgkqhkiG9w0BAQEFA"
        "AOCAQ8AMIIBCgKCAQEA09qCmv8jF+N1\ndl/ae3VQV95FG7WFrjS6fbZ1TpXkO9Vs"
        "PKhA9lRUBxs58noKIkMIUeXYy4wvSu28\nX67NqB2bv3iyns/mEzPYE1GxtFXIPhk"
        "KO22vqVLZ0CFAuV47AhqDOXtyqwwfxoBT\nKxMi430UCb+3cPaev/mZMlvf6iJfdi"
        "hyPfMEwtIanS/QKgEvykhP1kAZ36ActFmK\nWnJtjBBFUKQIBQzguMTqUXX7wvwRe"
        "gK8lgXiZ6iZiOza0C7hSdBVylcKeaqoLnP5\nW93m3YZTXc08A30PieTJQFD6Bm+4"
        "1Kv2FxQAXjRnCzvIJL44zJXjLmnUdZbSzdl8\nPpu3wJu9cQIDAQABo1MwUTAdBgN"
        "VHQ4EFgQUwQsYIyqud2WQkAlcDwIuu7nAvnYw\nHwYDVR0jBBgwFoAUwQsYIyqud2"
        "WQkAlcDwIuu7nAvnYwDwYDVR0TAQH/BAUwAwEB\n/zANBgkqhkiG9w0BAQsFAAOCA"
        "QEAn5oQYeyaxcqOjzUxbkEy4pOJMg/nTKkt+8yh\nFSqUv1Vc3HGg65uGq08eJDq9"
        "AP7PrfvSQJWQpFBS80bNN8idCmhMutpA8X6+Z0wv\n0p5dzQFAUdSLLN0so4iXKtP"
        "k5wp0r84W0xbqWPRWRSw+lCe1WrMK+ARDpPv+AxOW\nf7JFQkqzEsWu6RCjy0KobO"
        "y7PPq17wXEhXynNcMAXjQe9DkTBb34K6PYku1Ftxfr\n3IRWaSrDB9BJTje6/tmz7"
        "IcO8ss+Y3gUZeaqTLdZz8RJUlJqNqfdTQif2hKLYjro\nBwZYRQo8TkDmSlz00LwQ"
        "So1xLX27nGHB621pgNCZbJMKvZOrQg==\n-----END CERTIFICATE-----\n"
    )
    cert = cert.encode("utf8")
    assert openstack._is_base64(cert) is False
    # Base64 encoded foobar string
    foobar = "Zm9vYmFyCg==\n".encode("utf8")
    assert openstack._is_base64(foobar)


def test_series_upgrade():
    charms.layer.status.blocked.reset_mock()
    reactive.openstack.pre_series_upgrade()
    charms.layer.status.blocked.assert_called_with("Series upgrade in progress")


def test_update_credentials(_normalize_creds, _save_creds, log_err):
    openstack.hookenv.config.return_value = config = {
        "credentials": None,
    }
    subprocess.run.side_effect = MockCalledProcessError(1, b"foo")
    with pytest.raises(MockCalledProcessError):
        openstack.update_credentials()

    subprocess.run.side_effect = MockCalledProcessError(1, b"permission denied")
    _normalize_creds.side_effect = ValueError("unsupported auth-type")
    assert openstack.update_credentials() is False
    status.blocked.assert_called_with("unsupported auth-type")

    _normalize_creds.reset_mock()
    status.blocked.reset_mock()
    subprocess.run.side_effect = FileNotFoundError()
    assert openstack.update_credentials() is False
    status.blocked.assert_called_with("unsupported auth-type")
    assert _normalize_creds.call_args_list == [
        mock.call({"credentials": None}),
    ]

    status.blocked.reset_mock()
    _normalize_creds.reset_mock()
    _normalize_creds.side_effect = lambda a: a
    stdout = b"{}"
    subprocess.run.side_effect = lambda *a, **k: mock.Mock(stdout=stdout)
    assert openstack.update_credentials() is False
    status.blocked.assert_called_with(
        "missing credentials; grant with `juju trust` or set via config"
    )
    assert _normalize_creds.call_args_list == [
        mock.call({}),
        mock.call({"credentials": None}),
    ]

    _normalize_creds.reset_mock()
    stdout = b'{"foo": "bar"}'
    assert openstack.update_credentials() is False
    assert _normalize_creds.call_args_list == [
        mock.call({"foo": "bar"}),
        mock.call({"credentials": None}),
    ]

    status.blocked.reset_mock()
    subprocess.run.side_effect = FileNotFoundError()
    config["credentials"] = "foo"
    assert openstack.update_credentials() is False
    status.blocked.assert_called_with(
        "invalid value for credentials config: Incorrect padding"
    )

    status.blocked.reset_mock()
    subprocess.run.side_effect = FileNotFoundError()
    config["credentials"] = "ewo="
    assert openstack.update_credentials() is False
    status.blocked.assert_called_with(
        "invalid value for credentials config: Expecting property name "
        "enclosed in double quotes: line 2 column 1 (char 2)"
    )

    _normalize_creds.reset_mock()
    subprocess.run.side_effect = FileNotFoundError()
    config["credentials"] = "eyJmb28iOiAiYmFyIn0K"
    assert openstack.update_credentials() is False
    assert _normalize_creds.call_args_list == [
        mock.call({"foo": "bar"}),
        mock.call({"credentials": "eyJmb28iOiAiYmFyIn0K"}),
    ]

    config.update(
        {
            "credentials": None,
            "auth_url": "auth-url",
            "region": "region",
            "username": "username",
            "password": "password",
            "domain_id": "domain-id",
            "domain_name": "domain-name",
            "user_domain_name": "user-domain-name",
            "user_domain_id": "user-domain-id",
            "project_domain_name": "project-domain-name",
            "project_domain_id": "project-domain-id",
            "project_name": "project-name",
            "project_id": "project-id",
        }
    )
    expected = config.copy()
    del expected["credentials"]
    expected["endpoint_tls_ca"] = ""
    expected["application_credential_id"] = ""
    expected["application_credential_name"] = ""
    expected["application_credential_secret"] = ""
    expected["auth_type"] = ""
    assert openstack.update_credentials() is True
    _save_creds.assert_called_with(expected)

    _save_creds.reset_mock()
    status.blocked.reset_mock()
    config["region"] = ""
    assert openstack.update_credentials() is False
    _save_creds.assert_not_called()
    status.blocked.assert_called_with("missing required credential: region")

    status.blocked.reset_mock()
    config["username"] = ""
    assert openstack.update_credentials() is False
    status.blocked.assert_called_with("missing required credentials: region, username")

    _save_creds.reset_mock()
    status.blocked.reset_mock()
    config.update(
        {
            "region": "region",
            "username": "",
            "password": "",
            "project_name": "",
            "project_domain_name": "",
            "user_domain_name": "",
            "application_credential_secret": "app-cred-secret",
            "application_credential_id": "app-cred-id",
            "application_credential_name": "",
        }
    )
    assert openstack.update_credentials() is True
    _save_creds.assert_called_once()

    _save_creds.reset_mock()
    status.blocked.reset_mock()
    config["application_credential_id"] = ""
    assert openstack.update_credentials() is False
    status.blocked.assert_called_with(
        "missing required credential: "
        "application_credential_id or application_credential_name"
    )

    _save_creds.reset_mock()
    status.blocked.reset_mock()
    config.update(
        {
            "username": "username",
            "password": "",
            "project_name": "",
            "project_domain_name": "",
            "user_domain_name": "",
            "application_credential_secret": "app-cred-secret",
            "application_credential_id": "app-cred-id",
            "application_credential_name": "",
        }
    )
    assert openstack.update_credentials() is False
    status.blocked.assert_called_with(
        "invalid credentials: do not mix userpass and application " "credential options"
    )


def test_normalize_creds(_determine_version, log_err):
    _determine_version.return_value = "3"
    with pytest.raises(ValueError) as excinfo:
        openstack._normalize_creds({"auth-type": "allow"})
    assert str(excinfo.value) == "unsupported auth-type in credentials: allow"
    with pytest.raises(ValueError) as excinfo:
        openstack._normalize_creds(
            {
                "endpoint": "/",
                "credential": {
                    "attributes": {
                        "auth-type": "allow",
                    },
                },
            }
        )
    assert str(excinfo.value) == "unsupported auth-type in credentials: allow"
    assert openstack._normalize_creds({}) == dict(
        auth_url="",
        domain_id=None,
        domain_name=None,
        region="",
        username=None,
        password=None,
        application_credential_id=None,
        application_credential_name=None,
        application_credential_secret=None,
        auth_type=None,
        user_domain_name=None,
        user_domain_id=None,
        project_domain_name=None,
        project_domain_id=None,
        project_id=None,
        project_name=None,
        endpoint_tls_ca=None,
        version="3",
    )
    _determine_version.assert_called_with({}, "", None)
    attrs = {
        "auth-url": "auth-url",
        "region": "us-east-1",
        "username": "username",
        "password": "password",
        "user-domain-name": "user-domain-name",
        "project-id": "project-id",
        "project-domain-name": "project-domain-name",
        "tenant-name": "tenant-name",
    }
    expected = dict(
        auth_url="auth-url",
        region="us-east-1",
        username="username",
        password="password",
        application_credential_id=None,
        application_credential_name=None,
        application_credential_secret=None,
        auth_type=None,
        domain_id=None,
        domain_name=None,
        user_domain_name="user-domain-name",
        user_domain_id=None,
        project_domain_name="project-domain-name",
        project_domain_id=None,
        project_id="project-id",
        project_name="tenant-name",
        endpoint_tls_ca=None,
        version="3",
    )
    assert openstack._normalize_creds(attrs) == expected
    assert openstack._normalize_creds(
        {
            "endpoint": "endpoint",
            "region": "region",
            "credential": {"attributes": attrs},
        }
    ) == dict(expected, auth_url="endpoint", region="region")

    attrs["project-id"] = expected["project_id"] = "project-id"
    assert openstack._normalize_creds(attrs) == expected

    attrs["project-name"] = expected["project_name"] = "project-name"
    assert openstack._normalize_creds(attrs) == expected

    attrs["ca-certificates"] = []
    assert openstack._normalize_creds(attrs) == expected

    attrs["ca-certificates"] = ["ca-cert"]
    expected["endpoint_tls_ca"] = "Y2EtY2VydA=="
    assert openstack._normalize_creds(attrs) == expected

    attrs["ca-certificates"] = ["Y2EtY2VydA=="]
    assert openstack._normalize_creds(attrs) == expected

    attrs["cacertificates"] = attrs.pop("ca-certificates")
    assert openstack._normalize_creds(attrs) == expected

    attrs["endpoint-tls-ca"] = attrs.pop("cacertificates")[0]
    assert openstack._normalize_creds(attrs) == expected

    appcred_attrs = {
        "auth-url": "auth-url",
        "region": "region",
        "auth-type": "v3applicationcredential",
        "application-credential-id": "app-cred-id",
        "application-credential-secret": "app-cred-secret",
    }
    assert openstack._normalize_creds(appcred_attrs) == dict(
        auth_url="auth-url",
        region="region",
        username=None,
        password=None,
        application_credential_id="app-cred-id",
        application_credential_name=None,
        application_credential_secret="app-cred-secret",
        auth_type="v3applicationcredential",
        domain_id=None,
        domain_name=None,
        user_domain_name=None,
        user_domain_id=None,
        project_domain_name=None,
        project_domain_id=None,
        project_id=None,
        project_name=None,
        endpoint_tls_ca=None,
        version="3",
    )


@pytest.mark.parametrize(
    "provider,proto,req,args",
    [
        ("ovn", "HTTPS", "https,6334,/health", ["--type", "TCP"]),
        ("ovn", "HTTP", "https,6334,/health", ["--type", "TCP"]),
        ("ovn", "TCP", "https,6334,/health", ["--type", "TCP"]),
        ("ovn", "UDP", "https,6334,/health", ["--type", "UDP-CONNECT"]),
        (
            "amphora",
            "TCP",
            "https,6334,/health",
            [
                "--type",
                "HTTPS",
                "--url-path",
                "/health",
                "--http-method",
                "GET",
                "--expected-codes",
                "200-499",
            ],
        ),
        (
            "amphora",
            "HTTPS",
            "https,6334,",
            [
                "--type",
                "TLS-HELLO",
            ],
        ),
    ],
)
@mock.patch.object(openstack, "_openstack")
@mock.patch.object(openstack.OctaviaLBImpl, "show_loadbalancer")
def test_octavia_create_healthmonitor(show_lb, cmd, provider, proto, req, args):
    lb_args = ("app", "80", "subnet", "alg", proto, None, False)
    hc_proto, port, path = req.split(",")
    hc = [HealthCheck()._update(protocol=hc_proto, port=int(port), path=path)]
    show_lb.return_value = {"provider": provider, "name": "app"}
    lb_impl = openstack.OctaviaLBImpl(*lb_args)
    for index, req in enumerate(hc):
        lb_impl.create_healthmonitor(req, index)
        cmd.assert_called_with(
            "loadbalancer",
            "healthmonitor",
            "create",
            "--delay",
            "5",
            "--max-retries",
            "3",
            "--timeout",
            "30",
            *args,
            "--name",
            "app",
            "app",
        )
