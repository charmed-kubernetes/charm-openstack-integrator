import binascii
import contextlib
import dataclasses
import enum
import json
import re
import os
import subprocess
import tempfile
from loadbalancer_interface.schemas.v1 import HealthCheck
from base64 import b64decode, b64encode
from contextlib import contextmanager
from functools import lru_cache
from ipaddress import ip_address, ip_network
from pathlib import Path
from time import sleep
from traceback import format_exc
from typing import Generator, Optional
from urllib.request import urlopen
from urllib.parse import urlparse
from urllib.error import HTTPError

import charms.proxylib
import yaml

from charmhelpers.core import hookenv
from charmhelpers.core.unitdata import kv

from charms.layer import status

CACHED_LB_PREFIX = "created_lbs"
DEFAULT_ENDPOINT_TIMEOUT = 30.0  # seconds
DEFAULT_PROTOCOL = "HTTPS"
DEFAULT_HC_DELAY = 5


class HC_TYPE(enum.Enum):
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    TCP = "TCP"
    TLS_HELLO = "TLS-HELLO"  # Fallback for HTTP(S) without path
    UDP_CONNECT = "UDP-CONNECT"  # Mapping for "udp" health check
    # The following are supported by openstack, but not valid in the relation
    # PING = "PING"
    # SCTP = "SCTP"


"""
For backwards compatibility
Maintain the previous fallback protocol TLS-HELLO
"""
DEFAULT_HC_REQ = HealthCheck()
DEFAULT_HC_REQ.protocol = HC_TYPE.TLS_HELLO.value
DEFAULT_HC_REQ.interval = 10
DEFAULT_HC_REQ.retries = 4

# When debugging hooks, for some reason HOME is set to /home/ubuntu, whereas
# during normal hook execution, it's /root. Set it here to be consistent.
os.environ["HOME"] = "/root"

CA_CERT_FILE = Path("/var/snap/openstackclients/common/ca.crt")
MODEL_UUID = os.environ["JUJU_MODEL_UUID"]
MODEL_SHORT_ID = MODEL_UUID.split("-")[-1]
Env = dict[str, str] | os._Environ


def log(msg, *args):
    hookenv.log(msg.format(*args), hookenv.INFO)


def log_err(msg, *args):
    hookenv.log(msg.format(*args), hookenv.ERROR)


def _endpoint_timeout() -> float:
    raw_timeout = hookenv.config().get("endpoint-timeout", DEFAULT_ENDPOINT_TIMEOUT)
    try:
        timeout = float(raw_timeout)
    except (TypeError, ValueError):
        log_err(
            "Invalid endpoint-timeout value {!r}; using default {}",
            raw_timeout,
            DEFAULT_ENDPOINT_TIMEOUT,
        )
        return DEFAULT_ENDPOINT_TIMEOUT

    if timeout <= 0:
        log_err(
            "Invalid endpoint-timeout value {!r}; must be > 0, using default {}",
            raw_timeout,
            DEFAULT_ENDPOINT_TIMEOUT,
        )
        return DEFAULT_ENDPOINT_TIMEOUT

    return timeout


@dataclasses.dataclass
class HCOpts:
    # BASED on the CreateOpts from gophercloud openstack.loadbalancer.v2.monitors
    # https://pkg.go.dev/github.com/gophercloud/gophercloud@v1.14.1/openstack/loadbalancer/v2/monitors#CreateOpts
    name: str

    # The type of probe, which is PING, TCP, HTTP, or HTTPS, that is
    # sent by the load balancer to verify the member state.
    type: str

    # The time, in seconds, between sending probes to members.
    delay: int

    # Maximum number of seconds for a Monitor to wait for a ping reply
    # before it times out. The value must be less than the delay value.
    timeout: int

    # Number of permissible ping failures before changing the member's
    # status to INACTIVE. Must be a number between 1 and 10.
    max_retries: int

    # Number of permissible ping failures before changing the member's
    # status to ERROR. Must be a number between 1 and 10.
    max_retries_down: Optional[int] = None

    # URI path that will be accessed if Monitor type is HTTP or HTTPS.
    url_path: Optional[str] = None

    # The HTTP method used for requests by the Monitor. If this attribute
    # is not specified, it defaults to "GET". Required for HTTP(S) types.
    http_method: Optional[str] = None

    # Expected HTTP codes for a passing HTTP(S) Monitor. You can either specify
    # a single status like "200", a range like "200-202", or a combination like
    # "200-202, 401".
    expected_codes: Optional[str] = None


def _health_monitor_name(index: int, name: str) -> str:
    return "{}-{}".format(name, index) if index > 0 else name


def _health_monitor_create_opts(
    lb_info: dict, req: HealthCheck, index: int, proto: str
) -> HCOpts:
    """
    Create health monitor options from the given request.

    Based loosely on the impl for Kubernetes Services of Loadbalancer type in openstack
    https://github.com/kubernetes/cloud-provider-openstack/blob/a031201ff26f3df433192b91df2be0e7d50acb70/pkg/openstack/loadbalancer.go#L846

    Args:
        lb_info: The load balancer information dictionary.
        req: The health check request from the loadbalancer-consumer relation.
        index: The index of the health check in the list.
        proto: The protocol of the load balancer pool.
    """
    provider = lb_info.get("provider") or ""
    opts = HCOpts(
        name=_health_monitor_name(index, lb_info["name"]),
        type=proto.upper(),
        delay=DEFAULT_HC_DELAY,
        timeout=req.interval,
        max_retries=req.retries,
    )
    if proto == "UDP":
        opts.type = HC_TYPE.UDP_CONNECT.value
    elif _can_use_http_monitor(req, provider):
        # Can use HTTP(S) monitor
        # if the path is in the request, use HTTP(S) monitor
        if req.path:
            opts.type = req.protocol.value.upper()
            opts.url_path = req.path
            opts.http_method = "GET"
            opts.expected_codes = "200-499"  # accept any 2xx, 3xx, 4xx as healthy
        else:
            # No path provided, fallback to TLS-HELLO for HTTPS or HTTP
            opts.type = HC_TYPE.TLS_HELLO.value
    elif req.protocol.value.upper() in [HC_TYPE.HTTP.value, HC_TYPE.HTTPS.value]:
        # Relation requests HTTP(s) but cannot use HTTP(S) monitor
        # Fallback to TCP
        opts.type = HC_TYPE.TCP.value

    return opts


def _can_use_http_monitor(req: HealthCheck, provider: str) -> bool:
    if provider.upper() == "OVN":
        # ovn-octavia-provider doesn't support HTTP monitors at all.
        # We got to avoid creating it with ovn.
        return False

    return req.protocol.value.startswith("http")


def update_credentials():
    """
    Update the credentials from either the config or the hook tool.

    Prefers the config so that it can be overridden.
    """
    config = hookenv.config()

    userpass_required_fields = [
        "auth_url",
        "region",
        "username",
        "password",
        "user_domain_name",
        "project_domain_name",
        "project_name",
    ]
    appcred_required_fields = [
        "auth_url",
        "region",
        "application_credential_secret",
    ]
    appcred_id_fields = [
        "application_credential_id",
        "application_credential_name",
    ]
    optional_fields = [
        "project_id",
        "endpoint_tls_ca",
        "domain_id",
        "domain_name",
        "user_domain_id",
        "project_domain_id",
        "application_credential_id",
        "application_credential_name",
        "auth_type",
    ]
    # pre-populate with empty values to avoid key and arg errors
    all_fields = (
        userpass_required_fields
        + appcred_required_fields
        + appcred_id_fields
        + optional_fields
    )
    creds_data = {field: "" for field in all_fields}

    try:
        # try to use Juju's trust feature
        try:
            log("Checking credentials-get for credentials")
            result = subprocess.run(
                ["credential-get"],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            _creds_data = yaml.safe_load(result.stdout.decode("utf8"))
            _merge_if_set(creds_data, _normalize_creds(_creds_data))
        except FileNotFoundError:
            pass  # juju trust not available
        except subprocess.CalledProcessError as e:
            if "permission denied" not in e.stderr.decode("utf8"):
                raise

        # merge in combined credentials config
        if config["credentials"]:
            try:
                log('Using "credentials" config values for credentials')
                _creds_data = b64decode(config["credentials"]).decode("utf8")
                _creds_data = json.loads(_creds_data)
                _merge_if_set(creds_data, _normalize_creds(_creds_data))
            except (
                ValueError,
                TypeError,
                binascii.Error,
                json.JSONDecodeError,
                UnicodeDecodeError,
            ) as e:
                if isinstance(e, ValueError) and str(e).startswith(
                    "unsupported auth-type"
                ):
                    raise  # handled below
                log_err("Invalid value for credentials config\n{}", format_exc())
                status.blocked("invalid value for credentials config: " "{}".format(e))
                return False

        # merge in individual config
        _merge_if_set(creds_data, _normalize_creds(config))
    except ValueError as e:
        if str(e).startswith("unsupported auth-type"):
            log_err(str(e))
            status.blocked(str(e))
            return False

    use_app_creds = (
        creds_data["auth_type"] == "v3applicationcredential"
        or creds_data["application_credential_secret"]
        or any(creds_data[k] for k in appcred_id_fields)
    )

    # Prevent ambiguous mixed-mode config: a single credential set should use
    # either userpass fields or application credential fields, not both.
    userpass_mode_fields = [
        "username",
        "password",
        "user_domain_name",
        "project_domain_name",
        "project_name",
    ]
    appcred_mode_fields = [
        "application_credential_secret",
        "application_credential_id",
        "application_credential_name",
    ]
    if any(creds_data[k] for k in userpass_mode_fields) and any(
        creds_data[k] for k in appcred_mode_fields
    ):
        msg = (
            "invalid credentials: do not mix userpass and application "
            "credential options"
        )
        log_err(msg)
        status.blocked(msg)
        return False

    if use_app_creds:
        required_fields = appcred_required_fields
        missing = [k for k in required_fields if not creds_data[k]]
        if not any(creds_data[k] for k in appcred_id_fields):
            missing.append("application_credential_id or application_credential_name")
        if missing:
            s = "s" if len(missing) > 1 else ""
            msg = "missing required credential{}: {}".format(s, ", ".join(missing))
            log_err(msg)
            status.blocked(msg)
            return False
    else:
        required_fields = userpass_required_fields

    if all(creds_data[k] for k in required_fields):
        _save_creds(creds_data)
        return True
    elif not any(
        creds_data[k] for k in userpass_required_fields + appcred_required_fields
    ):
        # no creds provided
        status.blocked(
            "missing credentials; " "grant with `juju trust` or set via config"
        )
        return False
    else:
        missing = [k for k in required_fields if not creds_data[k]]
        s = "s" if len(missing) > 1 else ""
        msg = "missing required credential{}: {}".format(s, ", ".join(missing))
        log_err(msg)
        status.blocked(msg)
        return False


def get_credentials():
    return _load_creds()


def detect_octavia():
    """
    Determine whether the underlying OpenStack is using Octavia or not.

    Returns True if Octavia is found in the region, and False otherwise.
    """
    try:
        creds = _load_creds()
        region = creds["region"]
        for catalog in _openstack("catalog", "list"):
            if catalog["Name"] == "octavia":
                for endpoint in catalog.get("Endpoints", []):
                    if endpoint["region"] == region:
                        return True
    except Exception:
        log_err("Error while trying to detect Octavia\n{}", format_exc())
        return False

    return False


def _get_relation_addresses(endpoint_name):
    try:
        network_info = hookenv.network_get(endpoint_name)
    except NotImplementedError:
        network_info = {}

    if not network_info or "ingress-addresses" not in network_info:
        # if they don't have ingress-addresses they are running a juju that
        # doesn't support spaces, so just return the private address
        return [hookenv.unit_get("private-address")]

    addresses = network_info["ingress-addresses"]

    # Need to prefer non-fan IP addresses due to various issues, e.g.
    # https://bugs.launchpad.net/charm-gcp-integrator/+bug/1822997
    # Fan typically likes to use IPs in the 240.0.0.0/4 block, so we'll
    # prioritize those last. Not technically correct, but good enough.
    try:
        sort_key = lambda a: int(a.partition(".")[0]) >= 240  # noqa: E731
        addresses = sorted(addresses, key=sort_key)
    except Exception:
        hookenv.log(format_exc())

    return addresses


def _default_subnet(members, endpoint_name):
    """Find the subnet which contains the given address."""
    if members:
        address, _ = members[0]
    elif addresses := _get_relation_addresses(endpoint_name):
        address = addresses[0]
    else:
        log_err("Unable to find addresses for relation: {}", endpoint_name)
        raise OpenStackLBError(action="create", exc=False)
    address = ip_address(address)
    for subnet_info in _openstack("subnet", "list"):
        subnet = ip_network(subnet_info["Subnet"])
        if address in subnet:
            return subnet_info["Name"]
    else:
        log_err("Unable to find subnet for {}", address)
        raise OpenStackLBError(action="create", exc=False)


def manage_loadbalancer(
    app_name,
    members,
    lb_port,
    lb_algorithm,
    lb_proto: str,
    lb_hc: Optional[HealthCheck] = None,
    endpoint_name="lb-consumers",
):
    log("Managing load balancer for {}", app_name)
    config = hookenv.config()
    subnet = config["lb-subnet"] or _default_subnet(members, endpoint_name)
    fip_net = config["lb-floating-network"]
    manage_secgrps = config["manage-security-groups"]
    lb_manager = LoadBalancer.get_or_create(
        app_name,
        str(lb_port),
        subnet,
        lb_algorithm,
        lb_proto,
        lb_hc,
        fip_net,
        manage_secgrps,
    )
    lb_manager.update_members([(addr, str(port)) for addr, port in members])
    return lb_manager


class OpenStackError(Exception):
    pass


class OpenStackLBError(OpenStackError):
    def __init__(self, action, exc=True, detail=None):
        action = (action[:-1] if action.endswith("e") else action) + "ing"
        if exc:
            log_err("Error {} loadbalancer\n{}", action, format_exc())
        self.detail = detail
        if detail:
            msg = f"Error while {action} load balancer: {detail}"
        else:
            msg = (
                "Error while {} load balancer; "
                "check credential and debug-log".format(action)
            )
        super().__init__(msg)


# Internal helpers


def _merge_if_set(dst, src):
    for k, v in src.items():
        if v:
            dst[k] = v


def _normalize_creds(creds_data):
    if "endpoint" in creds_data:
        endpoint = creds_data["endpoint"]
        region = creds_data.get("region", "")
        attrs = creds_data.get("credential", {}).get("attributes", {})
    else:
        attrs = creds_data
        endpoint = attrs.get("auth-url", "")
        region = attrs.get("region", "")

    auth_type = attrs.get("auth-type")
    if auth_type not in ("userpass", "v3password", "v3applicationcredential", None):
        raise ValueError(
            "unsupported auth-type in credentials: " "{}".format(auth_type)
        )

    ca_cert = None
    # seems like this might have changed at some point;
    # newer controllers return the latter
    trust_ca_key = {"ca-certificates", "cacertificates"} & creds_data.keys()
    if trust_ca_key:
        # see K8s commit e3c8a0ceb66816433b095c4d734663e1b1e0e4ea
        # K8s in-tree cloud provider code is not flexible enough
        # to accept multiple certs that could be provided by Juju
        # so we can grab the first one only and hope it is the
        # right one
        ca_certificates = creds_data[trust_ca_key.pop()]
        if ca_certificates:
            ca_cert = ca_certificates[0]
    elif "endpoint-tls-ca" in creds_data:
        ca_cert = creds_data["endpoint-tls-ca"]

    # interface expects it b64 encoded; that seems unnecessary,
    # but we should ensure that it follows the interface docs
    if ca_cert:
        ca_cert = ca_cert.encode("utf8")  # b64 deals with bytes
        if _is_base64(ca_cert):
            ca_cert = b64decode(ca_cert)
        ca_cert = b64encode(ca_cert)  # ensure is encoded
        ca_cert = ca_cert.decode("utf8")  # relations deal with strings

    return dict(
        auth_url=endpoint,
        region=region,
        username=attrs.get("username"),
        password=attrs.get("password"),
        application_credential_id=attrs.get("application-credential-id"),
        application_credential_name=attrs.get("application-credential-name"),
        application_credential_secret=attrs.get("application-credential-secret"),
        auth_type=auth_type,
        user_domain_name=attrs.get("user-domain-name"),
        user_domain_id=attrs.get("user-domain-id"),
        domain_name=attrs.get("domain-name"),
        domain_id=attrs.get("domain-id"),
        project_domain_name=attrs.get("project-domain-name"),
        project_domain_id=attrs.get("project-domain-id"),
        project_id=attrs.get("project-id") or attrs.get("tenant-id"),
        project_name=attrs.get("project-name") or attrs.get("tenant-name"),
        endpoint_tls_ca=ca_cert,
        version=_determine_version(attrs, endpoint, ca_cert),
    )


def _save_creds(creds_data):
    kv().set("charm.openstack.full-creds", creds_data)


def get_creds_and_reformat():
    creds = _load_creds()
    formatted_creds = {}
    auth_url_parsed = urlparse(creds["auth_url"])

    formatted_creds["auth_protocol"] = auth_url_parsed.scheme
    formatted_creds["credentials_protocol"] = auth_url_parsed.scheme
    formatted_creds["auth_host"] = auth_url_parsed.hostname
    formatted_creds["credentials_host"] = auth_url_parsed.hostname
    formatted_creds["auth_port"] = auth_url_parsed.port
    formatted_creds["credentials_port"] = auth_url_parsed.port
    formatted_creds["api_version"] = creds["version"]
    return formatted_creds


def _load_creds():
    return kv().get("charm.openstack.full-creds")


@lru_cache(maxsize=1)
def cached_openstack_proxied() -> dict[str, str]:
    with openstack_proxied({}) as proxied:
        return {**proxied}


@contextmanager
def openstack_proxied(env: Env) -> Generator[Env, None, None]:
    """
    Context manager to set the proxy environment variables for the OpenStack
    client. This is used to ensure that the OpenStack client can access the
    OpenStack API through the proxy.

    Arguments:
        env: The environment variables to update to reach the OpenStack API.
             This can be a dictionary or os._Environ object.

    Yields:
        A dictionary with the updated environment variables.
    """
    config = hookenv.config()
    enabled = bool(config.get("web-proxy-enable"))
    with charms.proxylib.environ(env, enabled=enabled) as proxy_env:
        if err := proxy_env.error:
            log_err("Error while getting proxy settings: {}", err)
            status.blocked(err)
        yield {**env}


def _run_with_creds(*args):
    creds = _load_creds()
    env = {
        "PATH": os.pathsep.join(["/snap/bin", os.environ["PATH"]]),
        "OS_AUTH_URL": creds["auth_url"],
        "OS_REGION_NAME": creds["region"],
    }

    if creds.get("application_credential_secret") and (
        creds.get("application_credential_id")
        or creds.get("application_credential_name")
    ):
        env["OS_AUTH_TYPE"] = "v3applicationcredential"
        env["OS_APPLICATION_CREDENTIAL_SECRET"] = creds["application_credential_secret"]
        if creds.get("application_credential_id"):
            env["OS_APPLICATION_CREDENTIAL_ID"] = creds["application_credential_id"]
        if creds.get("application_credential_name"):
            env["OS_APPLICATION_CREDENTIAL_NAME"] = creds["application_credential_name"]
    else:
        env.update(
            {
                "OS_USERNAME": creds["username"],
                "OS_PASSWORD": creds["password"],
                "OS_USER_DOMAIN_NAME": creds["user_domain_name"],
                "OS_PROJECT_NAME": creds["project_name"],
                "OS_PROJECT_DOMAIN_NAME": creds["project_domain_name"],
            }
        )

    _cred_to_o7k_env = {
        "domain_id": "OS_DOMAIN_ID",
        "domain_name": "OS_DOMAIN_NAME",
        "project_domain_id": "OS_PROJECT_DOMAIN_ID",
        "project_id": "OS_PROJECT_ID",
        "user_domain_id": "OS_USER_DOMAIN_ID",
        "version": "OS_IDENTITY_API_VERSION",
    }
    for k, v in _cred_to_o7k_env.items():
        if found := creds.get(k):
            # keys should always be added by _normalize_creds, but its value
            # might be empty in which case we shouldn't set the env vars
            env[v] = found
    if creds["endpoint_tls_ca"]:
        ca_cert = b64decode(creds["endpoint_tls_ca"].encode("utf8"))
        CA_CERT_FILE.parent.mkdir(parents=True, exist_ok=True)
        CA_CERT_FILE.write_text(ca_cert.decode("utf8") + "\n")
    if CA_CERT_FILE.exists():
        env["OS_CACERT"] = str(CA_CERT_FILE)

    with openstack_proxied(env) as proxy_env:
        result = subprocess.run(
            args,
            env=proxy_env,
            check=True,
            stdout=subprocess.PIPE,
            timeout=_endpoint_timeout(),
        )
    return result.stdout.decode("utf8")


def _openstack(*args, yaml_output=True):
    if yaml_output:
        output = _run_with_creds("openstack", *args, "--format=yaml")
    else:
        output = _run_with_creds("openstack", *args)

    return yaml.safe_load(output)


def _neutron(*args):
    output = _run_with_creds("neutron", *args, "--format=yaml")
    return yaml.safe_load(output)


@contextlib.contextmanager
def _ca_cert_temp(ca_cert):
    if ca_cert:
        ca_cert = b64decode(ca_cert.encode("utf8"))
        with tempfile.NamedTemporaryFile() as ca_file:
            ca_file.write(ca_cert + b"\n")
            ca_file.flush()
            yield ca_file.name
    else:
        yield None


def _determine_version(attrs, endpoint, endpoint_tls_ca):
    if attrs.get("version"):
        return str(attrs["version"])

    url_ver = re.search(r"/v?(\d+(.\d+)?)/?$", endpoint)
    if url_ver:
        return url_ver.group(1)

    version = None

    with _ca_cert_temp(endpoint_tls_ca) as ca_file:
        try:
            with openstack_proxied(os.environ):
                with urlopen(
                    endpoint, cafile=ca_file, timeout=_endpoint_timeout()
                ) as fp:
                    info = json.loads(fp.read(600).decode("utf8"))
                    version = str(info["version"]["id"]).split(".")[0].lstrip("v")
        except (
            HTTPError,
            json.JSONDecodeError,
            UnicodeDecodeError,
            KeyError,
            ValueError,
            TimeoutError,
        ) as e:
            log_err("Failed to determine API version: {}", e)
    return version


def _is_base64(s):
    """
    Verify is the utf8 encoded string is base64 encoded or not
    """
    try:
        s = s.replace(b"\n", b"")
        return b64encode(b64decode(s)) == s
    except Exception:
        return False


def get_all_cached_lbs():
    """Get all cached loadbalancer."""
    return kv().getrange("{}.".format(CACHED_LB_PREFIX))


class LoadBalancer:
    """
    Base class for wrapper around the OpenStack CLI.
    """

    octavia_available = None

    @classmethod
    def get_or_create(
        cls, app_name, port, subnet, algorithm, proto, hc, fip_net, manage_secgrps
    ):
        """
        Create a client instance for the given LB.

        Returns the proper subclass depending on whether Octavia is available.
        """
        lb = cls(app_name, port, subnet, algorithm, proto, hc, fip_net, manage_secgrps)
        if not lb.is_created:
            try:
                lb.create()
            except subprocess.CalledProcessError:
                raise OpenStackLBError(action="create")
        return lb

    @classmethod
    def load_from_cached(cls, cached_info):
        """Load loadbalancer from cached information."""
        if not cached_info:
            raise OpenStackLBError(action="load")

        return cls(
            cached_info["app_name"],
            cached_info["port"],
            cached_info["subnet"],
            cached_info["algorithm"],
            cached_info.get("proto") or DEFAULT_PROTOCOL,
            None,
            cached_info["fip_net"],
            cached_info["manage_secgrps"],
        )

    def __init__(
        self, app_name, port, subnet, algorithm, proto, hc, fip_net, manage_secgrps
    ):
        self.app_name = app_name
        self.port = port
        self.subnet = subnet
        self.algorithm = algorithm
        self.proto = proto
        self.hc = hc or DEFAULT_HC_REQ
        self.fip_net = fip_net
        self.manage_secgrps = manage_secgrps
        self.sg_id = None
        self.member_sg_id = None
        self.fip = None
        self.address = None
        self.members = set()
        self.sg_members = set()
        self.is_created = False
        self._impl = self._get_impl()
        # cache this since we access it multiple times
        self.is_port_sec_enabled = self._impl.get_port_sec_enabled()
        self._try_load_cached_info()

    @property
    def key(self):
        return "{}.{}".format(CACHED_LB_PREFIX, self.name)

    @property
    def name(self):
        return "openstack-integrator-{}-{}".format(MODEL_SHORT_ID, self.app_name)

    def get_all(self):
        lbs = []
        for lb in self._impl.list_loadbalancers():
            if lb["name"].startswith("openstack-integrator-{}".format(MODEL_SHORT_ID)):
                lbs.append(lb)

        return lbs

    def _get_impl(self):
        cls = type(self)
        if cls.octavia_available is None:
            cls.octavia_available = detect_octavia()
        if cls.octavia_available:
            return OctaviaLBImpl(
                self.name,
                self.port,
                self.subnet,
                self.algorithm,
                self.proto,
                self.fip_net,
                self.manage_secgrps,
            )
        else:
            return NeutronLBImpl(
                self.name,
                self.port,
                self.subnet,
                self.algorithm,
                self.proto,
                self.fip_net,
                self.manage_secgrps,
            )

    def create(self):
        """
        Create this loadbalancer for the first time.
        """
        # we may have a partially created LB, so we need to check
        # whether we successfully got past creating the LB itself, or
        # even if the partial-LB was manually cleaned up by the operator
        lb_info = self._find("load balancers", self._impl.list_loadbalancers())
        if lb_info:
            # list doesn't contain all of the info we need
            lb_info = self._impl.show_loadbalancer()
            log("Found existing load balancer {} ({})", self.name, lb_info["id"])
        else:
            lb_info = self._impl.create_loadbalancer()
            log("Created load balancer {} ({})", self.name, lb_info["id"])
            self._wait_lb_not_pending()
        self.address = lb_info["vip_address"]

        if self.manage_secgrps:
            sg_id = self._impl.find_secgrp(self.name)
            if sg_id:
                log("Found existing security group {} ({})", self.name, sg_id)
            else:
                sg_id = self._impl.create_secgrp(self.name)
                log("Created security group {} ({})", self.name, sg_id)
                self.sg_id = sg_id
                if self.is_port_sec_enabled:
                    self._impl.set_port_secgrp(lb_info["vip_port_id"], sg_id)
                    log(
                        "Added security group {} ({}) to port {}",
                        self.name,
                        sg_id,
                        lb_info["vip_port_id"],
                    )
                    self._wait_lb_not_pending()
        else:
            sg_id = self._impl.find_secgrp("default")
            if not sg_id:
                log_err("Unable to find default security group")
                raise OpenStackLBError(action="create", exc=False)
            log("Using default security group ({})", sg_id)

        if not self._find_matching_sg_rule(sg_id, self.address, self.port):
            # NOTE: we can only access/modify the SG if it was created by us.
            # If using Octavia the SG will have been created by Octavia and
            # therefore only an admin or Octavia itself can access it.
            if self.sg_id:
                subnet_cidr = self._impl.get_subnet_cidr(self.subnet)
                self._impl.create_sg_rule(sg_id, subnet_cidr, self.port)
                log(
                    "Added rule for {}:{} to security group {} ({})",
                    self.address,
                    self.port,
                    self.name,
                    sg_id,
                )
            else:
                log("Unable to modify SG created by Octavia.")
        else:
            log(
                "Found matching rule for {}:{} on security group {} ({})",
                self.address,
                self.port,
                self.name,
                sg_id,
            )

        if not self._find("listeners", self._impl.list_listeners()):
            self._impl.create_listener()
            log("Created listener for {}:{}", self.address, self.port)
            self._wait_lb_not_pending()
        else:
            log("Found existing listener for {}:{}", self.address, self.port)

        if not self._find("pools", self._impl.list_pools()):
            self._impl.create_pool()
            log("Created pool {} using {}", self.name, self.algorithm)
            self._wait_lb_not_pending()
            self._wait_pool_not_pending()
        else:
            log("Found existing pool {}", self.name)

        if self.fip_net:
            for fip in self._impl.list_fips():
                # why are these keys so inconsistent? :(
                if fip["Fixed IP Address"] == self.address:
                    self.fip = fip["Floating IP Address"]
                    log("Found existing FIP for {} -> {}", self.fip, self.address)
                    break
            else:
                self.fip = self._impl.create_fip(self.address, lb_info["vip_port_id"])
                log("Created FIP for {} -> {}", self.fip, self.address)

        self.members = self._impl.list_members()
        if self.members:
            log("Found existing members: {}", self.members)

        if self.is_port_sec_enabled:
            self._create_member_sg()

        lb_healthmonitor_info = self._find(
            "loadbalancer healthmonitors", self._impl.list_healthmonitors()
        )
        if lb_healthmonitor_info:
            log("Found loadbalancer healthmonitor: {}", lb_healthmonitor_info)
        else:
            lb_healthmonitor_info = self._impl.create_healthmonitor(self.hc, 0)
            # check if created; some backends don't support it
            if lb_healthmonitor_info:
                log(
                    "Created loadbalancer healthmonitor {} ({})",
                    self.name,
                    lb_healthmonitor_info["id"],
                )

        self._update_cached_info()
        self.is_created = True

    def _wait_not_pending(self, show_func):
        lb_status = None
        for _ in range(30):
            lb_status = show_func()["provisioning_status"]
            if not lb_status.startswith("PENDING_"):
                log("Load balancer {} is not PENDING_ status: {}", self.name, lb_status)
                break
            sleep(2)

        if lb_status != "ACTIVE":
            log_err(
                "Invalid status when creating load balancer {}: {}",
                self.name,
                lb_status,
            )
            raise OpenStackLBError(
                action=("update" if self.is_created else "create"), exc=False
            )

    def _wait_lb_not_pending(self):
        self._wait_not_pending(self._impl.show_loadbalancer)

    def _wait_pool_not_pending(self):
        if not isinstance(self._impl, NeutronLBImpl):
            self._wait_not_pending(self._impl.show_pool)

    def _find_matching_sg_rule(self, sg_id, address, port):
        address = ip_address(address)
        port = int(port)
        for rule in self._impl.list_sg_rules(sg_id):
            if rule["Port Range"]:
                port_min, port_max = rule["Port Range"].split(":")
                port_match = int(port_min) <= int(port) <= int(port_max)
            else:
                port_match = True
            ip_match = address in ip_network(rule["IP Range"] or "0.0.0.0/0")
            if port_match and ip_match:
                return True
        return False

    def _find(self, description, items):
        """
        Find the single item from the list whose 'name' field matches our
        name.  The description is used for the error message.
        """
        results = []
        for item in items:
            if item["name"] == self.name:
                results.append(item)
        if len(results) > 1:
            log_err("Multiple {} found: {}", description, self.name)
            raise OpenStackLBError(action="create", exc=False)
        return results[0] if results else None

    def update_members(self, members):
        """
        Add or remove members to the load balancer to match the given set.
        """
        members = set(members)
        # prime the members cache before update of pre-existing LB lp#1959720
        if not self.members:
            self.members = self._impl.list_members()
        if self.members == members and members <= self.sg_members:
            return

        current_members = set(self.members)
        failures = {}
        try:
            removed_members = self.members - members
            for member in removed_members:
                self._impl.delete_member(member)
                current_members.discard(member)
                self.sg_members.discard(member)
                log("Removed member: {}", member)
                self._wait_pool_not_pending()

            added_members = members - self.members
            for member in added_members:
                self._impl.create_member(member)
                current_members.add(member)
                log("Added member: {}", member)
                self._wait_pool_not_pending()

            for member in sorted(members - self.sg_members):
                if (reason := self._reconcile_member_sg(member)) is None:
                    self.sg_members.add(member)
                else:
                    failures[member] = reason
        except subprocess.CalledProcessError:
            raise OpenStackLBError(action="update")
        finally:
            self.members = current_members
            self._update_cached_info()

        if failures:
            detail = "; ".join(
                f"{addr}:{port}: {reason}"
                for (addr, port), reason in sorted(failures.items())
            )
            raise OpenStackLBError(action="member-add", exc=False, detail=detail)

    def _create_member_sg(self):
        member_sg_name = self.name + "-members"
        member_sg_id = self._impl.find_secgrp(member_sg_name)
        if member_sg_id:
            log("Found existing security group {} ({})", member_sg_name, member_sg_id)
        else:
            member_sg_id = self._impl.create_secgrp(member_sg_name)
            log("Created security group {} ({})", member_sg_name, member_sg_id)
        self.member_sg_id = member_sg_id

    def _reconcile_member_sg(self, member) -> Optional[str]:
        addr, port = member
        try:
            port_id = self._impl.find_port(addr)
        except OpenStackLBError as e:
            log_err(str(e))
            return e.detail or str(e)
        if not port_id:
            log_err(f"Unable to find port for {addr=} {port=}")
            return f"no Neutron port found for {addr}"
        port_info = _openstack("port", "show", port_id)
        if port_info.get("port_security_enabled") is False:
            log(
                "Port {} for {} has port security disabled; skipping member SG",
                port_id,
                addr,
            )
            return None
        if not self.member_sg_id:
            self._create_member_sg()
        if self.member_sg_id not in port_info["security_group_ids"]:
            self._impl.set_port_secgrp(port_id, self.member_sg_id)
        if not self._find_matching_sg_rule(self.member_sg_id, self.address, port):
            subnet_cidr = self._impl.get_subnet_cidr(self.subnet)
            self._impl.create_sg_rule(self.member_sg_id, subnet_cidr, port)
        return None

    def delete(self):
        """Delete this loadbalancer and all of its resources."""
        try:
            self._impl.delete_loadbalancer()
            self._remove_cached_info()
        except subprocess.CalledProcessError:
            raise OpenStackLBError(action="delete")

    def _try_load_cached_info(self):
        info = kv().get(self.key)
        if info:
            self.sg_id = info["sg_id"]
            self.fip = info["fip"]
            self.address = info["address"]
            self.members = {tuple(m) for m in info["members"]}
            # handle upgrade from before protocol was cached
            # This supports the case where prior LBs were created
            # with HTTPS as the protocol even if the requested protocol
            # was UDP or TCP.
            self.proto = info.get("proto") or DEFAULT_PROTOCOL
            self.member_sg_id = info.get("member_sg_id")
            self.sg_members = {tuple(m) for m in info.get("sg_members", [])}
            self.is_created = True

    def _update_cached_info(self):
        kv().set(
            self.key,
            {
                "app_name": self.app_name,
                "port": self.port,
                "subnet": self.subnet,
                "algorithm": self.algorithm,
                "proto": self.proto,
                "fip_net": self.fip_net,
                "manage_secgrps": self.manage_secgrps,
                "sg_id": self.sg_id,
                "member_sg_id": self.member_sg_id,
                "fip": self.fip,
                "address": self.address,
                "members": list(self.members),
                "sg_members": list(self.sg_members),
            },
        )

    def _remove_cached_info(self):
        kv().unset(self.key)


class BaseLBImpl:
    def __init__(self, name, port, subnet, algorithm, proto, fip_net, manage_secgrps):
        self.name = name
        self.port = port
        self.subnet = subnet
        self.algorithm = algorithm
        self.proto = proto
        self.fip_net = fip_net
        self.manage_secgrps = manage_secgrps

    def find_secgrp(self, name):
        secgrps = {sg["Name"]: sg for sg in _openstack("security", "group", "list")}
        return secgrps.get(name, {}).get("ID")

    def create_secgrp(self, name):
        sg_info = _openstack("security", "group", "create", name)
        return sg_info["id"]

    def delete_secgrp(self, sg_id):
        _openstack("security", "group", "delete", sg_id)

    def list_sg_rules(self, sg_id):
        return _openstack(
            "security", "group", "rule", "list", sg_id, "--ingress", "--protocol=tcp"
        )

    def create_sg_rule(self, sg_id, address, port):
        _openstack(
            "security",
            "group",
            "rule",
            "create",
            "--ingress",
            "--protocol",
            "tcp",
            "--remote-ip",
            address,
            "--dst-port",
            str(port),
            sg_id,
        )

    def get_port_sec_enabled(self):
        subnet_info = _openstack("subnet", "show", self.subnet)
        network_info = _openstack("network", "show", subnet_info["network_id"])
        return network_info["port_security_enabled"]

    def set_port_secgrp(self, port_id, sg_id):
        _openstack("port", "set", "--security-group", sg_id, port_id, yaml_output=False)

    def list_fips(self):
        return _openstack("floating", "ip", "list", "--network", self.fip_net)

    def create_fip(self, address, port_id):
        fip = _openstack(
            "floating",
            "ip",
            "create",
            "--fixed-ip-address",
            address,
            "--port",
            port_id,
            self.fip_net,
        )
        return fip["floating_ip_address"]

    def delete_fip(self, fip):
        _openstack("floating", "ip", "delete", fip)

    def _port_has_subnet(self, port_info: dict, subnet_id: str) -> bool:
        fixed_ips = (
            port_info.get("Fixed IP Addresses") or port_info.get("fixed_ips") or []
        )
        return any(ip.get("subnet_id") == subnet_id for ip in fixed_ips)

    def find_port(self, address) -> Optional[str]:
        ports = (
            _openstack(
                "port",
                "list",
                "--fixed-ip",
                f"ip-address={address}",
            )
            or []
        )
        if not ports:
            return None
        if len(ports) == 1:
            return ports[0].get("ID")
        subnet_id = self.subnet
        on_lb_subnet = [p for p in ports if self._port_has_subnet(p, subnet_id)]
        if not on_lb_subnet:
            subnet_id = _openstack("subnet", "show", self.subnet)["id"]
            on_lb_subnet = [p for p in ports if self._port_has_subnet(p, subnet_id)]
        if len(on_lb_subnet) == 1:
            return on_lb_subnet[0].get("ID")
        port_ids = [p.get("ID") for p in ports]
        raise OpenStackLBError(
            action="member-add",
            exc=False,
            detail=f"ambiguous Neutron ports for {address}: {port_ids}",
        )

    def get_subnet_cidr(self, name):
        return _openstack(
            "subnet", "show", name, "-c", "cidr", "-f", "value", yaml_output=False
        )

    def list_loadbalancers(self):
        raise NotImplementedError()

    def create_loadbalancer(self):
        raise NotImplementedError()

    def show_loadbalancer(self):
        raise NotImplementedError()

    def delete_loadbalancer(self):
        raise NotImplementedError()

    def list_listeners(self):
        raise NotImplementedError()

    def create_listener(self):
        raise NotImplementedError()

    def delete_listener(self):
        raise NotImplementedError()

    def list_pools(self):
        raise NotImplementedError()

    def show_pool(self):
        raise NotImplementedError()

    def create_pool(self):
        raise NotImplementedError()

    def delete_pool(self):
        raise NotImplementedError()

    def list_members(self):
        raise NotImplementedError()

    def create_member(self, member):
        raise NotImplementedError()

    def delete_member(self, member):
        raise NotImplementedError()

    def create_healthmonitor(self, req: HealthCheck, index: int):
        raise NotImplementedError()

    def list_healthmonitors(self) -> list:
        raise NotImplementedError()


class OctaviaLBImpl(BaseLBImpl):
    """
    Subclass with implementations specific to Octavia-enabled clouds.
    """

    def list_loadbalancers(self):
        return _openstack("loadbalancer", "list")

    def create_loadbalancer(self):
        return _openstack(
            "loadbalancer",
            "create",
            "--name",
            self.name,
            "--vip-subnet-id",
            self.subnet,
        )

    def show_loadbalancer(self):
        return _openstack("loadbalancer", "show", self.name)

    def delete_loadbalancer(self):
        _openstack("loadbalancer", "delete", "--cascade", self.name, yaml_output=False)

    def list_listeners(self):
        return _openstack("loadbalancer", "listener", "list")

    def create_listener(self):
        return _openstack(
            "loadbalancer",
            "listener",
            "create",
            "--name",
            self.name,
            "--protocol",
            self.proto.upper(),
            "--protocol-port",
            self.port,
            self.name,
        )

    def delete_listener(self):
        _openstack("loadbalancer", "listener", "delete", self.name)

    def list_pools(self):
        return _openstack("loadbalancer", "pool", "list")

    def show_pool(self):
        return _openstack("loadbalancer", "pool", "show", self.name)

    def create_pool(self):
        return _openstack(
            "loadbalancer",
            "pool",
            "create",
            "--name",
            self.name,
            "--listener",
            self.name,
            "--lb-algorithm",
            self.algorithm,
            "--protocol",
            self.proto.upper(),
        )

    def delete_pool(self):
        _openstack("loadbalancer", "pool", "delete", self.name)

    def list_members(self):
        # use of "str" wrapper for the port values matches incoming port values
        # from charm.  Strings are required for Openstack API compatibility.
        return {
            (m["address"], str(m["protocol_port"]))
            for m in _openstack("loadbalancer", "member", "list", self.name)
        }

    def create_member(self, member):
        addr, port = member
        log(f"Creating lb member {addr}:{port} on {self.subnet} {self.name}")
        _openstack(
            "loadbalancer",
            "member",
            "create",
            "--name",
            addr,
            "--address",
            addr,
            "--protocol-port",
            port,
            "--subnet-id",
            self.subnet,
            self.name,
        )

    def delete_member(self, member):
        addr, _ = member
        _openstack(
            "loadbalancer", "member", "delete", self.name, addr, yaml_output=False
        )

    def create_healthmonitor(self, req: HealthCheck, index: int):
        """
        Create a health monitor based on the LB requested from the relation.
        Don't need a 'delete_healthmonitor',
        because this will be cleaned up by openstack automatically on lb deletion.
        """
        lb_info = self.show_loadbalancer()
        opts = _health_monitor_create_opts(lb_info, req, index, self.proto)

        build_args = [
            "--delay",
            str(opts.delay),
            "--max-retries",
            str(opts.max_retries),
            "--timeout",
            str(opts.timeout),
            "--type",
            opts.type,
        ]
        if path := opts.url_path:
            build_args.extend(["--url-path", path])
        if http_method := opts.http_method:
            build_args.extend(["--http-method", http_method])
        if expected_codes := opts.expected_codes:
            build_args.extend(["--expected-codes", expected_codes])

        return _openstack(
            "loadbalancer",
            "healthmonitor",
            "create",
            *build_args,
            "--name",
            opts.name,
            self.name,  # name of the pool
        )

    def list_healthmonitors(self) -> list:
        return _openstack("loadbalancer", "healthmonitor", "list")


class NeutronLBImpl(BaseLBImpl):
    """
    Subclass with implementations specific to non-Octavia-enabled clouds.
    """

    def list_loadbalancers(self):
        return _neutron("lbaas-loadbalancer-list")

    def create_loadbalancer(self):
        return _neutron("lbaas-loadbalancer-create", "--name", self.name, self.subnet)

    def show_loadbalancer(self):
        return _neutron("lbaas-loadbalancer-show", self.name)

    def delete_loadbalancer(self):
        for fip in self.list_fips():
            self.delete_fip(fip)

        for member in self.list_members():
            self.delete_member(member)

        self.delete_pool()
        self.delete_listener()
        if self.manage_secgrps:
            sg_id = self.find_secgrp(self.name)
            self.delete_secgrp(sg_id)

        return _neutron("lbaas-loadbalancer-delete", self.name)

    def list_listeners(self):
        return _neutron("lbaas-listener-list")

    def create_listener(self):
        return _neutron(
            "lbaas-listener-create",
            "--name",
            self.name,
            "--protocol",
            self.proto.upper(),
            "--protocol-port",
            self.port,
            "--loadbalancer",
            self.name,
        )

    def delete_listener(self):
        _neutron("lbaas-listener-delete", self.name)

    def list_pools(self):
        return _neutron("lbaas-pool-list")

    def show_pool(self):
        return _neutron("lbaas-pool-show", self.name)

    def create_pool(self):
        return _neutron(
            "lbaas-pool-create",
            "--name",
            self.name,
            "--listener",
            self.name,
            "--lb-algorithm",
            self.algorithm,
            "--protocol",
            self.proto.upper(),
        )

    def delete_pool(self):
        _neutron("lbaas-pool-delete", self.name)

    def list_members(self):
        # use of "str" wrapper for the port values matches incoming values
        # from charm.  Strings are required for Openstack API compatibility.
        return {
            (m["address"], str(m["protocol_port"]))
            for m in _neutron("lbaas-member-list", self.name)
        }

    def create_member(self, member):
        addr, port = member
        _neutron(
            "lbaas-member-create",
            "--name",
            addr,
            "--address",
            addr,
            "--protocol-port",
            port,
            "--subnet",
            self.subnet,
            self.name,
        )

    def delete_member(self, member):
        addr, _ = member
        _neutron("lbaas-member-delete", addr, self.name)

    def create_healthmonitor(self, req: HealthCheck, index: int):
        """not implemented for neutron"""
        return

    def list_healthmonitors(self) -> list:
        """not implemented for neutron"""
        return []
