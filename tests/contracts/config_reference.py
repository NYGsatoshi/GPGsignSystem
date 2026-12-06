"""Reference local-config validation. Never opens a remote or signs anything."""
from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
import re
from urllib.parse import urlsplit, urlunsplit

from jsonschema import Draft202012Validator
import yaml
from yaml.tokens import AliasToken, AnchorToken, TagToken

ROOT = Path(__file__).resolve().parents[2]
MAX_BYTES = 1_048_576


class ConfigError(ValueError):
    pass


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if not isinstance(key, str) or key in result or key == "<<":
            raise ConfigError("duplicate, non-string or merge key")
        result[key] = value
    return result


class StrictYamlLoader(yaml.SafeLoader):
    pass


# JSON scalar resolution, independent of PyYAML's legacy YAML 1.1 booleans.
StrictYamlLoader.yaml_implicit_resolvers = {
    key: [(tag, rx) for tag, rx in values if tag not in {
        "tag:yaml.org,2002:bool", "tag:yaml.org,2002:int",
        "tag:yaml.org,2002:float", "tag:yaml.org,2002:timestamp",
        "tag:yaml.org,2002:null", "tag:yaml.org,2002:merge",
    }] for key, values in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
StrictYamlLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"), list("tf"))
StrictYamlLoader.add_implicit_resolver(
    "tag:yaml.org,2002:int", re.compile(r"^(?:0|[1-9][0-9]*)$"), list("0123456789"))
StrictYamlLoader.add_implicit_resolver(
    "tag:yaml.org,2002:null", re.compile(r"^null$"), ["n"])


def _yaml_mapping(loader, node, deep=False):
    return _pairs((loader.construct_object(k, deep=deep),
                   loader.construct_object(v, deep=deep)) for k, v in node.value)


StrictYamlLoader.add_constructor("tag:yaml.org,2002:map", _yaml_mapping)


def _check_shape(value, depth=1):
    if depth > 32:
        raise ConfigError("configuration depth")
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str) or not key.isascii():
                raise ConfigError("ASCII member names required")
            _check_shape(child, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _check_shape(child, depth + 1)
    elif isinstance(value, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ConfigError("invalid Unicode scalar")
    elif type(value) is int:
        if not 0 <= value <= (1 << 53) - 1:
            raise ConfigError("integer range")
    elif value is not None and type(value) is not bool:
        raise ConfigError("unsupported scalar")


def load(data: bytes, kind="json"):
    if len(data) > MAX_BYTES or data.startswith(b"\xef\xbb\xbf"):
        raise ConfigError("configuration size or BOM")
    try:
        text = data.decode("utf-8", errors="strict")
        if kind == "json":
            def no_float(_):
                raise ConfigError("floating-point/constant forbidden")
            def integer(token):
                if token == '-0':
                    raise ConfigError('negative zero forbidden')
                return int(token)
            value = json.loads(text, object_pairs_hook=_pairs,
                               parse_float=no_float, parse_constant=no_float,
                               parse_int=integer)
        elif kind == "yaml":
            # Inspect tokens before construction so aliases cannot cause expansion.
            count = 0
            for token in yaml.scan(text):
                count += 1
                if count > 50_000 or isinstance(token, (AliasToken, AnchorToken, TagToken)):
                    raise ConfigError("YAML aliases/anchors/tags or token budget")
            value = yaml.load(text, Loader=StrictYamlLoader)
        else:
            raise ConfigError("unsupported file kind")
        _check_shape(value)
        return value
    except (UnicodeError, json.JSONDecodeError, yaml.YAMLError, RecursionError) as exc:
        raise ConfigError("invalid configuration syntax") from exc


def seconds(value):
    match = re.fullmatch(r"([1-9][0-9]*)(s|m|h|d)", value)
    if not match:
        raise ConfigError("invalid duration")
    return int(match[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]


def endpoint_identity(locator):
    if re.fullmatch(r"[A-Za-z]:[\\/].+", locator) or locator.startswith("/"):
        # Runtime additionally checks actual canonical path/file identity and ACLs.
        if "\x00" in locator or any(p == ".." for p in re.split(r"[\\/]", locator)):
            raise ConfigError("local path traversal")
        # Never change case of an actual locator (case-sensitive POSIX paths).
        return "local:" + locator.replace("\\", "/").rstrip("/")
    try:
        p = urlsplit(locator)
    except ValueError as exc:
        raise ConfigError("invalid endpoint URL") from exc
    if (p.scheme not in {"https", "ssh"} or not p.hostname or p.password is not None
            or '?' in locator or '#' in locator or not p.path or p.path == "/"
            or (p.scheme == "https" and p.username is not None)
            or any(ord(c) <= 32 or ord(c) >= 127 for c in locator)
            or '%' in locator or '\\' in locator):
        raise ConfigError("unapproved or credential-bearing endpoint")
    try:
        port = p.port
    except ValueError as exc:
        raise ConfigError("endpoint port") from exc
    host = p.hostname.lower()
    if ":" in host:
        host = "[" + host + "]"
    user = (p.username + "@") if p.username is not None else ""
    authority = user + host
    if port is not None and port != {"https": 443, "ssh": 22}[p.scheme]:
        authority += ":" + str(port)
    if any(part in {".", ".."} for part in p.path.split("/")):
        raise ConfigError("endpoint path traversal")
    return urlunsplit((p.scheme, authority, p.path.rstrip("/"), "", ""))


def ref_pattern(value):
    full = value if value.startswith("refs/heads/") else "refs/heads/" + value
    wildcard = full.endswith("*")
    if full.count("*") != int(wildcard):
        raise ConfigError("only one terminal wildcard permitted")
    test = full[:-1] + "probe" if wildcard else full
    if (not test.startswith("refs/heads/") or len(test.encode()) > 1024
            or test.endswith(("/", ".")) or ".." in test or "@{" in test or "//" in test
            or re.search(r"[\x00-\x20\x7f~^:?*\[\\]", test)
            or any(p.startswith(".") or p.endswith(".lock") for p in test.split("/"))):
        raise ConfigError("invalid head ref")
    return full


def overlaps(a, b):
    # Conservative lexical namespace intersection; reject ambiguous/cyclic routes.
    if a.endswith("*") and b.endswith("*"):
        return a[:-1].startswith(b[:-1]) or b[:-1].startswith(a[:-1])
    if a.endswith("*"):
        return b.startswith(a[:-1]) and len(b) > len(a) - 1
    if b.endswith("*"):
        return overlaps(b, a)
    return a == b


def namespace_conflict(a, b):
    """Also reject ref-as-directory conflicts, beyond matching the same ref."""
    if overlaps(a, b):
        return True
    aa, bb = a.removesuffix('*').rstrip('/'), b.removesuffix('*').rstrip('/')
    return aa.startswith(bb + '/') or bb.startswith(aa + '/') or aa == bb


def _exact_lexical_fields(config):
    """Use whole-string matching; regex '$' alone can admit a final newline."""
    aliases = []
    people = []
    for collection in ["signingProfiles", "identityProfiles", "repositories"]:
        aliases.extend(item["id"] for item in config[collection])
    for profile in config["signingProfiles"]:
        for name in ["fingerprint", "signingSubkeyFingerprint"]:
            if name in profile and not re.fullmatch(r"(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})", profile[name]):
                raise ConfigError("invalid complete fingerprint")
    for identity in config["identityProfiles"]:
        people.append(identity["committer"])
        people.extend(identity["allowedAuthors"])
        if "dcoIdentity" in identity:
            people.append(identity["dcoIdentity"])
    for repository in config["repositories"]:
        aliases.extend([repository["signingProfile"], repository["identityProfile"]])
        for role in ["source", "destination", "upstream"]:
            if role in repository and "credentialRef" in repository[role]:
                aliases.append(repository[role]["credentialRef"])
        for override in repository.get("overrides", []):
            aliases.extend(override[field] for field in ["signingProfile", "identityProfile"] if field in override)
    if any(not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", alias) for alias in aliases):
        raise ConfigError("invalid complete alias")
    for person in people:
        if (not re.fullmatch(r"[^<>\x00-\x1f\x7f]+", person["name"])
                or not re.fullmatch(r"[^<> \x00-\x1f\x7f]+@[^<> \x00-\x1f\x7f]+", person["email"])):
            raise ConfigError("invalid complete identity")


def _consistent_limits(limits):
    if (limits["cacheBytesPerRepository"] > limits["cacheBytesTotal"]
            or limits["fetchGrowthBytes"] > limits["cacheBytesPerRepository"]
            or limits["diffPageBytes"] > limits["diffPreviewBytes"]):
        raise ConfigError("inconsistent limits")


def _enabled_profile_requirements(signing_profile, identity_profile, policy):
    for name in ["fingerprint", "signingSubkeyFingerprint"]:
        if name in signing_profile and len(signing_profile[name]) != 40:
            raise ConfigError("unqualified fingerprint version")
    if policy.get("requireKnownAuthor", True) and not identity_profile["allowedAuthors"]:
        raise ConfigError("author allowlist required")


def validate(config):
    _check_shape(config)
    schema = json.loads((ROOT / "contracts/config.schema.json").read_text(encoding="utf-8"))
    errors = list(Draft202012Validator(schema).iter_errors(config))
    if errors:
        raise ConfigError("schema: " + errors[0].message)
    _exact_lexical_fields(config)
    for collection in ["signingProfiles", "identityProfiles", "repositories"]:
        ids = [item["id"] for item in config[collection]]
        if len(set(ids)) != len(ids):
            raise ConfigError("duplicate " + collection + " alias")
    signing = {p["id"]: p for p in config["signingProfiles"]}
    identities = {p["id"]: p for p in config["identityProfiles"]}
    global_config = config["global"]
    if not 5 <= seconds(global_config.get("pollingInterval", "30s")) <= 3600:
        raise ConfigError("polling interval range")
    if not 60 <= seconds(global_config.get("approvalExpiration", "24h")) <= 604800:
        raise ConfigError("approval expiry range")
    if seconds(global_config.get("retryInitialDelay", "10s")) > seconds(global_config.get("retryMaximumDelay", "5m")):
        raise ConfigError("retry delay order")
    for name in ["retryInitialDelay", "retryMaximumDelay"]:
        if not 1 <= seconds(global_config.get(name, "10s" if name == "retryInitialDelay" else "5m")) <= 3600:
            raise ConfigError("retry delay range")
    if not 86400 <= seconds(global_config.get("operationalLogRetention", "90d")) <= 315360000:
        raise ConfigError("log retention range")
    budgets = {k: v["default"] for k, v in json.loads((ROOT / "contracts/limits.v1.json").read_text(encoding="utf-8")).items()}
    budgets.update(global_config.get("limits", {}))
    _consistent_limits(budgets)
    routes = []
    for repo in config["repositories"]:
        if repo["signingProfile"] not in signing or repo["identityProfile"] not in identities:
            raise ConfigError("unknown profile")
        active_limits = budgets | repo.get("limits", {})
        if any((value < budgets[k] if k == "minimumFreeDiskBytes" else value > budgets[k])
               for k, value in repo.get("limits", {}).items()):
            raise ConfigError("repository exceeds global limit")
        _consistent_limits(active_limits)
        src = endpoint_identity(repo["source"]["url"])
        dst = endpoint_identity(repo["destination"]["url"])
        protected = {"refs/heads/main", "refs/heads/master", "refs/heads/development"}
        if "upstream" in repo:
            endpoint_identity(repo["upstream"]["url"])
            base = ref_pattern(repo["upstream"]["baseBranch"])
            if "*" in base:
                raise ConfigError("base must be literal")
            protected.add(base)
        patterns = []
        for rule in repo["mappings"]:
            a, b = ref_pattern(rule["source"]), ref_pattern(rule["destination"])
            if a.count("*") != b.count("*") or any(namespace_conflict(b.casefold(), p.casefold()) for p in protected):
                raise ConfigError("mapping capture/protected destination")
            if any(overlaps(a, old) for old in patterns):
                raise ConfigError("overlapping source pattern")
            patterns.append(a)
            routes.append((src, a, dst, b))
        overrides = []
        for override in repo.get("overrides", []):
            branch = ref_pattern(override["branch"])
            if any(overlaps(branch, other) for other in overrides):
                raise ConfigError("ambiguous pattern override")
            overrides.append(branch)
            if "mode" in override and "mode" in override.get("policy", {}):
                raise ConfigError("duplicate override mode location")
            for field, known in [("signingProfile", signing), ("identityProfile", identities)]:
                if field in override and override[field] not in known:
                    raise ConfigError("unknown override profile")
        for policy in [repo["policy"]] + [x.get("policy", {}) for x in repo.get("overrides", [])]:
            if "approvalExpiration" in policy and not 60 <= seconds(policy["approvalExpiration"]) <= 604800:
                raise ConfigError("policy expiry range")
            if policy.get("dco") == "ExternalPolicy":
                raise ConfigError("unimplemented external policy")
            if policy.get("historyRewrite") in {"CreateNewBranch", "AllowControlledRewrite"}:
                raise ConfigError("unimplemented history rewrite")
        if repo["enabled"]:
            _enabled_profile_requirements(
                signing[repo["signingProfile"]], identities[repo["identityProfile"]], repo["policy"])
            for override in repo.get("overrides", []):
                _enabled_profile_requirements(
                    signing[override.get("signingProfile", repo["signingProfile"])],
                    identities[override.get("identityProfile", repo["identityProfile"])],
                    repo["policy"] | override.get("policy", {}))
    # Case-folding is a deliberately conservative cross-platform binding rule.
    for i, (_, _, dst, target) in enumerate(routes):
        for _, _, other_dst, other in routes[:i]:
            if dst == other_dst and namespace_conflict(target.casefold(), other.casefold()):
                raise ConfigError("destination namespace collision")
    graph = {i: [] for i in range(len(routes))}
    for i, (_, _, dst, target) in enumerate(routes):
        for j, (src, source, _, _) in enumerate(routes):
            if dst == src and overlaps(target.casefold(), source.casefold()):
                graph[i].append(j)
    def visit(i, active, finished):
        if i in active:
            raise ConfigError("mapping cycle")
        if i in finished:
            return
        active.add(i)
        for j in graph[i]:
            visit(j, active, finished)
        active.remove(i)
        finished.add(i)
    finished = set()
    for i in graph:
        visit(i, set(), finished)
    return config


def normalize(config):
    """Canonical staged file values; preserve missing lower-level inheritance."""
    validate(config)
    value = deepcopy(config)
    default_global = {
        'mode': 'ManualApproval', 'pollingInterval': '30s',
        'maxConcurrentFetches': 2, 'maxConcurrentSigningJobs': 1,
        'maxConcurrentPublications': 2, 'approvalExpiration': '24h',
        'retryInitialDelay': '10s', 'retryMaximumDelay': '5m',
        'operationalLogRetention': '90d', 'startupReconciliation': True,
        'idleBackoff': True, 'telemetry': False, 'mandatoryManualApproval': False,
    }
    value['global'] = default_global | value['global']
    value['global']['security'] = {
        'executeRepositoryCode': False, 'allowUnconditionalForcePush': False,
        'allowUnregisteredRepositories': False, 'requireSignatureVerification': True,
        'requireTreeEquality': True,
    } | value['global'].get('security', {})
    limits = json.loads((ROOT / 'contracts/limits.v1.json').read_text(encoding='utf-8'))
    value['global']['limits'] = {k: v['default'] for k, v in limits.items()} | value['global'].get('limits', {})
    for key in ['pollingInterval', 'approvalExpiration', 'retryInitialDelay',
                'retryMaximumDelay', 'operationalLogRetention']:
        value['global'][key] = str(seconds(value['global'][key])) + 's'
    for profile in value['signingProfiles']:
        for key in ['fingerprint', 'signingSubkeyFingerprint']:
            if key in profile:
                profile[key] = profile[key].upper()
    for repo in value['repositories']:
        for role in ['source', 'destination', 'upstream']:
            if role in repo:
                # Preserve user-approved local locator spelling; actual filesystem
                # identity resolution is a registration/runtime operation.
                url = repo[role]['url']
                if '://' in url:
                    repo[role]['url'] = endpoint_identity(url)
        repo['limits'] = repo.get('limits', {})
        repo['overrides'] = repo.get('overrides', [])
        repo['publication'] = {'autoCreatePullRequest': False, 'autoMerge': False} | repo.get('publication', {})
        for rule in repo['mappings']:
            rule['source'] = ref_pattern(rule['source'])
            rule['destination'] = ref_pattern(rule['destination'])
        if 'upstream' in repo:
            repo['upstream']['baseBranch'] = ref_pattern(repo['upstream']['baseBranch'])
        for override in repo['overrides']:
            override['branch'] = ref_pattern(override['branch'])
        for policy in [repo['policy']] + [x.get('policy', {}) for x in repo['overrides']]:
            if 'approvalExpiration' in policy:
                policy['approvalExpiration'] = str(seconds(policy['approvalExpiration'])) + 's'
    validate(value)
    from canonical import canonical_bytes
    if len(canonical_bytes(value)) > MAX_BYTES:
        raise ConfigError("normalized configuration size")
    return value


def validate_effective_policy(policy):
    """Cross-field policy contract; live actor, enrollment and OS checks are separate."""
    from canonical import schema_validate
    _check_shape(policy)
    schema_validate(policy, 'policy.schema.json')
    identifiers = [policy[field] for field in [
        'revision_id', 'binding_id', 'source_endpoint_revision_id',
        'destination_endpoint_revision_id', 'signing_profile_revision_id',
        'identity_profile_revision_id',
    ]] + policy['scope_revision_ids']
    for identifier in identifiers:
        if (not re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', identifier)
                or identifier == '00000000-0000-0000-0000-000000000000'):
            raise ConfigError('invalid complete policy identifier')
    expected = {
        'Automatic': {('automatic', 'automatic')},
        'ManualApproval': {('manual', 'covered_by_signing_approval')},
        'ManualPublication': {('automatic', 'manual')},
        'FullyManual': {('manual', 'manual')},
        'SignOnly': {('manual', 'disabled'), ('automatic', 'disabled')},
        'MonitorOnly': {('disabled', 'disabled')},
        'Disabled': {('disabled', 'disabled')},
    }
    pair = (policy['signing_gate'], policy['publication_gate'])
    if pair not in expected[policy['mode']]:
        raise ConfigError('effective mode/gate contradiction')
    if pair[0] != 'disabled' and not policy['enrolled']:
        raise ConfigError('binding is not enrolled')
    if 'automatic' in pair and not policy['automatic_scope_authorized']:
        raise ConfigError('automatic scope not authorized')
    limits = policy['limits']
    _consistent_limits(limits)
    return policy
