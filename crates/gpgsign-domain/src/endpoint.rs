use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::serde_support::{validated_object, validated_string};
use crate::{DomainError, EndpointId};

pub const MAX_ENDPOINT_BYTES: usize = 2_048;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EndpointTransport {
    Https,
    Ssh,
    Local,
}

impl EndpointTransport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Ssh => "ssh",
            Self::Local => "local",
        }
    }
}

impl FromStr for EndpointTransport {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "https" => Ok(Self::Https),
            "ssh" => Ok(Self::Ssh),
            "local" => Ok(Self::Local),
            _ => Err(DomainError::InvalidEndpoint),
        }
    }
}

impl<'de> Deserialize<'de> for EndpointTransport {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        validated_string(deserializer, Self::from_str, DomainError::InvalidEndpoint)
    }
}

/// A bounded lexical locator under the v1 registration profile. This performs
/// no filesystem, DNS, SSH, credential, redirect or repository identity checks.
/// OS canonicalization and trusted enrollment are separate requirements.
///
/// The Rust profile rejects malformed authorities, empty query/fragment markers,
/// local dot components, root-only paths and UNC/device forms. This is stricter
/// than the Phase 0 Python parser's incidental permissiveness for those inputs.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointLocator {
    transport: EndpointTransport,
    identity: String,
}

impl EndpointLocator {
    pub fn new(value: &str) -> Result<Self, DomainError> {
        if value.is_empty() || value.len() > MAX_ENDPOINT_BYTES {
            return Err(DomainError::EndpointSize);
        }
        let bytes = value.as_bytes();
        let windows_absolute = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\');
        if value.starts_with('/') || windows_absolute {
            return Self::local(value, windows_absolute);
        }
        Self::remote(value)
    }

    pub fn parse(value: &str) -> Result<Self, DomainError> {
        Self::new(value)
    }

    /// Read an already canonical identity from an immutable plan or registry.
    /// Rejects an identity that would be changed by normalization.
    pub fn from_canonical_identity(value: &str) -> Result<Self, DomainError> {
        let raw = value.strip_prefix("local:").unwrap_or(value);
        let locator = Self::new(raw)?;
        if locator.canonical_identity() != value {
            return Err(DomainError::InvalidEndpoint);
        }
        Ok(locator)
    }

    fn local(value: &str, windows_absolute: bool) -> Result<Self, DomainError> {
        if value.starts_with("//")
            || value.bytes().any(|byte| byte < b' ' || byte == 0x7f)
            || value
                .split(['/', '\\'])
                .any(|part| matches!(part, "." | ".."))
        {
            return Err(DomainError::InvalidEndpoint);
        }
        // Config v1 represents local separators with '/'. Real POSIX filename
        // semantics and Windows aliases must still be resolved at registration.
        let normalized = value.replace('\\', "/");
        let path = normalized.trim_end_matches('/');
        if path.is_empty() || (windows_absolute && path.len() == 2) {
            return Err(DomainError::InvalidEndpoint);
        }
        Ok(Self {
            transport: EndpointTransport::Local,
            identity: format!("local:{path}"),
        })
    }

    fn remote(value: &str) -> Result<Self, DomainError> {
        if value.bytes().any(|byte| {
            !(0x21..=0x7e).contains(&byte) || matches!(byte, b'%' | b'\\' | b'?' | b'#')
        }) {
            return Err(DomainError::InvalidEndpoint);
        }
        let (scheme, remainder) = value
            .split_once("://")
            .ok_or(DomainError::InvalidEndpoint)?;
        let (transport, default_port) = if scheme.eq_ignore_ascii_case("https") {
            (EndpointTransport::Https, 443)
        } else if scheme.eq_ignore_ascii_case("ssh") {
            (EndpointTransport::Ssh, 22)
        } else {
            return Err(DomainError::InvalidEndpoint);
        };
        let (authority, tail) = remainder
            .split_once('/')
            .ok_or(DomainError::InvalidEndpoint)?;
        let tail = tail.trim_end_matches('/');
        if tail.is_empty()
            || tail.split('/').any(|part| matches!(part, "." | ".."))
            || !tail
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&byte))
        {
            return Err(DomainError::InvalidEndpoint);
        }
        let (user, host_port) = if let Some((user, host)) = authority.split_once('@') {
            if transport != EndpointTransport::Ssh
                || user.is_empty()
                || !user
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-._".contains(&byte))
                || host.contains('@')
            {
                return Err(DomainError::InvalidEndpoint);
            }
            (Some(user), host)
        } else {
            (None, authority)
        };
        let (host, port) = parse_authority(host_port)?;
        let mut identity = String::with_capacity(value.len());
        identity.push_str(transport.as_str());
        identity.push_str("://");
        if let Some(user) = user {
            identity.push_str(user);
            identity.push('@');
        }
        identity.push_str(&host.to_ascii_lowercase());
        if let Some(port) = port.filter(|port| *port != default_port) {
            identity.push(':');
            identity.push_str(&port.to_string());
        }
        identity.push('/');
        identity.push_str(tail);
        Ok(Self {
            transport,
            identity,
        })
    }

    pub const fn transport(&self) -> EndpointTransport {
        self.transport
    }

    /// Normalized configuration locator; local paths have no `local:` prefix.
    pub fn as_str(&self) -> &str {
        if self.transport == EndpointTransport::Local {
            &self.identity[6..]
        } else {
            &self.identity
        }
    }

    /// Stable lexical comparison form used in canonical contracts. Local paths
    /// are namespaced with `local:`. Equality is not proof of remote identity.
    pub fn canonical_identity(&self) -> &str {
        &self.identity
    }
}

fn parse_authority(value: &str) -> Result<(&str, Option<u16>), DomainError> {
    let (host, port) = if value.starts_with('[') {
        let end = value.find(']').ok_or(DomainError::InvalidEndpoint)?;
        let address = &value[1..end];
        if address.parse::<Ipv6Addr>().is_err() {
            return Err(DomainError::InvalidEndpoint);
        }
        let remainder = &value[end + 1..];
        let port = if remainder.is_empty() {
            None
        } else {
            Some(
                remainder
                    .strip_prefix(':')
                    .ok_or(DomainError::InvalidEndpoint)?,
            )
        };
        (&value[..=end], port)
    } else {
        let (host, port) = match value.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (value, None),
        };
        let labels = host.strip_suffix('.').unwrap_or(host);
        if host.len() > 253
            || labels.is_empty()
            || labels.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return Err(DomainError::InvalidEndpoint);
        }
        (host, port)
    };
    let port = port
        .map(|value| {
            if value.is_empty()
                || value.len() > 5
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(DomainError::InvalidEndpoint);
            }
            value
                .parse::<u16>()
                .map_err(|_| DomainError::InvalidEndpoint)
        })
        .transpose()?;
    Ok((host, port))
}

impl FromStr for EndpointLocator {
    type Err = DomainError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl fmt::Debug for EndpointLocator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EndpointLocator")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for EndpointLocator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for EndpointLocator {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for EndpointLocator {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        validated_string(deserializer, Self::new, DomainError::InvalidEndpoint)
    }
}

/// Syntax-only identity tuple; it is not a registered/authorized endpoint
/// capability. Credential profiles and revision checks belong to each route's
/// trusted registration and policy snapshot, not to stable resource identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EndpointIdentity {
    endpoint_id: EndpointId,
    locator: EndpointLocator,
}

impl EndpointIdentity {
    pub fn new(endpoint_id: EndpointId, locator: EndpointLocator) -> Self {
        Self {
            endpoint_id,
            locator,
        }
    }

    pub fn endpoint_id(&self) -> &EndpointId {
        &self.endpoint_id
    }

    pub fn locator(&self) -> &EndpointLocator {
        &self.locator
    }
}

impl<'de> Deserialize<'de> for EndpointIdentity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            endpoint_id: EndpointId,
            locator: EndpointLocator,
        }
        let wire: Wire = validated_object(deserializer, DomainError::InvalidEndpoint)?;
        Ok(Self::new(wire.endpoint_id, wire.locator))
    }
}
