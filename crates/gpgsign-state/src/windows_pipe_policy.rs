//! Bounded, non-authorizing Windows pipe security policy checks.
//!
//! This module constructs an explicit logon-scoped DACL and checks the
//! self-relative owner/DACL projection returned by a future OS adapter.
//! Neither caller-supplied bytes nor a token projection authenticate a peer.
//! No named pipe, token handle, impersonation or StateStore is opened here.

use std::{fmt, ops::Range};

use crate::{ErrorCode, Result};

const MAX_DESCRIPTOR_BYTES: usize = 4096;
const MAX_SID_PARTS: usize = 15;
const MAX_SID_TEXT: usize = 184;

// Individual duplex client rights (read/write data, EA and attributes,
// READ_CONTROL, SYNCHRONIZE). Deliberately exclude FILE_APPEND_DATA,
// which is also FILE_CREATE_PIPE_INSTANCE for named pipes.
pub const CLIENT_ACCESS_MASK: u32 = 0x0012_019b;
const REQUIRED_CONTROL: u16 = 0x9004; // SELF_RELATIVE | DACL_PROTECTED | DACL_PRESENT
// Owner/group defaulted and auto-inherited bookkeeping are harmless only
// with the exact explicit owner, protected DACL and noninherited ACE below.
const ALLOWED_CONTROL: u16 = REQUIRED_CONTROL | 0x0403;

#[derive(Clone, PartialEq, Eq)]
struct Sid {
    authority: u64,
    parts: Vec<u32>,
}

fn decimal(value: &str) -> Result<u32> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(ErrorCode::InvalidInput.into());
    }
    value.parse().map_err(|_| ErrorCode::InvalidInput.into())
}

impl Sid {
    fn parse_nt(value: &str) -> Result<Self> {
        if value.len() > MAX_SID_TEXT {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let mut fields = value.split('-');
        if fields.next() != Some("S") || fields.next() != Some("1") || fields.next() != Some("5") {
            return Err(ErrorCode::InvalidInput.into());
        }
        let mut parts = Vec::new();
        for field in fields {
            if parts.len() >= MAX_SID_PARTS {
                return Err(ErrorCode::InvalidInput.into());
            }
            parts.push(decimal(field)?);
        }
        if parts.is_empty() {
            return Err(ErrorCode::InvalidInput.into());
        }
        Ok(Self {
            authority: 5,
            parts,
        })
    }

    fn read(bytes: &[u8], start: usize) -> Result<(Self, Range<usize>)> {
        let header = take::<8>(bytes, start)?;
        let count = usize::from(header[1]);
        if header[0] != 1 || !(1..=MAX_SID_PARTS).contains(&count) {
            return Err(ErrorCode::InvalidInput.into());
        }
        let end = start
            .checked_add(8 + 4 * count)
            .ok_or(ErrorCode::InvalidInput)?;
        let data = bytes.get(start + 8..end).ok_or(ErrorCode::InvalidInput)?;
        let mut authority = 0_u64;
        for byte in &header[2..] {
            authority = (authority << 8) | u64::from(*byte);
        }
        let parts = data
            .as_chunks::<4>()
            .0
            .iter()
            .map(|part| u32::from_le_bytes(*part))
            .collect();
        Ok((Self { authority, parts }, start..end))
    }

    fn account(&self) -> bool {
        // Narrow initial profile: traditional local/domain account SID.
        // Service, built-in group, app-container and cloud-only SID profiles
        // need their own qualification, not a permissive fallback.
        self.authority == 5 && matches!(self.parts.as_slice(), [21, _, _, _, rid] if *rid != 0)
    }

    fn logon(&self) -> bool {
        self.authority == 5
            && matches!(self.parts.as_slice(), [5, high, low] if *high != 0 || *low != 0)
    }

    fn text(&self) -> String {
        let mut result = format!("S-1-{}", self.authority);
        use std::fmt::Write as _;
        for part in &self.parts {
            // Formatting to an owned String is infallible.
            write!(&mut result, "-{part}").expect("format SID");
        }
        result
    }
}

fn take<const N: usize>(bytes: &[u8], start: usize) -> Result<[u8; N]> {
    let end = start.checked_add(N).ok_or(ErrorCode::InvalidInput)?;
    bytes
        .get(start..end)
        .ok_or(ErrorCode::InvalidInput)?
        .try_into()
        .map_err(|_| ErrorCode::InvalidInput.into())
}

fn word(bytes: &[u8], start: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(take(bytes, start)?))
}

fn dword(bytes: &[u8], start: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(take(bytes, start)?))
}

fn offset(bytes: &[u8], start: usize, required: bool) -> Result<Option<usize>> {
    let value = dword(bytes, start)? as usize;
    if value == 0 && !required {
        return Ok(None);
    }
    if value < 20 || !value.is_multiple_of(4) || value >= bytes.len() {
        return Err(ErrorCode::InvalidInput.into());
    }
    Ok(Some(value))
}

/// A proposed owner/logon-session policy, not a live principal or permission.
/// The host must obtain its identities from the actual process access token.
/// SIDs are not accepted as authority from IPC, configuration or a pipe name.
#[derive(Clone, PartialEq, Eq)]
pub struct WindowsPipePolicy {
    owner: Sid,
    logon: Sid,
    session: u32,
}

impl fmt::Debug for WindowsPipePolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WindowsPipePolicy(..)")
    }
}

impl WindowsPipePolicy {
    pub fn new(owner: &str, logon: &str, session: u32) -> Result<Self> {
        let owner = Sid::parse_nt(owner)?;
        let logon = Sid::parse_nt(logon)?;
        if !owner.account() || !logon.logon() {
            return Err(ErrorCode::InvalidInput.into());
        }
        Ok(Self {
            owner,
            logon,
            session,
        })
    }

    /// Exact requested security descriptor for the one-instance pipe profile.
    /// The DACL grants only the logon SID individual client rights. The owner
    /// SID is explicit; the owner retains Windows' normal implicit owner rights.
    /// This is not a constructor for an OS object or a security token.
    pub fn sddl(&self) -> String {
        format!(
            "O:{}D:P(A;;0x{:08x};;;{})",
            self.owner.text(),
            CLIENT_ACCESS_MASK,
            self.logon.text()
        )
    }

    /// Check the owner and complete protected DACL from a bounded
    /// self-relative security descriptor projection (owner, group, DACL;
    /// no SACL requested). The future adapter must retrieve it from the
    /// actual pipe HANDLE, not rebuild it from the requested SDDL.
    pub fn check_descriptor(&self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_DESCRIPTOR_BYTES {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let header = take::<20>(bytes, 0)?;
        let control = word(bytes, 2)?;
        if header[0] != 1
            || header[1] != 0
            || control & REQUIRED_CONTROL != REQUIRED_CONTROL
            || control & !ALLOWED_CONTROL != 0
            || dword(bytes, 12)? != 0
        {
            return Err(ErrorCode::PermissionDenied.into());
        }
        let owner_at = offset(bytes, 4, true)?.ok_or(ErrorCode::InvalidInput)?;
        let (owner, owner_range) = Sid::read(bytes, owner_at)?;
        if owner != self.owner {
            return Err(ErrorCode::PermissionDenied.into());
        }
        let mut regions = vec![owner_range];
        if let Some(group_at) = offset(bytes, 8, false)? {
            let (_, range) = Sid::read(bytes, group_at)?;
            regions.push(range);
        }
        let acl_at = offset(bytes, 16, true)?.ok_or(ErrorCode::InvalidInput)?;
        let acl_header = take::<8>(bytes, acl_at)?;
        let acl_size = usize::from(word(bytes, acl_at + 2)?);
        let acl_end = acl_at
            .checked_add(acl_size)
            .ok_or(ErrorCode::InvalidInput)?;
        let acl = bytes.get(acl_at..acl_end).ok_or(ErrorCode::InvalidInput)?;
        // ACL revision 2, one ordinary ACCESS_ALLOWED_ACE, no inherited,
        // object, deny, callback or conditional ACE and no extra grants.
        if acl_header[0] != 2
            || acl_header[1] != 0
            || word(bytes, acl_at + 4)? != 1
            || word(bytes, acl_at + 6)? != 0
            || acl_size < 16
            || !acl_size.is_multiple_of(4)
        {
            return Err(ErrorCode::PermissionDenied.into());
        }
        let ace_header = take::<8>(acl, 8)?;
        let ace_size = usize::from(word(acl, 10)?);
        if ace_header[0] != 0
            || ace_header[1] != 0
            || ace_size != acl_size - 8
            || dword(acl, 12)? != CLIENT_ACCESS_MASK
        {
            return Err(ErrorCode::PermissionDenied.into());
        }
        let (trustee, trustee_range) = Sid::read(acl, 16)?;
        if trustee != self.logon || trustee_range.end != acl.len() {
            return Err(ErrorCode::PermissionDenied.into());
        }
        regions.push(acl_at..acl_end);
        // The self-relative format does not require a fixed order. Reject
        // overlapping offsets and any nonzero unclaimed bytes or padding.
        regions.sort_unstable_by_key(|region| region.start);
        let mut cursor = 20;
        for region in regions {
            if region.start < cursor || bytes[cursor..region.start].iter().any(|byte| *byte != 0) {
                return Err(ErrorCode::InvalidInput.into());
            }
            cursor = region.end;
        }
        if bytes[cursor..].iter().any(|byte| *byte != 0) {
            return Err(ErrorCode::InvalidInput.into());
        }
        Ok(())
    }

    /// Compare a token projection to the expected process-token policy.
    /// The OS adapter must obtain TokenUser, TokenLogonSid (exactly one
    /// enabled logon group and its actual attributes), and TokenSessionId
    /// from the authenticated peer token, with no fallback to a process
    /// ID or caller claim. This comparison alone grants no authority.
    pub fn check_peer_projection(
        &self,
        user: &str,
        logon: &str,
        logon_attributes: u32,
        session: u32,
    ) -> Result<()> {
        const LOGON_ENABLED: u32 = 0xc000_0004;
        const LOGON_ALLOWED: u32 = 0xc000_0007;
        if Sid::parse_nt(user)? != self.owner
            || Sid::parse_nt(logon)? != self.logon
            || logon_attributes & LOGON_ENABLED != LOGON_ENABLED
            || logon_attributes & !LOGON_ALLOWED != 0
            || session != self.session
        {
            return Err(ErrorCode::PermissionDenied.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "S-1-5-21-11-22-33-1001";
    const LOGON: &str = "S-1-5-5-44-55";

    // Independent fixed Windows self-relative layout: 20-byte header,
    // 28-byte account SID, 36-byte ACL containing one 28-byte logon ACE.
    fn fixture() -> Vec<u8> {
        let mut result = vec![
            1, 0, 4, 144, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 48, 0, 0, 0, 1, 5, 0, 0, 0, 0, 0, 5,
        ];
        for part in [21_u32, 11, 22, 33, 1001] {
            result.extend_from_slice(&part.to_le_bytes());
        }
        result.extend_from_slice(&[2, 0, 36, 0, 1, 0, 0, 0, 0, 0, 28, 0, 155, 1, 18, 0]);
        result.extend_from_slice(&[1, 3, 0, 0, 0, 0, 0, 5]);
        for part in [5_u32, 44, 55] {
            result.extend_from_slice(&part.to_le_bytes());
        }
        result
    }

    #[test]
    fn windows_pipe_policy_exact_descriptor_and_bounds() {
        let policy = WindowsPipePolicy::new(OWNER, LOGON, 3).unwrap();
        assert_eq!(
            policy.sddl(),
            "O:S-1-5-21-11-22-33-1001D:P(A;;0x0012019b;;;S-1-5-5-44-55)"
        );
        let bytes = fixture();
        policy.check_descriptor(&bytes).unwrap();
        for end in 0..bytes.len() {
            assert!(
                policy.check_descriptor(&bytes[..end]).is_err(),
                "truncation {end}"
            );
        }
        // Region ordering is not fixed by the self-relative wire format.
        let mut reordered = bytes[..20].to_vec();
        reordered[4..8].copy_from_slice(&56_u32.to_le_bytes());
        reordered[16..20].copy_from_slice(&20_u32.to_le_bytes());
        reordered.extend_from_slice(&bytes[48..]);
        reordered.extend_from_slice(&bytes[20..48]);
        policy.check_descriptor(&reordered).unwrap();
        for (index, value) in [
            (0, 2),
            (1, 1),
            (2, 0),
            (3, 128), // version, reserved, absent/unprotected DACL
            (4, 0),
            (4, 21),
            (8, 20),
            (12, 20),
            (16, 0),
            (16, 20), // null/overlap/SACL
            (44, 0),
            (48, 4),
            (50, 35),
            (52, 2),
            (54, 1),
            (56, 1),
            (57, 16),
            (58, 24),
            (60, 159), // deny/inherited/create-instance
            (62, 31),
            (64, 2),
            (65, 15),
            (80, 56),
        ] {
            let mut changed = bytes.clone();
            changed[index] = value;
            assert!(
                policy.check_descriptor(&changed).is_err(),
                "mutation {index}"
            );
        }
        let mut trailing = bytes;
        trailing.push(1);
        assert!(policy.check_descriptor(&trailing).is_err());
        assert_eq!(
            policy
                .check_descriptor(&vec![0; MAX_DESCRIPTOR_BYTES + 1])
                .unwrap_err()
                .code(),
            ErrorCode::BudgetExceeded
        );
    }

    #[test]
    fn windows_pipe_policy_token_and_sid_claims_are_strict() {
        let policy = WindowsPipePolicy::new(OWNER, LOGON, 3).unwrap();
        policy
            .check_peer_projection(OWNER, LOGON, 0xc000_0007, 3)
            .unwrap();
        for (user, logon, flags, session) in [
            ("S-1-5-21-11-22-33-1002", LOGON, 0xc000_0007, 3),
            (OWNER, "S-1-5-5-44-56", 0xc000_0007, 3),
            (OWNER, LOGON, 0xc000_0007, 4),
            (OWNER, LOGON, 0xc000_0003, 3),
            (OWNER, LOGON, 0xc000_0017, 3),
            (OWNER, LOGON, 4, 3),
        ] {
            assert!(
                policy
                    .check_peer_projection(user, logon, flags, session)
                    .is_err()
            );
        }
        for owner in [
            "WD",
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-21-011-22-33-1001",
            "S-1-5-21-4294967296-22-33-1001",
            "S-1-5-21-11-22-33-+1001",
            "S-1-5-21-11-22-33-1001)(A;;GA;;;WD)",
        ] {
            assert!(WindowsPipePolicy::new(owner, LOGON, 3).is_err());
        }
        for logon in [
            OWNER,
            "S-1-5-5-0-0",
            "S-1-5-5-44-55-66",
            "S-1-5-5-44-055",
            "S-1-5-5-44-55;",
        ] {
            assert!(WindowsPipePolicy::new(OWNER, logon, 3).is_err());
        }
        assert!(!format!("{policy:?}").contains(OWNER));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_native_pipe_security_descriptor_readback() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use std::{path::PathBuf, process::Stdio, time::Duration};
        // Trusted test script only; no production shell, pipe endpoint or
        // database capability. Never print the runner's actual token SIDs.
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tools/probe_windows_pipe_security.ps1");
        let mut command = tokio::process::Command::new("pwsh");
        command
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-File"])
            .arg(script)
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(30), command.output())
            .await
            .expect("native security probe deadline")
            .expect("native security probe launch");
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let diagnostic = stderr
                .lines()
                .find(|line| {
                    line.starts_with("PROBE_FAILURE:")
                        && line.len() <= 160
                        && line
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b":.-_".contains(&byte))
                })
                .unwrap_or("PROBE_FAILURE:unknown");
            panic!(
                "native security probe failed ({:?}): {diagnostic}",
                output.status.code()
            );
        }
        assert!(
            output.stdout.len() <= 8192,
            "native security probe output bound"
        );
        let value = gpgsign_contracts::parse_strict(&output.stdout).expect("native fixture JSON");
        let policy = WindowsPipePolicy::new(
            value["owner"].as_str().expect("owner projection"),
            value["logon"].as_str().expect("logon projection"),
            u32::try_from(value["session"].as_u64().expect("session projection")).unwrap(),
        )
        .expect("supported native policy");
        policy
            .check_peer_projection(
                value["owner"].as_str().unwrap(),
                value["logon"].as_str().unwrap(),
                u32::try_from(value["logon_attributes"].as_u64().unwrap()).unwrap(),
                u32::try_from(value["session"].as_u64().unwrap()).unwrap(),
            )
            .expect("actual current-token projection");
        assert!(
            policy.sddl() == value["sddl"].as_str().unwrap(),
            "independent SDDL mismatch"
        );
        for field in [
            "requested",
            "actual",
            "generic_descriptor",
            "instance_descriptor",
        ] {
            let encoded = value[field].as_str().expect("descriptor encoding");
            let bytes = STANDARD.decode(encoded).expect("descriptor base64");
            assert!(
                STANDARD.encode(&bytes) == encoded,
                "noncanonical descriptor encoding"
            );
            policy
                .check_descriptor(&bytes)
                .expect("native owner/DACL mismatch");
        }
        let access = &value["client_access"];
        let broad = STANDARD.decode(value["broad"].as_str().unwrap()).unwrap();
        assert!(
            policy.check_descriptor(&broad).is_err(),
            "overbroad native descriptor accepted"
        );

        let restricted_server = &value["restricted_server"];
        let positive_server = &value["positive_server"];
        let restricted_descriptor = STANDARD
            .decode(restricted_server["descriptor"].as_str().unwrap())
            .expect("restricted server descriptor encoding");
        policy
            .check_descriptor(&restricted_descriptor)
            .expect("restricted server owner/DACL mismatch");
        let positive_descriptor = STANDARD
            .decode(positive_server["descriptor"].as_str().unwrap())
            .expect("positive server descriptor encoding");
        assert!(
            policy.check_descriptor(&positive_descriptor).is_err(),
            "positive-control descriptor must not pass the restricted policy"
        );
        // Only fixed expected outcomes may appear in the test log.
        let server_result = |observation: &serde_json::Value| match observation["result"].as_str() {
            Some("created") => "created",
            Some("hresult-80070005") => "access_denied",
            _ => "unexpected_or_missing_result",
        };
        let restricted_result = server_result(restricted_server);
        let positive_result = server_result(positive_server);
        let restricted_matches = restricted_server["policy_matches"].as_bool();
        let positive_matches = positive_server["policy_matches"].as_bool();

        // The alternate deny-ACE fixture is diagnostic, not an admitted
        // policy. Do not use it to override the original qualification gate.
        let candidate = &value["explicit_deny"];
        let candidate_exact = candidate["exact_granted"].as_u64();
        let candidate_generic = candidate["generic_error"].as_u64();
        let candidate_instance = candidate["instance_error"].as_u64();
        let candidate_generic_grant = candidate["generic_granted"].as_u64();
        let candidate_instance_grant = candidate["instance_granted"].as_u64();
        let candidate_server = candidate["server_result"].as_str() == Some("hresult-80070005");
        let candidate_matches = candidate["policy_matches"].as_bool() == Some(true)
            && candidate["server_matches"].as_bool() == Some(true);
        let candidate_pass = candidate_matches
            && candidate["connected"].as_bool() == Some(true)
            && candidate_exact == Some(u64::from(CLIENT_ACCESS_MASK))
            && candidate_generic == Some(5)
            && candidate_generic_grant.is_none()
            && candidate_instance == Some(5)
            && candidate_instance_grant.is_none()
            && candidate_server;

        // Numeric observations only: never include the identity, token,
        // endpoint name, descriptor bytes or entire probe response in logs.
        // Check both broader requests together so the first failure cannot
        // hide the outcome of the second.
        let connected = access["connected"].as_bool();
        let exact_granted = access["exact_granted"].as_u64();
        let generic_error = access["generic_write_error"].as_u64();
        let generic_granted = access["generic_write_granted"].as_u64();
        let instance_error = access["create_instance_error"].as_u64();
        let instance_granted = access["create_instance_granted"].as_u64();
        assert!(
            connected == Some(true)
                && exact_granted == Some(u64::from(CLIENT_ACCESS_MASK))
                && generic_error == Some(5)
                && generic_granted.is_none()
                && instance_error == Some(5)
                && instance_granted.is_none()
                && restricted_matches == Some(true)
                && positive_matches == Some(true)
                && restricted_result == "access_denied"
                && positive_result == "created",
            "native access qualification failed: connected={connected:?}, \
             exact_granted={exact_granted:x?}, generic_error={generic_error:?}, \
             generic_granted={generic_granted:x?}, instance_error={instance_error:?}, \
             instance_granted={instance_granted:x?}, restricted_server={restricted_result}, \
             positive_server={positive_result}, restricted_matches={restricted_matches:?}, \
             positive_matches={positive_matches:?}; \
             explicit_deny_candidate_pass={candidate_pass}, matches={candidate_matches}, \
             exact={candidate_exact:x?}, generic_error={candidate_generic:?}, \
             generic_granted={candidate_generic_grant:x?}, instance_error={candidate_instance:?}, \
             instance_granted={candidate_instance_grant:x?}, server_denied={candidate_server}"
        );
    }
}
