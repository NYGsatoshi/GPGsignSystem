use std::collections::BTreeSet;
use std::str::FromStr;

use gpgsign_domain::*;
use serde::Serialize;
use serde::de::DeserializeOwned;

const ID: &str = "12345678-1234-1234-1234-123456789abc";
const SHA1: &str = "1234567890abcdef1234567890abcdef12345678";

fn round_trip<T>(value: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let encoded = serde_json::to_vec(value).expect("serialize bounded value");
    let restored: T = serde_json::from_slice(&encoded).expect("deserialize valid value");
    assert_eq!(&restored, value);
}

fn rejects_without_echo<T: DeserializeOwned>(value: &str) {
    let result = serde_json::from_str::<T>(value);
    let error = match result {
        Ok(_) => panic!("invalid synthetic input was accepted"),
        Err(error) => error.to_string(),
    };
    assert!(!error.contains("sensitive-marker"), "error echoed input");
    assert!(error.len() < 160, "error was not bounded");
}

#[test]
fn uuid_ids_are_canonical_non_nil_and_type_specific() {
    let value = UuidId::parse(ID).expect("canonical UUID");
    assert_eq!(value.as_str(), ID);
    round_trip(&value);
    round_trip(&RepositoryId::parse(ID).unwrap());
    round_trip(&EndpointId::parse(ID).unwrap());
    round_trip(&BindingId::parse(ID).unwrap());
    round_trip(&EpochId::parse(ID).unwrap());
    round_trip(&PlanId::parse(ID).unwrap());
    round_trip(&JobId::parse(ID).unwrap());
    round_trip(&ApprovalId::parse(ID).unwrap());
    round_trip(&IntentId::parse(ID).unwrap());
    round_trip(&PolicyRevisionId::parse(ID).unwrap());
    round_trip(&EndpointRevisionId::parse(ID).unwrap());
    round_trip(&SigningProfileId::parse(ID).unwrap());
    round_trip(&SigningProfileRevisionId::parse(ID).unwrap());
    round_trip(&IdentityProfileId::parse(ID).unwrap());
    round_trip(&IdentityProfileRevisionId::parse(ID).unwrap());
    round_trip(&CredentialProfileId::parse(ID).unwrap());
    round_trip(&OperationId::parse(ID).unwrap());
    round_trip(&AuditEventId::parse(ID).unwrap());

    // Phase 0 specifies UUID text shape, not a particular generation/version.
    assert!(UuidId::parse("00000000-0000-0000-0000-000000000001").is_ok());
    assert_eq!(
        UuidId::parse("00000000-0000-0000-0000-000000000000"),
        Err(DomainError::NilUuid)
    );
    for invalid in [
        "",
        "12345678123412341234123456789abc",
        "urn:uuid:12345678-1234-1234-1234-123456789abc",
        "{12345678-1234-1234-1234-123456789abc}",
        "12345678-1234-1234-1234-123456789ABC",
        "12345678_1234-1234-1234-123456789abc",
        "12345678-1234-1234-1234-123456789abg",
        "12345678-1234-1234-1234-123456789abc\n",
        "１２３４５６７８-1234-1234-1234-123456789abc",
    ] {
        assert!(UuidId::parse(invalid).is_err(), "invalid UUID accepted");
    }
    for input in ["null", "true", "10", "{}", "[]", "\"sensitive-marker\""] {
        rejects_without_echo::<UuidId>(input);
    }
    rejects_without_echo::<PlanId>("\"sensitive-marker\"");
}

#[test]
fn object_names_bind_algorithm_and_reserve_sha256_execution() {
    let sha1 = GitOid::sha1(SHA1).unwrap();
    assert_eq!(sha1.algorithm(), GitObjectFormat::Sha1);
    assert_eq!(sha1.hex(), SHA1);
    assert!(sha1.require_v1().is_ok());
    assert_eq!(sha1.to_string(), format!("sha1:{SHA1}"));
    round_trip(&sha1);
    let sha256 = GitOid::sha256(&"a".repeat(64)).unwrap();
    round_trip(&sha256);
    assert_eq!(
        sha256.require_v1(),
        Err(DomainError::UnsupportedObjectFormat)
    );
    for (format, width) in [(GitObjectFormat::Sha1, 40), (GitObjectFormat::Sha256, 64)] {
        assert!(GitOid::new(format, &"0".repeat(width)).is_err());
        assert!(GitOid::new(format, &"a".repeat(width - 1)).is_err());
        assert!(GitOid::new(format, &"a".repeat(width + 1)).is_err());
        assert!(GitOid::new(format, &"A".repeat(width)).is_err());
        assert!(GitOid::new(format, &"g".repeat(width)).is_err());
        assert!(GitOid::new(format, &format!("{}\n", "a".repeat(width - 1))).is_err());
    }
    assert!(GitObjectFormat::from_str("SHA1").is_err());
    assert!(GitObjectFormat::from_str("sha-1").is_err());
    assert!(GitObjectFormat::from_str("sha512").is_err());
}

#[test]
fn object_name_deserialization_rejects_unknown_duplicate_or_mistyped_members() {
    let valid = format!(r#"{{"algorithm":"sha1","hex":"{SHA1}"}}"#);
    assert!(serde_json::from_str::<GitOid>(&valid).is_ok());
    for invalid in [
        format!(r#"{{"algorithm":"sha1","hex":"{SHA1}","sensitive-marker":true}}"#),
        format!(r#"{{"algorithm":"sha1","algorithm":"sha1","hex":"{SHA1}"}}"#),
        format!(r#"{{"algorithm":"sha1","hex":"{SHA1}","hex":"{SHA1}"}}"#),
        format!(r#"{{"algorithm":"sensitive-marker","hex":"{SHA1}"}}"#),
        format!(r#"{{"algorithm":"sha256","hex":"{SHA1}"}}"#),
        format!(r#"{{"algorithm":{{"sha1":null}},"hex":"{SHA1}"}}"#),
        r#"{"algorithm":"sha1","hex":"sensitive-marker"}"#.to_owned(),
        r#"{"algorithm":"sha1","hex":null}"#.to_owned(),
        r#"{"algorithm":"sha1"}"#.to_owned(),
        format!(r#"{{"hex":"{SHA1}"}}"#),
        format!(r#"["sha1","{SHA1}"]"#),
        r#""sensitive-marker""#.to_owned(),
        "null".to_owned(),
    ] {
        rejects_without_echo::<GitOid>(&invalid);
    }
}

#[test]
fn destination_absence_is_explicit_and_never_a_zero_oid() {
    let absent = ExpectedDestination::absent();
    let present = ExpectedDestination::present(GitOid::sha1(SHA1).unwrap());
    assert!(absent.is_absent());
    assert!(absent.oid().is_none());
    assert_eq!(present.oid().unwrap().hex(), SHA1);
    assert_eq!(
        serde_json::to_string(&absent).unwrap(),
        r#"{"kind":"absent"}"#
    );
    round_trip(&absent);
    round_trip(&present);
    let reserved = ExpectedDestination::present(GitOid::sha256(&"a".repeat(64)).unwrap());
    assert_eq!(
        reserved.require_v1(),
        Err(DomainError::UnsupportedObjectFormat)
    );
    for invalid in [
        "null",
        "{}",
        r#"{"kind":"present"}"#,
        r#"{"kind":"present","oid":null}"#,
        r#"{"kind":"absent","oid":null}"#,
        r#"{"kind":"absent","sensitive-marker":1}"#,
        r#"{"kind":"absent","kind":"present"}"#,
        r#"{"kind":"sensitive-marker"}"#,
        r#"{"kind":true}"#,
        r#"{"kind":{"absent":null}}"#,
        r#"{"kind":{"absent":{}}}"#,
        r#"["absent",null]"#,
    ] {
        rejects_without_echo::<ExpectedDestination>(invalid);
    }
    let oid = serde_json::to_string(present.oid().unwrap()).unwrap();
    rejects_without_echo::<ExpectedDestination>(&format!(r#"["present",{oid}]"#));
    rejects_without_echo::<ExpectedDestination>(&format!(
        r#"{{"kind":{{"present":null}},"oid":{oid}}}"#
    ));
    rejects_without_echo::<ExpectedDestination>(&format!(r#"{{"kind":"absent","oid":{oid}}}"#));
    rejects_without_echo::<ExpectedDestination>(&format!(
        r#"{{"kind":"present","oid":{oid},"oid":{oid}}}"#
    ));
}

#[test]
fn digest_syntax_and_role_types_preserve_full_sha256_prefix() {
    let wire = format!("sha256:{}", "a".repeat(64));
    let digest = ContentDigest::parse(&wire).unwrap();
    assert_eq!(digest.as_str(), wire);
    assert_eq!(digest.hex(), "a".repeat(64));
    assert_eq!(
        ContentDigest::from_sha256([0xab; 32]).as_str(),
        format!("sha256:{}", "ab".repeat(32))
    );
    round_trip(&digest);
    round_trip(&PlanDigest::from_content(digest.clone()));
    round_trip(&PublicationDigest::from_content(digest.clone()));
    round_trip(&PolicyDigest::from_content(digest.clone()));
    assert_eq!(PlanDigest::DOMAIN, DigestDomain::SigningPlan);
    assert_eq!(PublicationDigest::DOMAIN, DigestDomain::Publication);
    assert_eq!(PolicyDigest::DOMAIN, DigestDomain::EffectivePolicy);
    assert_eq!(PlanDigest::parse(&wire).unwrap().into_content(), digest);
    for invalid in [
        "a".repeat(64),
        format!("SHA256:{}", "a".repeat(64)),
        format!("sha256:{}", "A".repeat(64)),
        format!("sha256:{}", "a".repeat(63)),
        format!("sha256:{}", "a".repeat(65)),
        format!("sha256:{}\n", "a".repeat(63)),
        format!("sha1:{}", "a".repeat(40)),
    ] {
        assert!(ContentDigest::parse(&invalid).is_err());
    }
    rejects_without_echo::<ContentDigest>("\"sensitive-marker\"");
    rejects_without_echo::<PublicationDigest>("\"sensitive-marker\"");
}

#[test]
fn digest_domain_registry_has_exact_distinct_versioned_prefixes() {
    let mut prefixes = BTreeSet::new();
    for domain in DigestDomain::ALL {
        let expected = format!("GPGsignSystem\0{}\0v1\0", domain.as_str());
        assert_eq!(domain.prefix(), expected.as_bytes());
        assert!(prefixes.insert(domain.prefix()));
        assert_eq!(DigestDomain::from_str(domain.as_str()).unwrap(), domain);
        round_trip(&domain);
    }
    assert_eq!(prefixes.len(), 10);
    for invalid in [
        "",
        "SigningPlan",
        "signing_plan",
        "signing-plan\0",
        "signing-plan-v2",
    ] {
        assert!(DigestDomain::from_str(invalid).is_err());
    }
    rejects_without_echo::<DigestDomain>("\"sensitive-marker\"");
}

#[test]
fn fingerprints_are_canonical_40_hex_with_explicit_config_normalization() {
    let canonical = "0123456789ABCDEF0123456789ABCDEF01234567";
    let fingerprint = PublicFingerprint::parse(canonical).unwrap();
    assert_eq!(fingerprint.as_str(), canonical);
    round_trip(&fingerprint);
    assert_eq!(
        PublicFingerprint::from_config(&canonical.to_lowercase()).unwrap(),
        fingerprint
    );
    for invalid in [
        canonical.to_lowercase(),
        "A".repeat(39),
        "A".repeat(41),
        "A".repeat(64),
        format!("{}G", "A".repeat(39)),
        format!("{} ", "A".repeat(39)),
    ] {
        assert!(PublicFingerprint::parse(&invalid).is_err());
    }
    rejects_without_echo::<PublicFingerprint>("\"sensitive-marker\"");
}

#[test]
fn opaque_git_bytes_round_trip_non_utf8_without_debug_content() {
    let bytes: Vec<u8> = (0..=255).collect();
    let value = GitBytes::from_bytes(&bytes).unwrap();
    assert_eq!(
        GitBytes::from_base64(&value.to_base64())
            .unwrap()
            .as_bytes(),
        bytes
    );
    assert_eq!(value.clone().into_bytes(), bytes);
    round_trip(&value);
    let sensitive = GitBytes::from_bytes(b"sensitive-marker").unwrap();
    assert!(!format!("{sensitive:?}").contains("sensitive-marker"));
    for (encoded, raw) in [
        ("", &b""[..]),
        ("Zg==", &b"f"[..]),
        ("Zm8=", &b"fo"[..]),
        ("Zm9v", &b"foo"[..]),
    ] {
        assert_eq!(GitBytes::from_base64(encoded).unwrap().as_bytes(), raw);
    }
}

#[test]
fn base64_requires_padding_alphabet_and_zero_unused_bits() {
    for invalid in [
        "Zg", "Zg=", "Zg===", "Zg==\n", " Zg==", "Zg== ", "Zh==", "Zm9=", "====", "A===", "=AAA",
        "AA=A", "Zg==Zg==", "__8=", "--8=", "é===",
    ] {
        assert!(
            GitBytes::from_base64(invalid).is_err(),
            "invalid base64 accepted"
        );
    }
    rejects_without_echo::<GitBytes>("\"sensitive-marker\"");
    rejects_without_echo::<GitBytes>("[1,2,3]");
}

#[test]
fn metadata_limit_applies_before_decode_and_on_decoded_size() {
    let bytes = vec![0xff; MAX_GIT_BYTES];
    let at_limit = GitBytes::from_bytes(&bytes).unwrap();
    let encoded = at_limit.to_base64();
    assert_eq!(encoded.len(), MAX_GIT_BYTES_BASE64);
    assert_eq!(
        GitBytes::from_base64(&encoded).unwrap().len(),
        MAX_GIT_BYTES
    );
    assert_eq!(
        GitBytes::from_bytes(&vec![0; MAX_GIT_BYTES + 1]),
        Err(DomainError::MetadataSize)
    );
    assert_eq!(
        GitBytes::from_base64(&"A".repeat(MAX_GIT_BYTES_BASE64 + 4)),
        Err(DomainError::MetadataSize)
    );
    // Same encoded-length ceiling can represent two bytes beyond the raw cap.
    assert_eq!(
        GitBytes::from_base64(&"A".repeat(MAX_GIT_BYTES_BASE64)),
        Err(DomainError::MetadataSize)
    );
    let one_extra = format!("{}=", "A".repeat(MAX_GIT_BYTES_BASE64 - 1));
    assert_eq!(
        GitBytes::from_base64(&one_extra),
        Err(DomainError::MetadataSize)
    );
}

#[test]
fn integer_values_are_safe53_and_arithmetic_never_wraps() {
    for boundary in [0, 1, MAX_SAFE_INTEGER] {
        let seconds = UtcSeconds::new(boundary).unwrap();
        let revision = RowVersion::new(boundary).unwrap();
        assert_eq!(seconds.as_u64(), boundary);
        assert_eq!(revision.as_u64(), boundary);
        round_trip(&seconds);
        round_trip(&revision);
    }
    assert_eq!(
        UtcSeconds::new(MAX_SAFE_INTEGER + 1),
        Err(DomainError::IntegerRange)
    );
    assert!(RowVersion::new(u64::MAX).is_err());
    assert_eq!(
        UtcSeconds::new(10)
            .unwrap()
            .checked_add(2)
            .unwrap()
            .as_u64(),
        12
    );
    assert_eq!(
        UtcSeconds::new(10)
            .unwrap()
            .checked_sub(2)
            .unwrap()
            .as_u64(),
        8
    );
    assert_eq!(
        UtcSeconds::new(MAX_SAFE_INTEGER).unwrap().checked_add(1),
        Err(DomainError::ArithmeticOverflow)
    );
    assert_eq!(
        UtcSeconds::new(1).unwrap().checked_add(u64::MAX),
        Err(DomainError::ArithmeticOverflow)
    );
    assert_eq!(
        UtcSeconds::new(0).unwrap().checked_sub(1),
        Err(DomainError::ArithmeticOverflow)
    );
    assert_eq!(RowVersion::new(0).unwrap().next().unwrap().as_u64(), 1);
    assert_eq!(
        RowVersion::new(MAX_SAFE_INTEGER).unwrap().next(),
        Err(DomainError::VersionExhausted)
    );
}

#[test]
fn integer_deserialization_rejects_other_types_and_noninteger_tokens() {
    for invalid in [
        "-1",
        "-0",
        "0.0",
        "1e0",
        "9007199254740992",
        "18446744073709551616",
        "true",
        "false",
        "null",
        "\"sensitive-marker\"",
        "{}",
        "[]",
    ] {
        rejects_without_echo::<UtcSeconds>(invalid);
        rejects_without_echo::<RowVersion>(invalid);
    }
}

#[test]
fn aliases_follow_exact_schema_case_and_byte_limits() {
    for valid in ["a", "repo-1", "gpg-main", &"a".repeat(64)] {
        let value = ConfigAlias::new(valid).unwrap();
        assert_eq!(value.as_str(), valid);
        round_trip(&value);
    }
    for invalid in [
        "",
        "A",
        "1repo",
        "-repo",
        "repo_name",
        "repo.name",
        "a/b",
        "a b",
        "répo",
        &"a".repeat(65),
    ] {
        assert!(ConfigAlias::new(invalid).is_err());
    }
    rejects_without_echo::<ConfigAlias>("\"sensitive-marker!\"");
}

#[test]
fn oversized_and_malformed_inputs_never_escape_in_errors() {
    let input = format!("sensitive-marker{}", "x".repeat(2_000_000));
    assert_eq!(
        UuidId::parse(&input).unwrap_err().to_string(),
        "UUID_INVALID"
    );
    assert_eq!(HeadRef::new(&input).unwrap_err().to_string(), "REF_INVALID");
    assert_eq!(
        ContentDigest::parse(&input).unwrap_err().to_string(),
        "DIGEST_INVALID"
    );
    assert_eq!(
        EndpointLocator::new(&input).unwrap_err().to_string(),
        "ENDPOINT_SIZE"
    );
    let json = serde_json::to_string(&input).unwrap();
    rejects_without_echo::<UuidId>(&json);
    rejects_without_echo::<GitBytes>(&json);
    rejects_without_echo::<EndpointLocator>(&json);
}
