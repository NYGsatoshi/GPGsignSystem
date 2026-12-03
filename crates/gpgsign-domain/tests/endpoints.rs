use gpgsign_domain::{
    DomainError, EndpointId, EndpointIdentity, EndpointLocator, EndpointTransport,
    MAX_ENDPOINT_BYTES,
};

#[test]
fn approved_urls_normalize_only_scheme_host_default_port_and_trailing_slash() {
    for (input, canonical, transport) in [
        (
            "https://EXAMPLE.invalid:443/Owner/Repo.git/",
            "https://example.invalid/Owner/Repo.git",
            EndpointTransport::Https,
        ),
        (
            "HTTPS://EXAMPLE.invalid:0443/Owner/Repo.git",
            "https://example.invalid/Owner/Repo.git",
            EndpointTransport::Https,
        ),
        (
            "https://EXAMPLE.invalid:8443/p.git",
            "https://example.invalid:8443/p.git",
            EndpointTransport::Https,
        ),
        (
            "ssh://git@EXAMPLE.invalid:22/p.git",
            "ssh://git@example.invalid/p.git",
            EndpointTransport::Ssh,
        ),
        (
            "ssh://Public.User@EXAMPLE.invalid:2222/p.git",
            "ssh://Public.User@example.invalid:2222/p.git",
            EndpointTransport::Ssh,
        ),
        (
            "ssh://example.invalid/p.git",
            "ssh://example.invalid/p.git",
            EndpointTransport::Ssh,
        ),
        (
            "ssh://git@[2001:DB8::1]:22/p.git",
            "ssh://git@[2001:db8::1]/p.git",
            EndpointTransport::Ssh,
        ),
        (
            "https://[::1]:443/p.git",
            "https://[::1]/p.git",
            EndpointTransport::Https,
        ),
        (
            "https://example.invalid/owner/a+b.git",
            "https://example.invalid/owner/a+b.git",
            EndpointTransport::Https,
        ),
    ] {
        let locator = EndpointLocator::new(input).unwrap();
        assert_eq!(locator.as_str(), canonical);
        assert_eq!(locator.canonical_identity(), canonical);
        assert_eq!(locator.transport(), transport);
        assert_eq!(EndpointLocator::new(locator.as_str()).unwrap(), locator);
        assert_eq!(
            EndpointLocator::from_canonical_identity(canonical).unwrap(),
            locator
        );
        let serialized = serde_json::to_string(&locator).unwrap();
        assert_eq!(
            serde_json::from_str::<EndpointLocator>(&serialized).unwrap(),
            locator
        );
    }
}

#[test]
fn local_normalization_retains_case_and_exposes_explicit_identity_namespace() {
    for (input, locator, identity) in [
        (
            "/Repo/project.git/",
            "/Repo/project.git",
            "local:/Repo/project.git",
        ),
        (
            "/repo with space/项目.git",
            "/repo with space/项目.git",
            "local:/repo with space/项目.git",
        ),
        (
            r"C:\Repos\Project.git\",
            "C:/Repos/Project.git",
            "local:C:/Repos/Project.git",
        ),
        (
            "d:/Repos/Project.git",
            "d:/Repos/Project.git",
            "local:d:/Repos/Project.git",
        ),
    ] {
        let value = EndpointLocator::new(input).unwrap();
        assert_eq!(value.as_str(), locator);
        assert_eq!(value.canonical_identity(), identity);
        assert_eq!(value.transport(), EndpointTransport::Local);
        assert_eq!(
            EndpointLocator::from_canonical_identity(identity).unwrap(),
            value
        );
        assert_eq!(EndpointLocator::new(value.as_str()).unwrap(), value);
        let serialized = serde_json::to_string(&value).unwrap();
        assert_eq!(
            serde_json::from_str::<EndpointLocator>(&serialized).unwrap(),
            value
        );
    }
    assert_ne!(
        EndpointLocator::new("/Repo/p.git").unwrap(),
        EndpointLocator::new("/repo/p.git").unwrap()
    );
    // Case-sensitive path text is never silently folded to deduplicate records.
    assert_ne!(
        EndpointLocator::new("C:/Repo/p.git").unwrap(),
        EndpointLocator::new("c:/Repo/p.git").unwrap()
    );
}

#[test]
fn credential_queries_fragments_and_encoded_or_helper_ambiguities_are_rejected() {
    for input in [
        "https://user:secret@example.invalid/p.git",
        "https://sensitive-marker@example.invalid/p.git",
        "ssh://user:secret@example.invalid/p.git",
        "ssh://@example.invalid/p.git",
        "ssh://a@b@example.invalid/p.git",
        "https://example.invalid/p.git?token=sensitive-marker",
        "https://example.invalid/p.git?",
        "https://example.invalid/p.git#fragment",
        "https://example.invalid/p.git#",
        "https://example.invalid/a/%2e%2e/p.git",
        "https://example.invalid/a/%252e%252e/p.git",
        "https://example.invalid/%41.git",
        "https://example.invalid/a\\b.git",
        "https://example.invalid/a/../p.git",
        "https://example.invalid/a/./p.git",
        "https://éxample.invalid/p.git",
        "https://example.invalid/项目.git",
        "https://example.invalid/p.git\n",
        "https://example.invalid/space name.git",
        "ext::sensitive-marker",
        "git://example.invalid/p.git",
        "http://example.invalid/p.git",
        "file:///tmp/p.git",
        "ssh+git://example.invalid/p.git",
        "git@example.invalid:p.git",
        "https://example.invalid",
        "https://example.invalid/",
        "https:///p.git",
    ] {
        let error = EndpointLocator::new(input).expect_err("must reject invalid endpoint");
        assert_eq!(error, DomainError::InvalidEndpoint);
        assert!(!error.to_string().contains("sensitive-marker"));
    }
}

#[test]
fn authorities_and_local_paths_fail_closed_on_unqualified_forms() {
    for input in [
        "https://example.invalid:/p.git",
        "https://example.invalid:65536/p.git",
        "https://example.invalid:+443/p.git",
        "https://example.invalid:-1/p.git",
        "https://example.invalid:port/p.git",
        "https://example.invalid:1:2/p.git",
        "https://[bad/p.git",
        "https://[example.invalid]/p.git",
        "https://[127.0.0.1]/p.git",
        "https://[::1]suffix/p.git",
        "https://[::1]:/p.git",
        "https://::1/p.git",
        "https://-bad.invalid/p.git",
        "https://bad-.invalid/p.git",
        "https://bad..invalid/p.git",
        "https://bad_host.invalid/p.git",
        "https://example.invalid/a\"b.git",
        "/a/../p.git",
        "/a/./p.git",
        "/a/..\\p.git",
        "/a/\0p.git",
        "/a/\np.git",
        "/",
        "//server/share/repo.git",
        "relative/repo.git",
        "C:relative.git",
        "C:/",
        r"\\server\share\repo.git",
        r"\\?\C:\repo.git",
        "local:/repo.git",
    ] {
        assert!(
            EndpointLocator::new(input).is_err(),
            "unsupported lexical form accepted"
        );
    }
    let long_label = format!("https://{}.invalid/p.git", "a".repeat(64));
    assert!(EndpointLocator::new(&long_label).is_err());
}

#[test]
fn endpoint_byte_budget_applies_before_normalization_and_canonical_input_is_exact() {
    let at_limit = format!("/{}", "a".repeat(MAX_ENDPOINT_BYTES - 1));
    assert_eq!(
        EndpointLocator::new(&at_limit).unwrap().as_str().len(),
        MAX_ENDPOINT_BYTES
    );
    assert_eq!(
        EndpointLocator::new(&format!("{at_limit}/")),
        Err(DomainError::EndpointSize)
    );
    let unicode_over = format!("/{}", "é".repeat(MAX_ENDPOINT_BYTES / 2));
    assert_eq!(
        EndpointLocator::new(&unicode_over),
        Err(DomainError::EndpointSize)
    );
    assert!(EndpointLocator::from_canonical_identity("https://EXAMPLE.invalid/p.git").is_err());
    assert!(EndpointLocator::from_canonical_identity("https://example.invalid:443/p.git").is_err());
    assert!(EndpointLocator::from_canonical_identity("local:/Repo/p.git/").is_err());
    assert!(
        EndpointLocator::from_canonical_identity("local:https://example.invalid/p.git").is_err()
    );
}

#[test]
fn endpoint_identity_is_a_syntax_record_and_never_echoes_bad_inputs() {
    let id = EndpointId::parse("00000000-0000-0000-0000-000000000001").unwrap();
    let locator = EndpointLocator::new("https://example.invalid/private/path.git").unwrap();
    let record = EndpointIdentity::new(id.clone(), locator.clone());
    assert_eq!(record.endpoint_id(), &id);
    assert_eq!(record.locator(), &locator);
    assert!(!format!("{record:?}").contains("private/path"));
    let serialized = serde_json::to_string(&record).unwrap();
    assert_eq!(
        serde_json::from_str::<EndpointIdentity>(&serialized).unwrap(),
        record
    );
    for input in [
        r#"{"endpoint_id":"sensitive-marker","locator":"https://example.invalid/p.git"}"#,
        r#"{"endpoint_id":"00000000-0000-0000-0000-000000000001","locator":"https://sensitive-marker@example.invalid/p.git"}"#,
        r#"{"endpoint_id":"00000000-0000-0000-0000-000000000001","locator":"https://example.invalid/p.git","sensitive-marker":true}"#,
        r#"{"endpoint_id":"00000000-0000-0000-0000-000000000001","locator":"https://example.invalid/p.git","locator":"https://example.invalid/p.git"}"#,
        r#"["00000000-0000-0000-0000-000000000001","https://example.invalid/p.git"]"#,
    ] {
        let error = serde_json::from_str::<EndpointIdentity>(input)
            .unwrap_err()
            .to_string();
        assert!(!error.contains("sensitive-marker"));
        assert!(error.len() < 160);
    }
}

#[test]
fn transports_are_only_canonical_strings() {
    for (text, expected) in [
        ("https", EndpointTransport::Https),
        ("ssh", EndpointTransport::Ssh),
        ("local", EndpointTransport::Local),
    ] {
        assert_eq!(text.parse::<EndpointTransport>().unwrap(), expected);
        let encoded = serde_json::to_string(&expected).unwrap();
        assert_eq!(
            serde_json::from_str::<EndpointTransport>(&encoded).unwrap(),
            expected
        );
    }
    for invalid in [
        r#"{"https":null}"#,
        r#"{"ssh":{}}"#,
        "null",
        "[]",
        "0",
        r#""HTTPS""#,
        r#""sensitive-marker""#,
    ] {
        let error = serde_json::from_str::<EndpointTransport>(invalid)
            .unwrap_err()
            .to_string();
        assert!(!error.contains("sensitive-marker"));
    }
}
