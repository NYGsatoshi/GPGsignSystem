use std::collections::BTreeSet;

use gpgsign_contracts::{
    ContractError, DigestDomain, MAX_DOCUMENT_BYTES, canonicalize, digest, parse_strict,
};
use serde_json::{Value, json};

fn rejected<T>(result: Result<T, ContractError>, code: &str) {
    assert_eq!(result.err().expect("input should be rejected").code(), code);
}

#[test]
fn duplicate_members_are_rejected_after_escape_decoding_at_every_depth() {
    for input in [
        br#"{"a":1,"a":2}"#.as_slice(),
        br#"{"nested":{"a":1,"\u0061":2}}"#,
        br#"[{"\u0061":0,"a":0}]"#,
        br#"{"\n":1,"\u000a":2}"#,
    ] {
        rejected(parse_strict(input), "DUPLICATE_MEMBER");
    }
    assert!(parse_strict(br#"[{"a":1},{"a":2}]"#).is_ok());
}

#[test]
fn integer_lexical_profile_is_checked_before_serde_discards_tokens() {
    for (input, code) in [
        ("1.0", "FLOAT_FORBIDDEN"),
        ("1e0", "FLOAT_FORBIDDEN"),
        ("1E+1", "FLOAT_FORBIDDEN"),
        ("-0.0", "FLOAT_FORBIDDEN"),
        ("-0", "NONCANONICAL_INTEGER"),
        ("NaN", "NONFINITE_FORBIDDEN"),
        ("Infinity", "NONFINITE_FORBIDDEN"),
        ("-Infinity", "NONFINITE_FORBIDDEN"),
        ("9007199254740992", "INTEGER_RANGE"),
        ("-9007199254740992", "INTEGER_RANGE"),
        ("99999999999999999999999999999999", "INTEGER_RANGE"),
        ("01", "INVALID_JSON"),
        ("-01", "INVALID_JSON"),
        ("+1", "INVALID_JSON"),
        ("--1", "INVALID_JSON"),
    ] {
        rejected(parse_strict(input.as_bytes()), code);
    }
    for input in ["0", "-1", "9007199254740991", "-9007199254740991"] {
        assert_eq!(
            canonicalize(&parse_strict(input.as_bytes()).unwrap()).unwrap(),
            input.as_bytes()
        );
    }
}

#[test]
fn invalid_utf8_bom_unpaired_surrogates_and_non_ascii_members_are_rejected() {
    for input in [
        b"\"\xff\"".as_slice(),
        b"\"\xc0\x80\"",
        b"\"\xed\xa0\x80\"",
        b"\"\xf4\x90\x80\x80\"",
    ] {
        rejected(parse_strict(input), "INVALID_JSON");
    }
    rejected(parse_strict(b"\xef\xbb\xbf{}"), "BOM_FORBIDDEN");
    for input in [
        br#""\ud800""#.as_slice(),
        br#""\udc00""#,
        br#""\ud800A""#,
        br#""\ud800\u0041""#,
        br#""\udc00\ud800""#,
    ] {
        rejected(parse_strict(input), "UNICODE_SCALAR_REQUIRED");
    }
    for input in [r#"{"é":1}"#, r#"{"\u00e9":1}"#, r#"{"\ud83d\udd12":1}"#] {
        rejected(parse_strict(input.as_bytes()), "ASCII_MEMBER_REQUIRED");
    }
    assert_eq!(parse_strict(br#""\ud83d\udd12""#).unwrap(), json!("🔒"));
    assert_eq!(parse_strict(br#""\u0000""#).unwrap(), json!("\0"));
}

#[test]
fn malformed_documents_and_trailing_data_are_not_partially_accepted() {
    for input in [
        "",
        " ",
        "{",
        "[",
        r#"{"x":}"#,
        r#"{"x" 1}"#,
        r#"{x:1}"#,
        "[1,]",
        r#"{"x":1,}"#,
        r#"{"x":1}{}"#,
        "true false",
        "nullx",
        r#""\x00""#,
        r#""\uZZZZ""#,
        "\"\n\"",
        "1\0",
    ] {
        assert!(parse_strict(input.as_bytes()).is_err(), "{input:?}");
    }
    assert!(parse_strict(b" \r\n\t {\"x\":1} \r\n\t").is_ok());
}

#[test]
fn exact_root_one_depth_boundary_is_shared_by_parser_and_serializer() {
    for objects in [false, true] {
        let mut input = "0".to_owned();
        for _ in 0..31 {
            input = if objects {
                format!("{{\"x\":{input}}}")
            } else {
                format!("[{input}]")
            };
        }
        let value = parse_strict(input.as_bytes()).expect("scalar leaf at depth 32");
        assert_eq!(canonicalize(&value).unwrap(), input.as_bytes());
        let too_deep = if objects {
            format!("{{\"x\":{input}}}")
        } else {
            format!("[{input}]")
        };
        rejected(parse_strict(too_deep.as_bytes()), "DOCUMENT_DEPTH");
        let structured = if objects {
            json!({"x": value})
        } else {
            json!([value])
        };
        rejected(canonicalize(&structured), "DOCUMENT_DEPTH");
    }
    // The preflight rejects this without recursively allocating a JSON tree.
    let hostile = format!("{}0{}", "[".repeat(100_000), "]".repeat(100_000));
    rejected(parse_strict(hostile.as_bytes()), "DOCUMENT_DEPTH");
}

#[test]
fn input_and_canonical_output_limits_are_both_enforced() {
    rejected(
        parse_strict(&vec![b' '; MAX_DOCUMENT_BYTES + 1]),
        "DOCUMENT_SIZE",
    );
    let value = Value::String("a".repeat(MAX_DOCUMENT_BYTES - 2));
    let at_limit = canonicalize(&value).unwrap();
    assert_eq!(at_limit.len(), MAX_DOCUMENT_BYTES);
    assert_eq!(parse_strict(&at_limit).unwrap(), value);
    rejected(
        canonicalize(&Value::String("a".repeat(MAX_DOCUMENT_BYTES - 1))),
        "DOCUMENT_SIZE",
    );
    // Decoded byte length alone cannot bound escaped canonical output.
    rejected(
        canonicalize(&Value::String("\0".repeat(MAX_DOCUMENT_BYTES / 6 + 1))),
        "DOCUMENT_SIZE",
    );
}

#[test]
fn canonical_bytes_match_the_restricted_unicode_and_escape_rules() {
    let value = json!({
        "z": [true, null, 9007199254740991_u64],
        "a": "\u{000f}\u{0008}\t\n\u{000c}\r/\\\"\u{2028}🔒"
    });
    let expected =
        "{\"a\":\"\\u000f\\b\\t\\n\\f\\r/\\\\\\\"\u{2028}🔒\",\"z\":[true,null,9007199254740991]}";
    assert_eq!(canonicalize(&value).unwrap(), expected.as_bytes());
    assert_ne!(
        canonicalize(&json!({"x": "é"})).unwrap(),
        canonicalize(&json!({"x": "e\u{301}"})).unwrap()
    );
    rejected(canonicalize(&json!({"é": 1})), "ASCII_MEMBER_REQUIRED");
    rejected(canonicalize(&json!({"x": 1.0})), "UNSUPPORTED_JSON_TYPE");
    rejected(
        canonicalize(&json!({"x": 9007199254740992_u64})),
        "INTEGER_RANGE",
    );
}

#[test]
fn member_order_and_whitespace_do_not_change_content_but_array_order_does() {
    let left = parse_strict(br#"{"b":2, "a":[1,2]}"#).unwrap();
    let right = parse_strict(b" {\n\"a\" : [1,2],\"b\":2}\n").unwrap();
    assert_eq!(canonicalize(&left).unwrap(), canonicalize(&right).unwrap());
    assert_eq!(
        digest(&left, DigestDomain::SigningPlan).unwrap(),
        digest(&right, DigestDomain::SigningPlan).unwrap()
    );
    assert_ne!(
        digest(&left, DigestDomain::SigningPlan).unwrap(),
        digest(&json!({"b":2,"a":[2,1]}), DigestDomain::SigningPlan).unwrap()
    );
}

#[test]
fn every_digest_domain_has_a_distinct_exact_prefix() {
    let hashes: BTreeSet<_> = DigestDomain::ALL
        .into_iter()
        .map(|domain| {
            let expected = format!("GPGsignSystem\0{}\0v1\0", domain.as_str());
            assert_eq!(domain.prefix(), expected.as_bytes());
            digest(&json!({"x": 1}), domain).unwrap().to_string()
        })
        .collect();
    assert_eq!(hashes.len(), DigestDomain::ALL.len());
    assert!("unknown".parse::<DigestDomain>().is_err());
    assert!("Signing-Plan".parse::<DigestDomain>().is_err());
}
