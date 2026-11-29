use super::*;
use yaml_rust2::yaml::Yaml;

/// One test per boolean spelling, so a changed table names the spelling
/// that moved. The set is Go's (`gopkg.in/yaml.v2`), which is case
/// sensitive and has no `nO`-style mixed forms.
macro_rules! boolean_spelling_tests {
    ($($name:ident: $spelling:literal => $expected:literal,)*) => {
        $(
            #[test]
            #[allow(non_snake_case)] // the spelling is the test name
            fn $name() {
                assert_eq!(
                    yaml_plain_scalar_bool($spelling),
                    Some($expected),
                    "Go resolves {:?} as a YAML 1.1 boolean",
                    $spelling
                );
            }
        )*
    };
}

boolean_spelling_tests! {
    yaml_boolean_y: "y" => true,
    yaml_boolean_Y: "Y" => true,
    yaml_boolean_yes: "yes" => true,
    yaml_boolean_Yes: "Yes" => true,
    yaml_boolean_YES: "YES" => true,
    yaml_boolean_true: "true" => true,
    yaml_boolean_True: "True" => true,
    yaml_boolean_TRUE: "TRUE" => true,
    yaml_boolean_on: "on" => true,
    yaml_boolean_On: "On" => true,
    yaml_boolean_ON: "ON" => true,
    yaml_boolean_n: "n" => false,
    yaml_boolean_N: "N" => false,
    yaml_boolean_no: "no" => false,
    yaml_boolean_No: "No" => false,
    yaml_boolean_NO: "NO" => false,
    yaml_boolean_false: "false" => false,
    yaml_boolean_False: "False" => false,
    yaml_boolean_FALSE: "FALSE" => false,
    yaml_boolean_off: "off" => false,
    yaml_boolean_Off: "Off" => false,
    yaml_boolean_OFF: "OFF" => false,
}

#[test]
fn mixed_case_and_numeral_words_are_not_booleans() {
    for text in ["nO", "yES", "TRue", "oN", "1", "0", "truey", "yes!", ""] {
        assert_eq!(
            yaml_plain_scalar_bool(text),
            None,
            "{text:?} is not a boolean spelling"
        );
    }
}

#[test]
fn the_null_table_is_go_s() {
    for text in ["", "~", "null", "Null", "NULL"] {
        assert!(yaml_plain_scalar_is_null(text), "{text:?} is null in Go");
    }
    for text in ["nUll", "NULLL", "none", "Nil", "~ "] {
        assert!(
            !yaml_plain_scalar_is_null(text),
            "{text:?} is not null in Go"
        );
    }
}

/// Every value here was measured against the Go frp v0.71.0 binary with
/// `serverPort`, per `/tmp/yaml-go-parity-contract.md`.
#[test]
fn go_integer_values_are_reproduced() {
    let table: &[(&str, Option<i64>)] = &[
        ("7000", Some(7000)),
        ("07000", Some(3584)), // legacy leading-zero octal
        ("07777", Some(4095)),
        ("017", Some(15)),
        ("007", Some(7)),
        ("00", Some(0)),
        ("000", Some(0)),
        ("080000", None),
        ("0o17", Some(15)),
        ("0O17", Some(15)),
        ("0x115c", Some(4444)),
        ("0X115C", Some(4444)),
        ("0b1010", Some(10)),
        ("0b101", Some(5)),
        ("0B101", Some(5)),
        ("+7911", Some(7911)),
        ("-017", Some(-15)),
        ("1_000", Some(1000)),
        ("7_9_1_1", Some(7911)),
        ("0", Some(0)),
        ("-0", Some(0)),
        // Not integers for Go: an invalid octal falls through to the float
        // rule, a bare prefix is a string, and an out-of-range body is not
        // an int at all.
        ("008", None),
        ("09999", None),
        ("0x", None),
        ("0b", None),
        ("9999999999999999999", None),
        ("-9223372036854775809", None),
        ("1e2", None),
        ("", None),
        ("abc", None),
    ];
    for (text, expected) in table {
        assert_eq!(yaml_go_int(text), *expected, "{text:?}");
    }
}

#[test]
fn i64_bounds_are_representable() {
    assert_eq!(yaml_go_int("9223372036854775807"), Some(i64::MAX));
    assert_eq!(yaml_go_int("-9223372036854775808"), Some(i64::MIN));
    assert_eq!(yaml_go_int("9223372036854775808"), None);
}

/// Go's `yamlStyleFloat` shape, from the harness's measured behaviour:
/// `1e1000` is *not* a real there (Go's `ParseFloat` fails on overflow).
#[test]
fn float_shapes_match_go() {
    for text in [
        "7777.0", "7777.5", "09999", "008", "5.", ".5", "1e2", "1E3", "+1.5", "-1.5e-2",
    ] {
        assert!(yaml_style_float(text), "{text:?} is a Go float shape");
    }
    for text in [
        "1:30",
        "2001-12-14",
        "0x10",
        ".",
        "",
        "e3",
        "1e",
        "1_0",
        ".inf",
        "abc",
        "1.5.5",
    ] {
        assert!(!yaml_style_float(text), "{text:?} is not a Go float shape");
    }
}

#[test]
fn non_finite_spellings_are_canonical() {
    let table: &[(&str, Option<&str>)] = &[
        (".inf", Some(".inf")),
        (".Inf", Some(".inf")),
        (".INF", Some(".inf")),
        ("+.inf", Some(".inf")),
        ("+.INF", Some(".inf")),
        ("-.inf", Some("-.inf")),
        ("-.Inf", Some("-.inf")),
        (".nan", Some(".nan")),
        (".NaN", Some(".nan")),
        (".NAN", Some(".nan")),
        // Neither reader resolves a signed NaN spelling; keep it as written.
        ("-.nan", None),
        ("+.nan", None),
        ("inf", None),
        ("nan", None),
    ];
    for (text, expected) in table {
        assert_eq!(non_finite_spelling(text), *expected, "{text:?}");
    }
}

/// Go renders an integral `float64` without a fraction, so those values have
/// to reach the TOML pipeline as integers (`serverPort: 7777.0` is 7777).
#[test]
fn integral_reals_become_integer_json_numbers() {
    let table: &[(f64, Option<&str>)] = &[
        (7777.0, Some("7777")),
        (1000.0, Some("1000")),
        (-15.0, Some("-15")),
        (1.5, None),
        (1e19, None),
        (-9.223372036854776e18, Some("-9223372036854775808")),
    ];
    for (value, expected) in table {
        let rendered = integral_json_number(*value).map(|number| number.to_string());
        assert_eq!(rendered.as_deref(), *expected, "{value}");
    }
    assert!(integral_json_number(f64::INFINITY).is_none());
    assert!(integral_json_number(f64::NAN).is_none());
}

fn resolved(text: &str) -> serde_json::Value {
    yaml_value_to_json(&yaml_plain_scalar(text)).expect("a plain scalar resolves")
}

fn integer(text: &str) -> i64 {
    match yaml_plain_scalar(text) {
        YamlNode::Resolved(Yaml::Integer(value)) => value,
        other => panic!("{text:?} should resolve to an integer, got {other:?}"),
    }
}

/// The end-to-end projection of a plain scalar, with the Go measurement it
/// reproduces (all per `/tmp/yaml-go-parity-contract.md`).
#[test]
fn plain_scalars_resolve_like_go() {
    assert_eq!(integer("017"), 15);
    assert_eq!(integer("007"), 7);
    assert_eq!(integer("07000"), 3584);
    assert_eq!(integer("0b101"), 5);
    assert_eq!(integer("1_000"), 1000);
    assert_eq!(integer("0x115c"), 4444);
    assert_eq!(integer("+7911"), 7911);
    // An invalid octal is a float for Go; the JSON projection of an integral
    // float is an integer, so an integer field still accepts it.
    assert_eq!(resolved("008"), serde_json::json!(8));
    assert_eq!(resolved("080000"), serde_json::json!(80000));
    assert_eq!(resolved("09999"), serde_json::json!(9999));
    assert_eq!(resolved("7777.0"), serde_json::json!(7777));
    assert_eq!(resolved("7777.5"), serde_json::json!(7777.5));
    assert_eq!(resolved("yes"), serde_json::json!(true));
    assert_eq!(resolved("off"), serde_json::json!(false));
    assert_eq!(resolved("NULL"), serde_json::Value::Null);
    assert_eq!(resolved("~"), serde_json::Value::Null);
    assert_eq!(resolved(""), serde_json::Value::Null);
    // Not numbers or booleans: preserve the text.
    assert_eq!(resolved("nO"), serde_json::json!("nO"));
    assert_eq!(resolved("1e1000"), serde_json::json!("1e1000"));
    assert_eq!(resolved("2001-12-14"), serde_json::json!("2001-12-14"));
    assert_eq!(resolved("1:30"), serde_json::json!("1:30"));
    // Non-finites keep their canonical text (Go cannot marshal them).
    assert_eq!(resolved(".inf"), serde_json::json!(".inf"));
    assert_eq!(resolved("-.Inf"), serde_json::json!("-.inf"));
    assert_eq!(resolved(".NaN"), serde_json::json!(".nan"));
    assert_eq!(resolved("-.nan"), serde_json::json!("-.nan"));
    assert_eq!(resolved("hello"), serde_json::json!("hello"));
}

/// A tag whose body is shared by two arms.
fn core_tag(suffix: &str) -> Option<yaml_rust2::parser::Tag> {
    Some(yaml_rust2::parser::Tag {
        handle: "tag:yaml.org,2002:".to_string(),
        suffix: suffix.to_string(),
    })
}

/// Go's resolver decides with `resolveTable[in[0]]`, and `'_'` maps to 0, so
/// an underscore-prefixed body never reaches the int/float branch: `_100`
/// stays the string `_100` there (`serverPort: _100` is "cannot unmarshal
/// string into int"), `_1` stays `_1`, and `!!int _100` cannot satisfy its
/// tag. The gate has to cover the **float fallthrough** too, or `_100` fails
/// the integer attempt and is still retyped as the integral real 100.
#[test]
fn underscore_prefixed_scalars_stay_strings() {
    for text in ["_100", "_1", "__1", "_0x10", "_1.5", "_100_", "_", "__"] {
        assert_eq!(yaml_go_int(text), None, "{text:?} is not an int for Go");
        assert_eq!(
            resolved(text),
            serde_json::json!(text),
            "{text:?} must stay the string it was written as"
        );
    }
    // A sign *does* select Go's numeric branch, and the `_` is then removed:
    // `+_100` is the integer 100 there (measured), unlike the bare `_100`.
    assert_eq!(integer("+_100"), 100);
    assert_eq!(integer("-_100"), -100);

    // Go only strips `_` once the first byte has already selected a numeric
    // branch, so a valid separator is still removed: `1_000` is 1000.
    assert_eq!(integer("1_000"), 1000);
    assert_eq!(integer("7_9_1_1"), 7911);

    // The numeric tags reject the same bodies instead of accepting them.
    for (suffix, text) in [("int", "_100"), ("float", "_100"), ("float", "_1.5")] {
        assert!(
            matches!(
                scalar_node(
                    text.to_string(),
                    yaml_rust2::scanner::TScalarStyle::Plain,
                    core_tag(suffix)
                ),
                YamlNode::Bad(_)
            ),
            "!!{suffix} {text:?} must be an error"
        );
    }
}

/// The tab cases were measured against both Go frp and `yaml-rust2`, per the
/// review's `§4.3`: these are the ones `yaml-rust2` silently accepts.
#[test]
fn tab_indentation_is_rejected_where_go_rejects_it() {
    let table: &[(&str, Option<(usize, usize)>)] = &[
        ("\ta: 1\n", Some((1, 1))),
        (" \ta: 1\n", Some((1, 2))),
        ("- \ta: 1\n", Some((1, 3))),
        ("x: |\n  \tfoo\n", Some((2, 3))),
        ("x: >\n  \tfoo\n", Some((2, 3))),
        ("x: |\n\tfoo\n", Some((2, 1))),
        ("# c\n\tx: 1\n", Some((2, 1))),
        ("x: foo\n\tbar\n", Some((2, 1))),
        ("x: 1\n\n\tb: 2\n", Some((3, 1))),
        ("a: 1\n \tb: 2\n", Some((2, 2))),
    ];
    for (source, expected) in table {
        assert_eq!(yaml_indentation_tab(source), *expected, "{source:?}");
    }
}

/// These are the shapes the **pre-check** [`yaml_indentation_tab`] allows,
/// because Go allows them — inside a flow collection, as separation within a
/// line, and in a block scalar whose indentation is already established.
///
/// This is *not* a claim that the parser accepts them end-to-end.
/// `yaml-rust2`'s scanner applies its own, stricter rule on top, and refuses
/// two shapes Go accepts: a tab-indented flow collection
/// (`metadatas: {\n\tk: v\n}` → `tabs disallowed within this context`) and an
/// unindented flow continuation (`x: [1,\n2]` → `invalid indentation in
/// flow construct`). Both
/// are loud refusals, listed in the migration notes on [`yaml_to_toml`]. The
/// test pins only the allow-list of this helper, so a change to either the
/// helper or the scanner shows up as a failure here rather than silently.
#[test]
fn tab_pre_check_allows_shapes_the_scanner_independently_refuses() {
    for source in [
        "a: \t1\n",
        "{\ta: 1}\n",
        "x: [\t1, 2]\n",
        "x: [1,\n\t2]\n",
        "x: {\na: 1,\n\tb: 2}\n",
        "x: |\n  a\n  \tb\n",
        "x: |\n  a\n\t\n",
        "x: 1\n",
    ] {
        assert_eq!(yaml_indentation_tab(source), None, "{source:?}");
    }
}

#[test]
fn block_scalar_headers_are_recognised() {
    for content in [
        "x: |", "x: >", "x: |-", "x: >+", "x: |2", "x: |2-", "x: >-2",
    ] {
        assert!(block_scalar_header(content), "{content:?}");
    }
    for content in ["x: a", "x: a>", "x: '|'", "x: |x", ""] {
        assert!(!block_scalar_header(content), "{content:?}");
    }
}

#[test]
fn comments_are_stripped_only_after_whitespace() {
    assert_eq!(strip_comment("x: 1 # c"), "x: 1 ");
    assert_eq!(strip_comment("# c"), "");
    assert_eq!(strip_comment("x: a#b"), "x: a#b");
    assert_eq!(strip_comment("x: 1"), "x: 1");
}

#[test]
fn a_document_end_marker_is_detected() {
    for source in ["...", "...\n", "a: 1\n...\n", "a: 1\n... # end\n"] {
        assert!(yaml_has_document_end_marker(source), "{source:?}");
    }
    for source in ["", "a: 1\n", "...foo\n", "a: \n"] {
        assert!(!yaml_has_document_end_marker(source), "{source:?}");
    }
}

/// The proportional rule alone is not a bound on the tree: inert bytes
/// inflate it, so a padded alias bomb would be allowed millions of nodes.
/// The absolute ceiling is what bounds the expanded node count, and it must
/// not let a large input raise the allowance above it.
#[test]
fn the_expansion_budget_is_clamped_to_an_absolute_ceiling() {
    assert_eq!(YamlReceiver::new(1_048_576).alias_budget, 400_000);
    assert_eq!(YamlReceiver::new(4_000).alias_budget, 400_000);
    assert_eq!(YamlReceiver::new(892).alias_budget, 100_000);
    assert_eq!(YamlReceiver::new(0).alias_budget, 100_000);
    // Below the ceiling the ratio still applies, so a genuinely large
    // document is not refused for being large while it is still honest.
    assert_eq!(YamlReceiver::new(2_000).alias_budget, 200_000);
}

/// An alias bomb and a large honest document must not share an error
/// message. The cause is what the caller knows, not the size of the charge:
/// an alias of a scalar is charged exactly one node, like a plain scalar.
#[test]
fn over_budget_messages_name_the_right_cause() {
    assert_eq!(
        over_budget_message(true, 400_000),
        "alias expansion limit exceeded"
    );
    assert_eq!(
        over_budget_message(false, 400_000),
        "document exceeds the node limit (400000 nodes)"
    );
}

/// The byte ceiling has its own wording, distinct from the node ceiling, so a
/// refusal says which budget was crossed.
#[test]
fn over_byte_budget_messages_name_the_right_cause() {
    assert_eq!(
        over_byte_budget_message(false, 16),
        "document exceeds the byte limit (16 expanded value bytes)"
    );
    assert_eq!(
        over_byte_budget_message(true, MAX_EXPANDED_BYTES),
        format!("alias expansion limit exceeded ({MAX_EXPANDED_BYTES} expanded value bytes)")
    );
}

/// A real parse, kept only for the marker it hands back.
struct FirstMarker(Option<yaml_rust2::scanner::Marker>);

impl yaml_rust2::parser::MarkedEventReceiver for FirstMarker {
    fn on_event(&mut self, _event: yaml_rust2::parser::Event, mark: yaml_rust2::scanner::Marker) {
        self.0.get_or_insert(mark);
    }
}

/// A tag carries two strings (`handle`, `suffix`) that an alias deep-copies
/// like the scalar text; charging only the text let a 64 KiB tag bypass the
/// byte ceiling (a 64 KiB tag aliased 20 000 times was accepted at ~1.33 GB
/// peak RSS before this was charged).
#[test]
fn own_node_bytes_charges_a_tags_own_strings() {
    use yaml_rust2::parser::Tag;
    let tag = Tag {
        handle: "!".to_string(),
        suffix: "a".repeat(64 * 1024),
    };
    let node = YamlNode::Tagged(Box::new(tag), "x".to_string());
    assert_eq!(own_node_bytes(&node), 64 * 1024 + 1 + 1);
}

/// A scalar alias is charged **one** node per copy, so "the charge is bigger
/// than one" does not identify an alias: re-expanding a small scalar many
/// times is a pure alias bomb. The label follows the charge that crossed the
/// budget, not the document, so a mapping-shaped bomb crossing on a plain key
/// reports the node message; this test pins the shape where an alias crosses
/// (driven by hand — a real fixture reaching the floor costs ~200 KB–2 MB).
#[test]
fn a_consecutive_scalar_alias_bomb_reports_the_alias_limit() {
    let mut sink = FirstMarker(None);
    yaml_rust2::parser::Parser::new_from_str("x\n")
        .load(&mut sink, false)
        .expect("the probe document parses");
    let mark = sink.0.expect("the probe document emits an event");

    let mut receiver = YamlReceiver {
        alias_budget: 3,
        ..YamlReceiver::default()
    };
    let anchored = |text: &str, aid: usize| {
        yaml_rust2::parser::Event::Scalar(
            text.to_string(),
            yaml_rust2::scanner::TScalarStyle::Plain,
            aid,
            None,
        )
    };
    receiver
        .handle(yaml_rust2::parser::Event::SequenceStart(0, None), mark)
        .expect("a sequence starts");
    receiver
        .handle(anchored("s", 1), mark)
        .expect("the anchored scalar fits");
    for _ in 0..2 {
        receiver
            .handle(yaml_rust2::parser::Event::Alias(1), mark)
            .expect("an alias inside the three-node budget");
    }
    let error = receiver
        .handle(yaml_rust2::parser::Event::Alias(1), mark)
        .expect_err("the third alias exceeds the three-node budget");
    let message = error.to_string();
    assert!(
        message.starts_with("alias expansion limit exceeded"),
        "{message}"
    );
    assert!(!message.contains("node limit"), "{message}");
}

/// A scalar-alias bomb crosses the **byte** budget while its node count is
/// three orders of magnitude under the node budget, so the byte check — not
/// the node check — is what refuses it, and it refuses before cloning.
#[test]
fn a_scalar_alias_bomb_reports_the_byte_limit() {
    let mut sink = FirstMarker(None);
    yaml_rust2::parser::Parser::new_from_str("x\n")
        .load(&mut sink, false)
        .expect("the probe document parses");
    let mark = sink.0.expect("the probe document emits an event");

    let anchored = |text: &str, aid: usize| {
        yaml_rust2::parser::Event::Scalar(
            text.to_string(),
            yaml_rust2::scanner::TScalarStyle::Plain,
            aid,
            None,
        )
    };
    // The node budget is huge, so the byte budget is the only live ceiling.
    let mut receiver = YamlReceiver {
        alias_budget: 10_000,
        alias_byte_budget: 20,
        ..YamlReceiver::default()
    };
    receiver
        .handle(yaml_rust2::parser::Event::SequenceStart(0, None), mark)
        .expect("a sequence starts");
    receiver
        .handle(anchored("0123456789", 1), mark)
        .expect("the first 10-byte scalar fits the 20-byte budget");
    receiver
        .handle(yaml_rust2::parser::Event::Alias(1), mark)
        .expect("one copy is exactly at the budget");
    let error = receiver
        .handle(yaml_rust2::parser::Event::Alias(1), mark)
        .expect_err("the next copy passes the byte budget");
    let message = error.to_string();
    assert!(
        message.starts_with("alias expansion limit exceeded"),
        "{message}"
    );
    assert!(message.contains("expanded value bytes"), "{message}");
    assert!(!message.contains("node limit"), "{message}");
}
