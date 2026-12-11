use hubuum_client::openapi::models;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

mod registered {
    use super::*;
    include!("fixtures/openapi_roundtrip.rs");
}

fn roundtrip_as<T: DeserializeOwned + serde::Serialize>(
    value: &Value,
) -> Result<Value, serde_json::Error> {
    serde_json::to_value(serde_json::from_value::<T>(value.clone())?)
}

// Build independent JSON examples from the release snapshot. Exercise every
// named type, including each top-level alternative, against real Serde codecs.
fn example(schema: &Value, schemas: &Value, optional: bool, depth: usize) -> Value {
    if let Some(reference) = schema["$ref"].as_str() {
        if reference.ends_with("/StructuredSearchExpression") {
            let leaf = schemas["StructuredSearchExpression"]["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["properties"]["op"]["enum"][0] == "field")
                .unwrap();
            return example(leaf, schemas, optional, depth + 1);
        }
        return example(
            &schemas[reference.rsplit('/').next().unwrap()],
            schemas,
            optional,
            depth,
        );
    }
    if let Some(options) = schema["oneOf"].as_array() {
        return example(&options[0], schemas, optional, depth);
    }
    if let Some(parts) = schema["allOf"].as_array() {
        let mut object = json!({});
        for part in parts {
            let value = example(part, schemas, optional, depth);
            object
                .as_object_mut()
                .unwrap()
                .extend(value.as_object().unwrap().clone());
        }
        return object;
    }
    if let Some(values) = schema["enum"].as_array() {
        return values[0].clone();
    }
    let kind = schema["type"]
        .as_str()
        .or_else(|| schema["type"].get(0)?.as_str());
    match kind {
        Some("object") => {
            let mut object = json!({});
            if let Some(props) = schema["properties"].as_object() {
                let required = schema["required"].as_array();
                for (key, property) in props {
                    if (optional && depth < 3)
                        || required.is_some_and(|r| r.iter().any(|v| v == key))
                    {
                        object[key] = example(property, schemas, optional, depth + 1);
                    }
                }
            }
            object
        }
        Some("array") => {
            let count = schema["minItems"].as_u64().unwrap_or(0);
            Value::Array(
                (0..count)
                    .map(|_| example(&schema["items"], schemas, optional, depth + 1))
                    .collect(),
            )
        }
        Some("integer") => json!(schema["minimum"].as_i64().unwrap_or(1)),
        Some("number") => json!(0.5),
        Some("boolean") => json!(false),
        Some("string") => {
            let pattern = schema["pattern"].as_str().unwrap_or_default();
            if let Some(prefix) = ["hca1", "hai1", "hcv1"]
                .iter()
                .find(|p| pattern.contains(**p))
            {
                return json!(format!("{prefix}.{}", "a".repeat(64)));
            }
            if pattern.starts_with("^(local|") {
                return json!("local");
            }
            json!(match schema["format"].as_str() {
                Some("uuid") => "00000000-0000-4000-8000-000000000001",
                Some("date-time") => "2026-01-01T00:00:00+00:00",
                Some("uri") => "https://id.example/issuer",
                _ => "example",
            })
        }
        Some("null") => Value::Null,
        None => json!("free-form"),
        other => panic!("Unhandled schema type {other:?}"),
    }
}

#[test]
fn every_release_schema_round_trips_required_and_optional_properties() {
    let contract: Value = serde_json::from_str(include_str!("../openapi/operations.json")).unwrap();
    let schemas = &contract["schemas"];
    for (name, schema) in schemas.as_object().unwrap() {
        let variants = schema["oneOf"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_else(|| std::slice::from_ref(schema));
        for variant in variants {
            for optional in [false, true] {
                let input = example(variant, schemas, optional, 0);
                let output = registered::roundtrip(name, &input)
                    .unwrap_or_else(|e| panic!("{name}: {e}, example={input}"));
                assert_eq!(output, input, "wire shape changed for {name}");
            }
        }
    }
}

#[test]
fn optional_fields_enforce_nullability_on_input_and_preserve_null_on_output() {
    let request = json!({"group":"authentication", "expected_revision":1});
    let mut explicit = request.clone();
    explicit["release_ownership"] = Value::Null;
    assert!(serde_json::from_value::<models::SecurityCandidateRequest>(explicit).is_err());
    assert_eq!(
        roundtrip_as::<models::SecurityCandidateRequest>(&request).unwrap(),
        request
    );

    let null = json!({"default_page_limit":25,"expected_revision":1,"max_page_limit":null});
    assert_eq!(
        roundtrip_as::<models::PaginationSettingsRequest>(&null).unwrap(),
        null
    );
}

#[test]
fn oidc_signing_policy_checks_count_and_algorithm_at_decode() {
    let base = json!({"issuer":"https://ID.example:443/realm","client_id":"client",
        "client_authentication":"client_secret_basic","scopes":["openid"],"signing_algorithms":["RS256"],
        "membership":{"mode":"local_only","max_stale_seconds":60,"refresh_interval_seconds":30},
        "admission":{"mode":"existing_only"}});
    let typed: hubuum_client::OidcProviderDefinition =
        serde_json::from_value(base.clone()).unwrap();
    let config = hubuum_client::ProviderConfigurationInput::oidc(
        typed,
        hubuum_client::ProviderCredentialInput::keep(),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(config).unwrap()["issuer"],
        base["issuer"]
    );
    for algorithms in [json!([]), json!(["unknown"])] {
        let mut invalid = base.clone();
        invalid["signing_algorithms"] = algorithms;
        assert!(roundtrip_as::<models::OidcProviderDefinition>(&invalid).is_err());
        assert!(
            hubuum_client::ProviderConfigurationInput::oidc(
                invalid,
                hubuum_client::ProviderCredentialInput::keep()
            )
            .is_err()
        );
    }
}
