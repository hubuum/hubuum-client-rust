#![cfg(all(feature = "async", feature = "blocking"))]
use hubuum_client::openapi::{Presence, models, operations as op};
use hubuum_client::{BaseUrl, Client, MockTransport, Token, TransportResponse, blocking};
use reqwest::{
    Method, StatusCode,
    header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderValue, LOCATION, ORIGIN, SET_COOKIE},
};
use serde_json::json;
use std::sync::Arc;

fn base() -> BaseUrl {
    BaseUrl::new("https://example.test").unwrap()
}

#[tokio::test]
async fn async_hosted_form_returns_redirect_and_preserves_cookie_headers() {
    let transport = MockTransport::default();
    let mut redirect = TransportResponse::empty(StatusCode::SEE_OTHER);
    redirect
        .headers
        .insert(LOCATION, HeaderValue::from_static("/next"));
    redirect
        .headers
        .append(SET_COOKIE, HeaderValue::from_static("session=a"));
    redirect
        .headers
        .append(SET_COOKIE, HeaderValue::from_static("csrf=b"));
    transport.push_response(redirect);
    let client = Client::builder(base())
        .with_transport(Arc::new(transport.clone()))
        .build()
        .unwrap();
    let request = op::PostApiV1AuthInteractionsBrowserByIdCredentials {
        id: "00000000-0000-4000-8000-000000000001".parse().unwrap(),
        cookie: Some("session=old".into()),
        body: serde_json::from_value(
            json!({"csrf":"form value","name":"Example","password":"secret&value"}),
        )
        .unwrap(),
    };
    let response = client.openapi(request).await.unwrap();
    assert_eq!(response.body.0, "/next");
    assert_eq!(response.headers.get_all(SET_COOKIE).iter().count(), 2);
    let requests = transport.requests();
    assert_eq!(requests.len(), 1);
    let plan = &requests[0];
    assert_eq!(plan.method, Method::POST);
    assert_eq!(plan.headers[ORIGIN], "https://example.test");
    assert_eq!(
        plan.headers[CONTENT_TYPE],
        "application/x-www-form-urlencoded"
    );
    assert_eq!(plan.headers[COOKIE], "session=old");
    assert!(plan.headers[COOKIE].is_sensitive());
    assert!(!plan.headers.contains_key(AUTHORIZATION));
    let form: std::collections::BTreeMap<String, String> =
        serde_urlencoded::from_bytes(plan.body()).unwrap();
    assert_eq!(form["password"], "secret&value");
    assert_eq!(form["csrf"], "form value");
    assert!(!format!("{plan:?} {response:?}").contains("secret&value"));
}

#[test]
fn blocking_hosted_form_sends_only_the_target_origin() {
    let transport = MockTransport::default();
    let mut redirect = TransportResponse::empty(StatusCode::SEE_OTHER);
    redirect
        .headers
        .insert(LOCATION, HeaderValue::from_static("/next"));
    transport.push_response(redirect);
    let client =
        blocking::Client::builder(BaseUrl::new("https://example.test:8443/prefix").unwrap())
            .with_transport(Arc::new(transport.clone()))
            .build()
            .unwrap();
    client
        .openapi(op::PostApiV1AuthInteractionsBrowser {
            cookie: None,
            body: serde_json::from_value(json!({"csrf":"fixture","user_code":"example"})).unwrap(),
        })
        .unwrap();
    assert_eq!(
        transport.requests()[0].headers[ORIGIN],
        "https://example.test:8443"
    );
}

#[test]
fn blocking_callback_keeps_opaque_query_values_and_redacts_failure() {
    let transport = MockTransport::default();
    transport.push_response(TransportResponse {
        status: StatusCode::UNAUTHORIZED,
        headers: Default::default(),
        body: b"reflected-sensitive-value".to_vec(),
    });
    let client = blocking::Client::builder(base())
        .with_transport(Arc::new(transport.clone()))
        .build()
        .unwrap();
    let error = client
        .openapi(op::GetApiV1AuthCallbacksByProviderId {
            provider_id: "00000000-0000-4000-8000-000000000001".parse().unwrap(),
            code: Some("reflected-sensitive-value".into()),
            error: None,
            iss: None,
            state: "a&b=c".into(),
            cookie: None,
        })
        .unwrap_err();
    let requests = transport.requests();
    let plan = &requests[0];
    assert_eq!(
        plan.url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1,
        "a&b=c"
    );
    assert!(!format!("{plan:?} {error:?} {error}").contains("reflected-sensitive-value"));
}

#[test]
fn history_preserves_response_cursor_and_encodes_typed_query() {
    let transport = MockTransport::default();
    transport.push_response(
        TransportResponse::json(
            StatusCode::OK,
            &json!({"changes":[],"next_before_revision":5}),
        )
        .unwrap(),
    );
    let client = blocking::Client::builder(base())
        .with_transport(Arc::new(transport.clone()))
        .build()
        .unwrap()
        .authenticate(Token::new("example"));
    let response = client
        .openapi(op::GetApiV1AdminRuntimeSettingsHistoryByGroup {
            group: models::RuntimeSettingsGroup::Authentication,
            before_revision: None,
            limit: Some(10.try_into().unwrap()),
        })
        .unwrap();
    assert!(matches!(response.body.next_before_revision, Presence::Value(r) if r.get()==5));
    let requests = transport.requests();
    assert_eq!(
        requests[0].url.as_str(),
        "https://example.test/api/v1/admin/runtime-settings/history/authentication?limit=10"
    );
    assert_eq!(requests[0].headers[AUTHORIZATION], "Bearer example");
}

#[tokio::test]
async fn runtime_replacement_uses_put_and_rejects_out_of_range_policy() {
    let transport = MockTransport::default();
    transport.push_response(TransportResponse::empty(StatusCode::CONFLICT));
    let client = Client::builder(base())
        .with_transport(Arc::new(transport.clone()))
        .build()
        .unwrap()
        .authenticate(Token::new("example"));
    let json = json!({"expected_revision":1,"default_page_limit":25,"max_page_limit":null});
    let payload = serde_json::from_value(json.clone()).unwrap();
    let error = client
        .replace_pagination_settings(payload)
        .await
        .err()
        .unwrap();
    assert!(error.is_status(StatusCode::CONFLICT));
    let requests = transport.requests();
    assert_eq!(requests[0].method, Method::PUT);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(requests[0].body()).unwrap(),
        json
    );
    assert!(
        serde_json::from_value::<models::PaginationSettingsRequest>(
            json!({"default_page_limit":0,"expected_revision":1})
        )
        .is_err()
    );
}
