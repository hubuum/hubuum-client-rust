#![cfg(all(feature = "async", feature = "blocking"))]

use hubuum_client::{ClassId, CollectionId, GroupId, PrincipalId};
use std::str::FromStr;

use httpmock::prelude::*;
use hubuum_client::{
    ApiError, Authenticated, BaseUrl, Client, Credentials, blocking, types::Permissions,
};
use serde_json::json;

const TOKEN: &str = "integration-token";
const USERNAME: &str = "tester";
const PASSWORD: &str = "secret";
const CLASS_ID: i32 = 1;
const CLASS_NAME: &str = "class-1";
const OBJECT_ID: i32 = 101;
const OBJECT_NAME: &str = "object-1";
const GROUP_ID: i32 = 10;
const USER_ID: i32 = 11;
const NAMESPACE_ID: i32 = 3;

fn ts() -> &'static str {
    "2024-01-01T00:00:00"
}

fn collection_json() -> serde_json::Value {
    json!({
        "id": NAMESPACE_ID,
        "name": "collection-1",
        "description": "Collection",
        "revision": 1,
        "created_at": ts(),
        "updated_at": ts()
    })
}

fn class_json() -> serde_json::Value {
    json!({
        "id": CLASS_ID,
        "name": CLASS_NAME,
        "description": "Class",
        "collection": collection_json(),
        "json_schema": null,
        "validate_schema": null,
        "revision": 1,
        "created_at": ts(),
        "updated_at": ts()
    })
}

fn object_json() -> serde_json::Value {
    json!({
        "id": OBJECT_ID,
        "name": OBJECT_NAME,
        "collection_id": NAMESPACE_ID,
        "hubuum_class_id": CLASS_ID,
        "description": "Object",
        "data": null,
        "revision": 1,
        "created_at": ts(),
        "updated_at": ts()
    })
}

fn group_json() -> serde_json::Value {
    json!({
        "id": GROUP_ID,
        "groupname": "group-1",
        "description": "Group",
        "identity_scope": "local",
        "managed_by": "local",
        "external_key": null,
        "last_sync_attempted_at": null,
        "last_sync_success_at": null,
        "revision": 1,
        "created_at": ts(),
        "updated_at": ts()
    })
}

fn principal_member_json() -> serde_json::Value {
    json!({
        "principal_id": USER_ID,
        "group_id": GROUP_ID,
        "revision": 1,
        "created_at": ts(),
        "updated_at": ts(),
    })
}

fn permission_set_json(revision: i32) -> serde_json::Value {
    json!({
        "collection_id": NAMESPACE_ID,
        "revision": revision,
        "permissions": [permissions_json()]
    })
}

fn permissions_json() -> serde_json::Value {
    json!({
        "id": 77,
        "collection_id": NAMESPACE_ID,
        "group_id": GROUP_ID,
        "has_read_collection": true,
        "has_update_collection": false,
        "has_delete_collection": false,
        "has_delegate_collection": false,
        "has_create_class": false,
        "has_read_class": false,
        "has_update_class": false,
        "has_delete_class": false,
        "has_create_object": false,
        "has_read_object": false,
        "has_update_object": false,
        "has_delete_object": false,
        "has_create_class_relation": false,
        "has_read_class_relation": false,
        "has_update_class_relation": false,
        "has_delete_class_relation": false,
        "has_create_object_relation": false,
        "has_read_object_relation": false,
        "has_update_object_relation": false,
        "has_delete_object_relation": false,
        "created_at": ts(),
        "updated_at": ts()
    })
}

fn setup_scenario_mocks(server: &MockServer) {
    server.mock(|when, then| {
        when.method(POST)
            .path("/api/v0/auth/login")
            .json_body(json!({ "name": USERNAME, "password": PASSWORD }));
        then.status(200)
            .header("content-type", "application/json")
            .json_body(json!({ "token": TOKEN }));
    });

    server.mock(|when, then| {
        when.method(GET)
            .path("/api/v1/classes/1")
            .header("authorization", format!("Bearer {}", TOKEN));
        then.status(200).json_body(json!(class_json()));
    });

    server.mock(|when, then| {
        when.method(GET)
            .path("/api/v1/classes")
            .query_param("name__equals", CLASS_NAME)
            .header("authorization", format!("Bearer {}", TOKEN));
        then.status(200).json_body(json!([class_json()]));
    });

    server.mock(|when, then| {
        when.method(GET)
            .path("/api/v1/classes/1/")
            .header("authorization", format!("Bearer {}", TOKEN));
        then.status(200).json_body(json!([object_json()]));
    });

    server.mock(|when, then| {
        when.method(GET)
            .path("/api/v1/classes/1/")
            .query_param("name__equals", OBJECT_NAME)
            .header("authorization", format!("Bearer {}", TOKEN));
        then.status(200).json_body(json!([object_json()]));
    });

    server.mock(|when, then| {
        when.method(DELETE)
            .path("/api/v1/classes/1")
            .header("authorization", format!("Bearer {}", TOKEN));
        then.status(204);
    });

    server.mock(|when, then| {
        when.method(GET)
            .path("/api/v1/iam/groups/10")
            .header("authorization", format!("Bearer {}", TOKEN));
        then.status(200).json_body(json!(group_json()));
    });

    server.mock(|when, then| {
        when.method(GET)
            .path("/api/v1/iam/groups/10/members")
            .header("authorization", format!("Bearer {}", TOKEN));
        then.status(200).json_body(json!([principal_member_json()]));
    });

    server.mock(|when, then| {
        when.method(POST)
            .path("/api/v1/iam/groups/10/members/11")
            .header("authorization", format!("Bearer {}", TOKEN));
        then.status(200).json_body(principal_member_json());
    });

    server.mock(|when, then| {
        when.method(DELETE)
            .path("/api/v1/iam/groups/10/members/11")
            .header("authorization", format!("Bearer {}", TOKEN));
        then.status(204);
    });

    server.mock(|when, then| {
        when.method(GET)
            .path("/api/v1/collections/3")
            .header("authorization", format!("Bearer {}", TOKEN));
        then.status(200).json_body(json!(collection_json()));
    });

    server.mock(|when, then| {
        when.method(GET)
            .path("/api/v1/collections/3/permissions")
            .header("authorization", format!("Bearer {}", TOKEN));
        then.status(200).json_body(permission_set_json(1));
    });

    server.mock(|when, then| {
        when.method(PUT)
            .path("/api/v1/collections/3/permissions/group/10")
            .json_body(json!(["ReadCollection"]))
            .header("authorization", format!("Bearer {}", TOKEN));
        then.status(200).json_body(permission_set_json(2));
    });

    server.mock(|when, then| {
        when.method(POST)
            .path("/api/v1/collections/3/permissions/group/10")
            .json_body(json!(["ReadCollection"]))
            .header("authorization", format!("Bearer {}", TOKEN));
        then.status(201).json_body(permission_set_json(3));
    });
}

fn run_shared_scenario_sync(client: &blocking::Client<Authenticated>) -> Result<(), ApiError> {
    assert_eq!(
        client
            .classes()
            .get(ClassId::new(CLASS_ID).unwrap())?
            .resource()
            .name,
        CLASS_NAME.to_string()
    );
    assert_eq!(client.classes().get_by_name(CLASS_NAME)?.id(), CLASS_ID);
    assert_eq!(
        client
            .classes()
            .get(ClassId::new(CLASS_ID).unwrap())?
            .objects()?
            .len(),
        1
    );
    assert_eq!(
        client
            .classes()
            .get(ClassId::new(CLASS_ID).unwrap())?
            .object_by_name(OBJECT_NAME)?
            .id(),
        OBJECT_ID
    );
    client
        .classes()
        .get(ClassId::new(CLASS_ID).unwrap())?
        .delete()?;

    assert_eq!(
        client
            .groups()
            .get(GroupId::new(GROUP_ID).unwrap())?
            .members()?
            .len(),
        1
    );
    client
        .groups()
        .get(GroupId::new(GROUP_ID).unwrap())?
        .add_member(PrincipalId::new(USER_ID).unwrap())?;
    client
        .groups()
        .get(GroupId::new(GROUP_ID).unwrap())?
        .remove_member(PrincipalId::new(USER_ID).unwrap())?;

    assert_eq!(
        client
            .collections()
            .get(CollectionId::new(NAMESPACE_ID).unwrap())?
            .permissions()?
            .len(),
        1
    );
    client
        .collections()
        .get(CollectionId::new(NAMESPACE_ID).unwrap())?
        .replace_permissions(
            GroupId::new(GROUP_ID).unwrap(),
            vec![Permissions::ReadCollection.to_string()],
        )?;
    client
        .collections()
        .get(CollectionId::new(NAMESPACE_ID).unwrap())?
        .grant_permissions(
            GroupId::new(GROUP_ID).unwrap(),
            vec![Permissions::ReadCollection.to_string()],
        )?;

    Ok(())
}

async fn run_shared_scenario_async(client: &Client<Authenticated>) -> Result<(), ApiError> {
    assert_eq!(
        client
            .classes()
            .get(ClassId::new(CLASS_ID).unwrap())
            .await?
            .resource()
            .name,
        CLASS_NAME.to_string()
    );
    assert_eq!(
        client.classes().get_by_name(CLASS_NAME).await?.id(),
        CLASS_ID
    );
    assert_eq!(
        client
            .classes()
            .get(ClassId::new(CLASS_ID).unwrap())
            .await?
            .objects()
            .await?
            .len(),
        1
    );
    assert_eq!(
        client
            .classes()
            .get(ClassId::new(CLASS_ID).unwrap())
            .await?
            .object_by_name(OBJECT_NAME)
            .await?
            .id(),
        OBJECT_ID
    );
    client
        .classes()
        .get(ClassId::new(CLASS_ID).unwrap())
        .await?
        .delete()
        .await?;

    assert_eq!(
        client
            .groups()
            .get(GroupId::new(GROUP_ID).unwrap())
            .await?
            .members()
            .await?
            .len(),
        1
    );
    client
        .groups()
        .get(GroupId::new(GROUP_ID).unwrap())
        .await?
        .add_member(PrincipalId::new(USER_ID).unwrap())
        .await?;
    client
        .groups()
        .get(GroupId::new(GROUP_ID).unwrap())
        .await?
        .remove_member(PrincipalId::new(USER_ID).unwrap())
        .await?;

    assert_eq!(
        client
            .collections()
            .get(CollectionId::new(NAMESPACE_ID).unwrap())
            .await?
            .permissions()
            .await?
            .len(),
        1
    );
    client
        .collections()
        .get(CollectionId::new(NAMESPACE_ID).unwrap())
        .await?
        .replace_permissions(
            GroupId::new(GROUP_ID).unwrap(),
            vec![Permissions::ReadCollection.to_string()],
        )
        .await?;
    client
        .collections()
        .get(CollectionId::new(NAMESPACE_ID).unwrap())
        .await?
        .grant_permissions(
            GroupId::new(GROUP_ID).unwrap(),
            vec![Permissions::ReadCollection.to_string()],
        )
        .await?;

    Ok(())
}

#[test]
fn shared_scenario_runs_with_sync_client() {
    let server = MockServer::start();
    setup_scenario_mocks(&server);

    let base_url = BaseUrl::from_str(&server.base_url()).expect("valid mock base URL");
    let client = blocking::Client::builder(base_url)
        .validate_certs(true)
        .build()
        .expect("sync client should build")
        .login(Credentials::new(USERNAME.to_string(), PASSWORD.to_string()))
        .expect("sync login should succeed");
    run_shared_scenario_sync(&client).expect("sync scenario should succeed");
}

#[tokio::test]
async fn shared_scenario_runs_with_async_client() {
    let server = MockServer::start();
    setup_scenario_mocks(&server);

    let base_url = BaseUrl::from_str(&server.base_url()).expect("valid mock base URL");
    let client = Client::builder(base_url)
        .validate_certs(true)
        .build()
        .expect("async client should build")
        .login(Credentials::new(USERNAME.to_string(), PASSWORD.to_string()))
        .await
        .expect("async login should succeed");
    run_shared_scenario_async(&client)
        .await
        .expect("async scenario should succeed");
}

mod shared_scenarios {
    mod authentication_corpus;
    mod credential_approvals;
    mod interactions;
    mod security_candidates;
    mod workload;
}
