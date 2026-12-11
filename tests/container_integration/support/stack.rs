use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::support::naming::unique_suffix;

const DB_USER: &str = "hubuum";
const DB_PASSWORD: &str = "hubuum_password";
const DB_NAME: &str = "hubuum";
const DB_IMAGE_DOCKERFILE: &str = include_str!("../fixtures/postgres/Dockerfile");
const CLIENT_MANIFEST: &str = include_str!("../../../Cargo.toml");
const LDAP_IMAGE_DEFAULT: &str = "ghcr.io/rroemhild/docker-test-openldap@sha256:3470e15c60119a1c0392cc162cdce71edfb42b55affdc69da574012f956317cd";
const AUTH_CONFIG_DEFAULT: &str = "tests/container_integration/fixtures/auth-providers.toml";
const LDAP_CERTIFICATE_SCRIPT: &str =
    "tests/container_integration/fixtures/generate-ldap-certificates.sh";
const LDAP_HOST_ALIAS: &str = "planetexpress.com";
const CLIENT_ALLOWLIST_DEFAULT: &str = "*";
const STACK_TIMEOUT_DEFAULT_SECS: u64 = 300;
const CONTAINER_RUNTIME_ENV: &str = "HUBUUM_INTEGRATION_CONTAINER_RUNTIME";

fn shared_stack_slot() -> &'static Mutex<Weak<StackInner>> {
    static SHARED_STACK: OnceLock<Mutex<Weak<StackInner>>> = OnceLock::new();
    SHARED_STACK.get_or_init(|| Mutex::new(Weak::new()))
}

fn container_runtime() -> Result<String, String> {
    if let Ok(runtime) = std::env::var(CONTAINER_RUNTIME_ENV) {
        let runtime = runtime.trim();
        if !runtime.is_empty() {
            return Ok(runtime.to_string());
        }
    }

    for runtime in ["docker", "podman"] {
        if Command::new(runtime)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
        {
            return Ok(runtime.to_string());
        }
    }

    Err(format!(
        "neither docker nor podman was found; set {CONTAINER_RUNTIME_ENV}"
    ))
}

fn container(args: &[String]) -> Result<String, String> {
    container_with_env(args, &[])
}

fn container_with_env(args: &[String], environment: &[(&str, &str)]) -> Result<String, String> {
    let runtime = container_runtime()?;
    let output = Command::new(&runtime)
        .args(args)
        .envs(environment.iter().copied())
        .output()
        .map_err(|err| format!("failed to run `{runtime} {}`: {err}", args.join(" ")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "`{runtime} {}` failed with status {}: {}",
            args.join(" "),
            output
                .status
                .code()
                .map_or_else(|| "unknown".to_string(), |code| code.to_string()),
            stderr.trim()
        ))
    }
}

fn wait_until<F>(timeout: Duration, mut predicate: F) -> Result<(), String>
where
    F: FnMut() -> Result<bool, String>,
{
    let started = Instant::now();
    while started.elapsed() < timeout {
        if predicate()? {
            return Ok(());
        }
        sleep(Duration::from_millis(500));
    }
    Err(format!("timed out after {}s", timeout.as_secs()))
}

fn server_image() -> String {
    std::env::var("HUBUUM_INTEGRATION_SERVER_IMAGE").unwrap_or_else(|_| {
        CLIENT_MANIFEST
            .lines()
            .find_map(|line| line.strip_prefix("server-image = "))
            .expect("client manifest must pin its server image")
            .trim_matches('"')
            .to_string()
    })
}

fn db_image() -> String {
    std::env::var("HUBUUM_INTEGRATION_DB_IMAGE")
        .unwrap_or_else(|_| postgres_image_from_fixture().into())
}

fn postgres_image_from_fixture() -> &'static str {
    DB_IMAGE_DOCKERFILE
        .lines()
        .find_map(|line| line.trim().strip_prefix("FROM "))
        .expect("PostgreSQL fixture Dockerfile must contain a FROM image")
}

fn ldap_image() -> String {
    std::env::var("HUBUUM_INTEGRATION_LDAP_IMAGE").unwrap_or_else(|_| LDAP_IMAGE_DEFAULT.into())
}

fn resolve_repo_path(configured: impl Into<std::path::PathBuf>) -> Result<String, String> {
    let path = configured.into();
    let path = if path.is_absolute() {
        path
    } else {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
    };

    path.canonicalize()
        .map(|path| path.to_string_lossy().into_owned())
        .map_err(|err| format!("failed to resolve integration fixture: {err}"))
}

fn auth_config_path() -> Result<String, String> {
    let configured = std::env::var("HUBUUM_INTEGRATION_AUTH_CONFIG")
        .unwrap_or_else(|_| AUTH_CONFIG_DEFAULT.into());
    resolve_repo_path(configured)
}

fn initialize_ldap_certificates(volume_name: &str) -> Result<(), String> {
    let certificate_script = resolve_repo_path(LDAP_CERTIFICATE_SCRIPT)?;
    container(&[
        "run".to_string(),
        "--rm".to_string(),
        "--entrypoint".to_string(),
        "sh".to_string(),
        "--mount".to_string(),
        format!("type=volume,source={volume_name},target=/certs"),
        "--mount".to_string(),
        format!(
            "type=bind,source={certificate_script},target=/generate-ldap-certificates.sh,readonly"
        ),
        ldap_image(),
        "/generate-ldap-certificates.sh".to_string(),
    ])
    .map(|_| ())
}

fn keep_containers() -> bool {
    std::env::var("HUBUUM_INTEGRATION_KEEP_CONTAINERS")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

fn stack_timeout() -> Duration {
    let secs = std::env::var("HUBUUM_INTEGRATION_STACK_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(STACK_TIMEOUT_DEFAULT_SECS);
    Duration::from_secs(secs)
}

fn client_allowlist() -> String {
    std::env::var("HUBUUM_CLIENT_ALLOWLIST").unwrap_or_else(|_| CLIENT_ALLOWLIST_DEFAULT.into())
}

fn extract_admin_password(logs: &str) -> Option<String> {
    for line in logs.lines() {
        let Ok(json) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if json.get("message").and_then(Value::as_str) != Some("Created admin user") {
            continue;
        }
        if let Some(password) = json.get("password").and_then(Value::as_str) {
            return Some(password.to_string());
        }
    }
    None
}

fn extract_admin_password_from_text(text: &str) -> Option<String> {
    for line in text.lines().rev() {
        if let Ok(json) = serde_json::from_str::<Value>(line)
            && let Some(password) = json.get("password").and_then(Value::as_str)
        {
            return Some(password.to_string());
        }

        let lower = line.to_ascii_lowercase();
        if !lower.contains("password") {
            continue;
        }

        if let Some(candidate) = line
            .split_whitespace()
            .last()
            .map(|raw| raw.trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == '.'))
            .filter(|candidate| !candidate.is_empty())
        {
            return Some(candidate.to_string());
        }
    }

    None
}

fn reset_admin_password(server_container_name: &str) -> Result<Option<String>, String> {
    let output = container(&[
        "exec".to_string(),
        server_container_name.to_string(),
        "hubuum-admin".to_string(),
        "--reset-password".to_string(),
        "admin".to_string(),
    ])?;

    Ok(extract_admin_password_from_text(&output))
}

fn resolve_admin_password(
    server_container_name: &str,
    timeout: Duration,
) -> Result<String, String> {
    let logs = container(&["logs".to_string(), server_container_name.to_string()])?;
    if let Some(password) = extract_admin_password(&logs) {
        return Ok(password);
    }

    let started = Instant::now();
    while started.elapsed() < timeout {
        match reset_admin_password(server_container_name) {
            Ok(Some(password)) => return Ok(password),
            Ok(None) => {}
            Err(_) => {}
        }
        sleep(Duration::from_millis(500));
    }

    Err("failed to reset admin password via hubuum-admin before timeout".to_string())
}

fn cleanup_stack_resources(
    network_name: &str,
    db_container_name: &str,
    server_container_name: &str,
    ldap_container_name: &str,
    ldap_cert_volume_name: &str,
) {
    let _ = container(&[
        "rm".to_string(),
        "-f".to_string(),
        server_container_name.to_string(),
        db_container_name.to_string(),
        ldap_container_name.to_string(),
    ]);
    let _ = container(&[
        "volume".to_string(),
        "rm".to_string(),
        ldap_cert_volume_name.to_string(),
    ]);
    let _ = container(&[
        "network".to_string(),
        "rm".to_string(),
        network_name.to_string(),
    ]);
}

fn collect_stack_diagnostics(
    server_container_name: &str,
    db_container_name: &str,
    ldap_container_name: &str,
    base_url: &str,
) -> String {
    let server_status = container(&[
        "inspect".to_string(),
        "-f".to_string(),
        "{{.State.Status}}".to_string(),
        server_container_name.to_string(),
    ])
    .unwrap_or_else(|err| format!("inspect-error: {err}"));

    let db_status = container(&[
        "inspect".to_string(),
        "-f".to_string(),
        "{{.State.Status}}".to_string(),
        db_container_name.to_string(),
    ])
    .unwrap_or_else(|err| format!("inspect-error: {err}"));

    let server_logs = container(&[
        "logs".to_string(),
        "--tail".to_string(),
        "100".to_string(),
        server_container_name.to_string(),
    ])
    .unwrap_or_else(|err| format!("logs-error: {err}"));

    let db_logs = container(&[
        "logs".to_string(),
        "--tail".to_string(),
        "50".to_string(),
        db_container_name.to_string(),
    ])
    .unwrap_or_else(|err| format!("logs-error: {err}"));

    let ldap_status = container(&[
        "inspect".to_string(),
        "-f".to_string(),
        "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}"
            .to_string(),
        ldap_container_name.to_string(),
    ])
    .unwrap_or_else(|err| format!("inspect-error: {err}"));

    let ldap_logs = container(&[
        "logs".to_string(),
        "--tail".to_string(),
        "100".to_string(),
        ldap_container_name.to_string(),
    ])
    .unwrap_or_else(|err| format!("logs-error: {err}"));

    let probe = match reqwest::blocking::Client::new()
        .get(format!("{base_url}/readyz"))
        .send()
    {
        Ok(response) => format!("probe-status={} (GET /readyz)", response.status()),
        Err(err) => format!("probe-error={err}"),
    };

    format!(
        "server_status={server_status}\ndb_status={db_status}\nldap_status={ldap_status}\n{probe}\nserver_logs_tail:\n{server_logs}\ndb_logs_tail:\n{db_logs}\nldap_logs_tail:\n{ldap_logs}"
    )
}

fn collect_db_startup_diagnostics(db_container_name: &str) -> String {
    let db_status = container(&[
        "inspect".to_string(),
        "-f".to_string(),
        "{{.State.Status}}".to_string(),
        db_container_name.to_string(),
    ])
    .unwrap_or_else(|err| format!("inspect-error: {err}"));

    let db_health = container(&[
        "inspect".to_string(),
        "-f".to_string(),
        "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}".to_string(),
        db_container_name.to_string(),
    ])
    .unwrap_or_else(|err| format!("inspect-error: {err}"));

    let db_logs = container(&[
        "logs".to_string(),
        "--tail".to_string(),
        "80".to_string(),
        db_container_name.to_string(),
    ])
    .unwrap_or_else(|err| format!("logs-error: {err}"));

    format!("db_status={db_status}\ndb_health={db_health}\ndb_logs_tail:\n{db_logs}")
}

struct StackResources {
    network_name: String,
    db_container_name: String,
    server_container_name: String,
    ldap_container_name: String,
    ldap_cert_volume_name: String,
}

struct StackInner {
    resources: StackResources,
    base_url: String,
    admin_password: String,
}

impl StackInner {
    fn start_new() -> Result<Self, String> {
        let timeout = stack_timeout();
        let auth_config_path = auth_config_path()?;
        let resources = StackResources::new();
        resources.create_network()?;
        resources.start_ldap(timeout)?;
        resources.start_database(timeout)?;
        resources.start_server(&auth_config_path)?;
        let base_url = resources.base_url()?;
        resources.wait_ready(timeout, &base_url)?;
        let admin_password = resources.admin_password(timeout, &base_url)?;
        Ok(Self {
            resources,
            base_url,
            admin_password,
        })
    }
}

impl StackResources {
    fn new() -> Self {
        let suffix = unique_suffix();
        Self {
            network_name: format!("hubuum-it-net-{suffix}"),
            db_container_name: format!("hubuum-it-db-{suffix}"),
            server_container_name: format!("hubuum-it-server-{suffix}"),
            ldap_container_name: format!("hubuum-it-ldap-{suffix}"),
            ldap_cert_volume_name: format!("hubuum-it-ldap-certs-{suffix}"),
        }
    }

    fn create_network(&self) -> Result<(), String> {
        let Self {
            network_name,
            ldap_cert_volume_name,
            ..
        } = self;
        container(&[
            "network".to_string(),
            "create".to_string(),
            network_name.clone(),
        ])
        .map_err(|err| format!("failed to create docker network `{network_name}`: {err}"))?;

        if let Err(err) = container(&[
            "volume".to_string(),
            "create".to_string(),
            ldap_cert_volume_name.clone(),
        ]) {
            return Err(format!(
                "failed to create LDAP certificate volume `{ldap_cert_volume_name}`: {err}"
            ));
        }

        Ok(())
    }

    fn start_ldap(&self, timeout: Duration) -> Result<(), String> {
        let Self {
            network_name,
            ldap_container_name,
            ldap_cert_volume_name,
            ..
        } = self;
        if let Err(err) = initialize_ldap_certificates(ldap_cert_volume_name) {
            return Err(format!(
                "failed to initialize LDAP certificates in `{ldap_cert_volume_name}`: {err}"
            ));
        }

        if let Err(err) = container(&[
            "run".to_string(),
            "-d".to_string(),
            "--name".to_string(),
            ldap_container_name.clone(),
            "--network".to_string(),
            network_name.clone(),
            "--network-alias".to_string(),
            LDAP_HOST_ALIAS.to_string(),
            "--mount".to_string(),
            format!("type=volume,source={ldap_cert_volume_name},target=/etc/ldap/ssl"),
            ldap_image(),
        ]) {
            return Err(format!(
                "failed to start LDAP container `{ldap_container_name}`: {err}"
            ));
        }

        if let Err(err) = wait_until(timeout, || {
            Ok(container(&[
                "exec".to_string(),
                ldap_container_name.clone(),
                "ldapsearch".to_string(),
                "-x".to_string(),
                "-H".to_string(),
                "ldap://127.0.0.1:10389".to_string(),
                "-D".to_string(),
                "cn=admin,dc=planetexpress,dc=com".to_string(),
                "-w".to_string(),
                "GoodNewsEveryone".to_string(),
                "-b".to_string(),
                "ou=people,dc=planetexpress,dc=com".to_string(),
                "-s".to_string(),
                "base".to_string(),
                "(objectClass=organizationalUnit)".to_string(),
                "dn".to_string(),
            ])
            .is_ok())
        })
        .map_err(|err| format!("LDAP container did not become healthy: {err}"))
        {
            let ldap_logs = container(&[
                "logs".to_string(),
                "--tail".to_string(),
                "120".to_string(),
                ldap_container_name.clone(),
            ])
            .unwrap_or_else(|logs_err| format!("logs-error: {logs_err}"));
            return Err(format!("{err}\nldap_logs_tail:\n{ldap_logs}"));
        }

        Ok(())
    }

    fn start_database(&self, timeout: Duration) -> Result<(), String> {
        let Self {
            network_name,
            db_container_name,
            ..
        } = self;
        let database_url =
            format!("postgres://{DB_USER}:{DB_PASSWORD}@{db_container_name}/{DB_NAME}");

        if let Err(err) = container(&[
            "run".to_string(),
            "-d".to_string(),
            "--name".to_string(),
            db_container_name.clone(),
            "--network".to_string(),
            network_name.clone(),
            "--health-cmd".to_string(),
            "pg_isready -U hubuum -d hubuum".to_string(),
            "--health-interval".to_string(),
            "1s".to_string(),
            "--health-timeout".to_string(),
            "5s".to_string(),
            "--health-retries".to_string(),
            "30".to_string(),
            "-e".to_string(),
            format!("POSTGRES_USER={DB_USER}"),
            "-e".to_string(),
            format!("POSTGRES_PASSWORD={DB_PASSWORD}"),
            "-e".to_string(),
            format!("POSTGRES_DB={DB_NAME}"),
            db_image(),
        ]) {
            return Err(format!(
                "failed to start postgres container `{db_container_name}`: {err}"
            ));
        }

        if let Err(err) = wait_until(timeout, || {
            let health = container(&[
                "inspect".to_string(),
                "-f".to_string(),
                "{{.State.Health.Status}}".to_string(),
                db_container_name.clone(),
            ])?;
            Ok(health == "healthy")
        })
        .map_err(|err| format!("database container did not become healthy: {err}"))
        {
            let diagnostics = collect_db_startup_diagnostics(db_container_name);
            return Err(format!("{err}\n{diagnostics}"));
        }

        if let Err(err) = container(&[
            "run".to_string(),
            "--rm".to_string(),
            "--network".to_string(),
            network_name.clone(),
            "-e".to_string(),
            format!("HUBUUM_DATABASE_URL={database_url}"),
            "--entrypoint".to_string(),
            "hubuum-admin".to_string(),
            server_image(),
            "--migrate".to_string(),
        ]) {
            return Err(format!("failed to migrate integration database: {err}"));
        }

        Ok(())
    }

    fn start_server(&self, auth_config_path: &str) -> Result<(), String> {
        let Self {
            network_name,
            db_container_name,
            server_container_name,
            ldap_cert_volume_name,
            ..
        } = self;
        let database_url =
            format!("postgres://{DB_USER}:{DB_PASSWORD}@{db_container_name}/{DB_NAME}");
        let key_output = Command::new("openssl")
            .args(["rand", "-base64", "32"])
            .output()
            .map_err(|err| format!("failed to generate integration encryption key: {err}"))?;
        if !key_output.status.success() {
            return Err("failed to generate integration encryption key".to_string());
        }
        let key = format!(
            "base64:{}",
            std::str::from_utf8(&key_output.stdout)
                .map_err(|err| format!("invalid integration encryption key output: {err}"))?
                .trim()
        );
        if let Err(err) = container_with_env(
            &[
                "run".to_string(),
                "-d".to_string(),
                "--name".to_string(),
                server_container_name.clone(),
                "--network".to_string(),
                network_name.clone(),
                "-p".to_string(),
                "127.0.0.1::8080".to_string(),
                "-e".to_string(),
                "HUBUUM_BIND_IP=0.0.0.0".to_string(),
                "-e".to_string(),
                "HUBUUM_BIND_PORT=8080".to_string(),
                "-e".to_string(),
                format!("HUBUUM_CLIENT_ALLOWLIST={}", client_allowlist()),
                "-e".to_string(),
                "HUBUUM_LOG_LEVEL=debug".to_string(),
                "-e".to_string(),
                "HUBUUM_QUERY_OBSERVATIONS_ENABLED=true".to_string(),
                "-e".to_string(),
                "HUBUUM_QUERY_OBSERVATIONS_SAMPLE_EVERY=1".to_string(),
                "-e".to_string(),
                "HUBUUM_AUTH_CONFIG_PATH=/etc/hubuum/auth-providers.toml".to_string(),
                "-e".to_string(),
                "HUBUUM_AUTH_RUNTIME_ALLOW_PRIVATE_TARGETS=true".to_string(),
                "-e".to_string(),
                "HUBUUM_RUNTIME_SETTINGS_ENCRYPTION_KEY_REF=fixture".to_string(),
                "-e".to_string(),
                "HUBUUM_RUNTIME_SETTINGS_KEY_FIXTURE".to_string(),
                "-e".to_string(),
                format!("HUBUUM_DATABASE_URL={database_url}"),
                "-e".to_string(),
                format!("DATABASE_URL={database_url}"),
                "-e".to_string(),
                "SSL_CERT_FILE=/etc/hubuum/ldap-certs/ca.crt".to_string(),
                "--mount".to_string(),
                format!(
                    "type=bind,source={auth_config_path},target=/etc/hubuum/auth-providers.toml,readonly"
                ),
                "--mount".to_string(),
                format!(
                    "type=volume,source={ldap_cert_volume_name},target=/etc/hubuum/ldap-certs,readonly"
                ),
                server_image(),
            ],
            &[("HUBUUM_RUNTIME_SETTINGS_KEY_FIXTURE", &key)],
        ) {
            return Err(format!(
                "failed to start hubuum server container `{server_container_name}`: {err}"
            ));
        }

        Ok(())
    }

    fn base_url(&self) -> Result<String, String> {
        let Self {
            server_container_name,
            ..
        } = self;
        let mapped = match container(&[
            "port".to_string(),
            server_container_name.clone(),
            "8080/tcp".to_string(),
        ]) {
            Ok(value) => value,
            Err(err) => {
                return Err(format!("failed to resolve mapped server port: {err}"));
            }
        };
        let mapped_port = mapped
            .rsplit(':')
            .next()
            .ok_or_else(|| format!("failed to parse mapped server port from `{mapped}`"))?
            .parse::<u16>()
            .map_err(|err| format!("failed to parse mapped server port as integer: {err}"))?;
        let base_url = format!("http://127.0.0.1:{mapped_port}");

        Ok(base_url)
    }

    fn wait_ready(&self, timeout: Duration, base_url: &str) -> Result<(), String> {
        let Self {
            db_container_name,
            server_container_name,
            ldap_container_name,
            ..
        } = self;
        if let Err(err) = wait_until(timeout, || {
            match reqwest::blocking::Client::new()
                .get(format!("{base_url}/readyz"))
                .send()
            {
                Ok(response) => Ok(response.status().is_success()),
                Err(_) => Ok(false),
            }
        })
        .map_err(|err| format!("hubuum-server did not become ready: {err}"))
        {
            let diagnostics = collect_stack_diagnostics(
                server_container_name,
                db_container_name,
                ldap_container_name,
                base_url,
            );
            return Err(format!("{err}\n{diagnostics}"));
        }

        Ok(())
    }

    fn admin_password(&self, timeout: Duration, base_url: &str) -> Result<String, String> {
        let Self {
            db_container_name,
            server_container_name,
            ldap_container_name,
            ..
        } = self;
        let admin_password = match resolve_admin_password(server_container_name, timeout) {
            Ok(password) => password,
            Err(err) => {
                let diagnostics = collect_stack_diagnostics(
                    server_container_name,
                    db_container_name,
                    ldap_container_name,
                    base_url,
                );
                return Err(format!("{err}\n{diagnostics}"));
            }
        };

        Ok(admin_password)
    }
}

impl Drop for StackResources {
    fn drop(&mut self) {
        if keep_containers() {
            eprintln!(
                "Keeping integration containers per HUBUUM_INTEGRATION_KEEP_CONTAINERS=1: server={}, db={}, ldap={}, ldap_certs={}, network={}",
                self.server_container_name,
                self.db_container_name,
                self.ldap_container_name,
                self.ldap_cert_volume_name,
                self.network_name
            );
            return;
        }

        cleanup_stack_resources(
            &self.network_name,
            &self.db_container_name,
            &self.server_container_name,
            &self.ldap_container_name,
            &self.ldap_cert_volume_name,
        );
    }
}

pub(crate) struct IntegrationStack {
    _inner: Option<Arc<StackInner>>,
    pub(crate) base_url: String,
    pub(crate) admin_password: String,
}

impl IntegrationStack {
    /// Rotate a disposable LDAP fixture user's password before exercising login.
    pub(crate) fn reset_ldap_password(&self, distinguished_name: &str) -> Result<String, String> {
        let ldap_container = match &self._inner {
            Some(inner) => inner.resources.ldap_container_name.clone(),
            None => std::env::var("HUBUUM_INTEGRATION_LDAP_CONTAINER")
                .map_err(|_| "set HUBUUM_INTEGRATION_LDAP_CONTAINER for LDAP fixture tests")?,
        };
        let output = container(&[
            "exec".into(),
            ldap_container,
            "ldappasswd".into(),
            "-x".into(),
            "-H".into(),
            "ldap://127.0.0.1:10389".into(),
            "-D".into(),
            "cn=admin,dc=planetexpress,dc=com".into(),
            "-w".into(),
            "GoodNewsEveryone".into(),
            distinguished_name.into(),
        ])?;
        output
            .lines()
            .find_map(|line| line.strip_prefix("New password: "))
            .filter(|password| !password.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| "LDAP fixture did not return a generated password".into())
    }

    fn from_external_env() -> Result<Option<Self>, String> {
        integration_support::connection::optional_integration_connection().map(|connection| {
            connection.map(|(base_url, admin_password)| Self {
                _inner: None,
                base_url: base_url.as_str().trim_end_matches('/').to_owned(),
                admin_password,
            })
        })
    }

    pub(crate) fn start() -> Result<Self, String> {
        if let Some(external) = Self::from_external_env()? {
            return Ok(external);
        }

        let slot = shared_stack_slot();
        let mut weak = slot
            .lock()
            .map_err(|_| "shared integration stack mutex poisoned".to_string())?;

        if let Some(inner) = weak.upgrade() {
            return Ok(Self {
                base_url: inner.base_url.clone(),
                admin_password: inner.admin_password.clone(),
                _inner: Some(inner),
            });
        }

        let inner = Arc::new(StackInner::start_new()?);
        *weak = Arc::downgrade(&inner);

        Ok(Self {
            base_url: inner.base_url.clone(),
            admin_password: inner.admin_password.clone(),
            _inner: Some(inner),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn startup_failure_cleans_up_partial_resources() {
        use std::os::unix::fs::PermissionsExt;

        const PROBE: &str = "HUBUUM_TEST_STARTUP_FAILURE";
        if std::env::var_os(PROBE).is_some() {
            let error = StackInner::start_new().err().expect("startup must fail");
            assert!(error.contains("mapped server port"), "{error}");
            return;
        }

        let temporary = tempfile::tempdir().unwrap();
        let runtime = temporary.path().join("container-runtime");
        let log = temporary.path().join("commands");
        std::fs::write(
            &runtime,
            r#"#!/bin/sh
printf '%s\n' "$*" >> "$HUBUUM_TEST_COMMAND_LOG"
case "$*" in
    *HUBUUM_RUNTIME_SETTINGS_KEY_FIXTURE=*) exit 1 ;;
    *HUBUUM_RUNTIME_SETTINGS_KEY_FIXTURE*)
        case "${HUBUUM_RUNTIME_SETTINGS_KEY_FIXTURE:-}" in
            base64:*) ;;
            *) exit 1 ;;
        esac
        ;;
esac
case "$1" in
    inspect) printf 'healthy\n' ;;
    port) printf 'invalid-port\n' ;;
esac
exit 0
"#,
        )
        .unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        let module = module_path!().split_once("::").unwrap().1;
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("{module}::startup_failure_cleans_up_partial_resources"),
                "--nocapture",
            ])
            .env(PROBE, "1")
            .env("HUBUUM_TEST_COMMAND_LOG", &log)
            .env(CONTAINER_RUNTIME_ENV, &runtime)
            .env("HUBUUM_INTEGRATION_KEEP_CONTAINERS", "0")
            .env_remove(integration_support::connection::BASE_URL_ENV)
            .env_remove(integration_support::connection::ADMIN_PASSWORD_ENV)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let commands = std::fs::read_to_string(log).unwrap();
        assert!(commands.contains("-e HUBUUM_RUNTIME_SETTINGS_ENCRYPTION_KEY_REF=fixture"));
        assert!(commands.contains("-e HUBUUM_RUNTIME_SETTINGS_KEY_FIXTURE"));
        let commands: Vec<_> = commands.lines().collect();
        let cleanup = &commands[commands.len() - 3..];
        assert!(cleanup[0].starts_with("rm -f hubuum-it-server-"));
        assert!(cleanup[1].starts_with("volume rm hubuum-it-ldap-certs-"));
        assert!(cleanup[2].starts_with("network rm hubuum-it-net-"));
        let network = commands
            .iter()
            .find_map(|line| line.strip_prefix("network create "))
            .unwrap();
        assert_eq!(cleanup[2], format!("network rm {network}"));
    }

    #[test]
    fn postgres_fixture_uses_an_immutable_versioned_image() {
        let image = postgres_image_from_fixture();
        let digest = image.trim_start_matches("postgres:18@sha256:");

        assert!(image.starts_with("postgres:18@sha256:"));
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    #[test]
    fn extracts_admin_password_from_bootstrap_json_logs() {
        let logs = r#"
{"message":"other"}
{"message":"Created admin user","password":"boot-pass"}
"#;

        assert_eq!(extract_admin_password(logs).as_deref(), Some("boot-pass"));
    }

    #[test]
    fn extracts_admin_password_from_reset_json_output() {
        let output = r#"{"username":"admin","password":"reset-pass"}"#;

        assert_eq!(
            extract_admin_password_from_text(output).as_deref(),
            Some("reset-pass")
        );
    }

    #[test]
    fn extracts_admin_password_from_reset_text_output() {
        let output = "Reset admin password: text-pass";

        assert_eq!(
            extract_admin_password_from_text(output).as_deref(),
            Some("text-pass")
        );
    }
}
