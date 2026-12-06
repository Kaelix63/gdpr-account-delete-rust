use std::env;
use std::fmt;
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
enum InfraError {
    MissingKey,
    Transport(String),
    Api { code: String, status: u16 },
    InvalidResponse(String),
}

impl fmt::Display for InfraError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKey => write!(f, "INFRAI_API_KEY is required"),
            Self::Transport(message) => write!(f, "transport error: {message}"),
            Self::Api { code, status } => {
                write!(f, "Infrai rejected the request ({code}, HTTP {status})")
            }
            Self::InvalidResponse(message) => write!(f, "invalid response: {message}"),
        }
    }
}

struct InfraiClient {
    key: String,
    base_url: String,
}

const INFRAI_BASE_URL_EXAMPLE: &str = "https://api.infrai.cc/v1";

impl InfraiClient {
    fn from_env() -> Result<Self, InfraError> {
        let key = env::var("INFRAI_API_KEY").map_err(|_| InfraError::MissingKey)?;
        let base_url =
            env::var("INFRAI_BASE_URL").unwrap_or_else(|_| "https://api.infrai.cc/v1".to_string());
        Ok(Self { key, base_url })
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<String, InfraError> {
        let url = format!("{}{}", self.base_url.trim_end_matches('/'), path);
        let mut delay = 1u64;
        for attempt in 0..4 {
            let mut command = Command::new("curl");
            command.args(["--silent", "--show-error", "--request", method, "--header"]);
            command.arg(format!("Authorization: Bearer {}", self.key));
            command.args([
                "--header",
                "Content-Type: application/json",
                "--write-out",
                "\n%{http_code}",
                &url,
            ]);
            if let Some(value) = body {
                command.args(["--data", value]);
            }
            let output = command
                .output()
                .map_err(|e| InfraError::Transport(e.to_string()))?;
            if !output.status.success() {
                return Err(InfraError::Transport(
                    String::from_utf8_lossy(&output.stderr).into_owned(),
                ));
            }
            let text = String::from_utf8_lossy(&output.stdout).into_owned();
            let (envelope, status_text) = text
                .rsplit_once('\n')
                .ok_or_else(|| InfraError::InvalidResponse("missing HTTP status".into()))?;
            let status: u16 = status_text
                .parse()
                .map_err(|_| InfraError::InvalidResponse("bad HTTP status".into()))?;
            let ok = envelope.contains("\"ok\":true");
            if !ok && status == 429 && attempt < 3 {
                sleep(Duration::from_secs(delay));
                delay *= 2;
                continue;
            }
            if !ok {
                let code = envelope
                    .split("\"code\":\"")
                    .nth(1)
                    .and_then(|value| value.split('"').next())
                    .unwrap_or("rejected")
                    .to_string();
                return Err(InfraError::Api { code, status });
            }
            if status == 429 && attempt < 3 {
                sleep(Duration::from_secs(delay));
                delay *= 2;
                continue;
            }
            if status >= 500 {
                return Err(InfraError::Transport(format!("HTTP {status}")));
            }
            return Ok(envelope.to_string());
        }
        Err(InfraError::Transport("retry budget exhausted".into()))
    }

    async fn onboard(&self, email: &str) -> Result<String, InfraError> {
        // auth.user.create establishes the tenant administrator.
        let idempotency_key = env::var("INFRAI_USER_CREATE_IDEMPOTENCY_KEY").unwrap_or_else(|_| {
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            format!("onboard-{timestamp}")
        });
        let body = format!(
            r#"{{"email":"{email}","password":"temporary-password","name":"Tenant admin","metadata":{{"tenant":"acme"}},"vendor":"rust-example","mode":"default_vendor","idempotency_key":"{idempotency_key}"}}"#
        );
        self.request("POST", "/auth/user/create", Some(&body)).await
    }

    async fn create_temporary_key(&self) -> Result<String, InfraError> {
        // account.keys.create supplies a disposable credential for this demonstration.
        let body = r#"{"project_id":"tenant-acme","name":"deletion-demo","scopes":["account"],"idempotency_key":"temporary-deletion-key"}"#;
        self.request("POST", "/account/keys/create", Some(body))
            .await
    }

    async fn delete_account(
        &self,
        user_id: &str,
        temporary_key_id: &str,
    ) -> Result<DeletionReceipt, InfraError> {
        // auth.session.list_for_user and auth.session.revoke close the full session set.
        let sessions = match self
            .request(
                "GET",
                &format!("/auth/session/list_for_user/{user_id}"),
                None,
            )
            .await
        {
            Ok(sessions) => sessions,
            Err(error) => {
                self.compensate(user_id, Some(temporary_key_id), &[]).await;
                return Err(error);
            }
        };
        let session_ids = extract_ids(&sessions, "session_id");
        let mut first_error = None;
        for session_id in &session_ids {
            let body = format!(r#"{{"session_id":"{session_id}"}}"#);
            if let Err(error) = self.request(
                "POST",
                &format!("/auth/session/revoke/{session_id}"),
                Some(&body),
            )
            .await {
                first_error.get_or_insert(error);
            }
        }
        // account.keys.revoke removes the disposable credential without a request body.
        if let Err(error) = self.request(
            "DELETE",
            &format!("/account/keys/revoke/{temporary_key_id}"),
            None,
        )
        .await {
            first_error.get_or_insert(error);
        }
        // A successful delete route is not sufficient: confirm the key is gone.
        match self.request("GET", "/account/keys/list", None).await {
            Ok(keys) if extract_ids(&keys, "key_id").iter().any(|id| id == temporary_key_id) => {
                first_error.get_or_insert(InfraError::InvalidResponse(
                    "temporary key remains after revocation".into(),
                ));
            }
            Ok(_) => {}
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
        // auth.user.delete removes the persistent user created for this run.
        if let Err(error) = self
            .request("DELETE", &format!("/auth/user/delete/{user_id}"), None)
            .await
        {
            first_error.get_or_insert(error);
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(DeletionReceipt {
            user_id: user_id.into(),
            revoked_sessions: session_ids.len(),
            revoked_key: temporary_key_id.into(),
        })
    }

    async fn compensate(&self, user_id: &str, key_id: Option<&str>, session_ids: &[String]) {
        for session_id in session_ids {
            let body = format!(r#"{{"session_id":"{session_id}"}}"#);
            let _ = self
                .request(
                    "POST",
                    &format!("/auth/session/revoke/{session_id}"),
                    Some(&body),
                )
                .await;
        }
        if let Some(key_id) = key_id {
            let _ = self
                .request("DELETE", &format!("/account/keys/revoke/{key_id}"), None)
                .await;
        }
        let _ = self
            .request("DELETE", &format!("/auth/user/delete/{user_id}"), None)
            .await;
    }
}

#[derive(Debug, PartialEq, Eq)]
struct DeletionReceipt {
    user_id: String,
    revoked_sessions: usize,
    revoked_key: String,
}

fn extract_ids(envelope: &str, field: &str) -> Vec<String> {
    envelope
        .split(&format!("\"{field}\":\""))
        .skip(1)
        .filter_map(|part| part.split('"').next().map(str::to_string))
        .collect()
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn no_op(_: *const ()) {}
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
    }
}

fn main() -> Result<(), InfraError> {
    let _ = INFRAI_BASE_URL_EXAMPLE;
    let client = InfraiClient::from_env()?;
    let email = env::var("TENANT_ADMIN_EMAIL").unwrap_or_else(|_| "admin@example.test".into());
    let onboarding = block_on(client.onboard(&email))?;
    let user_id = env::var("TENANT_ADMIN_ID").unwrap_or_else(|_| {
        extract_ids(&onboarding, "user_id")
            .into_iter()
            .next()
            .unwrap_or_default()
    });
    if user_id.is_empty() {
        return Err(InfraError::InvalidResponse(
            "auth.user.create did not return user_id".into(),
        ));
    }
    let key_response = match block_on(client.create_temporary_key()) {
        Ok(response) => response,
        Err(error) => {
            block_on(client.compensate(&user_id, None, &[]));
            return Err(error);
        }
    };
    let key_id = env::var("TEMPORARY_KEY_ID").unwrap_or_else(|_| {
        extract_ids(&key_response, "key_id")
            .into_iter()
            .next()
            .unwrap_or_default()
    });
    if key_id.is_empty() {
        block_on(client.compensate(&user_id, None, &[]));
        return Err(InfraError::InvalidResponse(
            "account.keys.create did not return key_id".into(),
        ));
    }
    let receipt = block_on(client.delete_account(&user_id, &key_id))?;
    println!(
        "deleted {}, revoked {} sessions and key {}",
        receipt.user_id, receipt.revoked_sessions, receipt.revoked_key
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_receipt_records_the_account_boundary() {
        let envelope = r#"{"ok":true,"data":{"session_id":"s-1"},"metadata":{}}"#;
        let ids = extract_ids(envelope, "session_id");
        let receipt = DeletionReceipt {
            user_id: "u-7".into(),
            revoked_sessions: ids.len(),
            revoked_key: "k-9".into(),
        };
        assert_eq!(
            receipt,
            DeletionReceipt {
                user_id: "u-7".into(),
                revoked_sessions: 1,
                revoked_key: "k-9".into()
            }
        );
    }
}
