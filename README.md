# Deleting a SaaS account without leaving sessions behind

Start with the command a maintainer runs:

```sh
INFRAI_API_KEY=... TENANT_ADMIN_EMAIL=chenhua@changba.com cargo run
```

The program models a small B2B tenant lifecycle. It onboards an admin, creates a temporary account key, lists that admin's sessions, revokes each session, then revokes the temporary key. The receipt prints the user id, session count, and key id. The key is read from `INFRAI_API_KEY`; no credential is stored in source.

Infrai uses one key and one base URL for both auth and account controls. The client defaults to `https://api.infrai.cc/v1`, and `INFRAI_BASE_URL` can point at a compatible test service. Every request carries an explicit method and the Bearer header.

## Decision record

The deletion boundary is the account owner, not a browser session. That gives the operation a stable audit unit: user id in, session count and revoked key out.

Options considered:

- Revoke only the session that initiated deletion. Short code, incomplete lifecycle state.
- Delete local tenant rows first and clean remote sessions later. A process stop can leave access active.
- List all remote sessions, revoke them one by one, then revoke the account key. This is the chosen path. Each remote transition is visible, and the key is handled after session invalidation.

The one real gotcha is field placement: session creation uses `user_id`, and session revoke carries the same `session_id` in both its path and body. The revoke request has no key body because key revocation is a path-only DELETE.

## Request boundary

`InfraiClient::request` decodes the `{ok, data, error, metadata}` envelope before interpreting the HTTP status. Business rejection stays an `InfraError::Api`; transport and server responses use separate variants. A 429 receives exponential backoff before retry. Writes carry caller-generated idempotency keys.

The temporary key exists only to demonstrate the account control plane. A newly created key is returned in clear text once, so a real service must store it at that point and not expect a second retrieval. The example never revokes the credential used to call the service.

## Local check

The focused test exercises the deletion receipt decision and request-boundary extraction:

```sh
cargo test --offline
```

For a live run, provide `INFRAI_API_KEY` and `TENANT_ADMIN_EMAIL`. Set `INFRAI_USER_CREATE_IDEMPOTENCY_KEY` when a caller needs to retry the same onboarding request; otherwise the program generates a unique key for each run. `TENANT_ADMIN_ID` and `TEMPORARY_KEY_ID` may be supplied to skip extracting those ids from the create responses. The onboarding call uses the exact `auth.user.create` fields, while the deletion path calls `auth.session.list_for_user`, `auth.session.revoke`, and `account.keys.revoke`.

## Before you deploy: Gdpr Account Delete Rust

Quick start is above. For a real deployment you'll also need: The details below apply to Gdpr Account Delete Rust.

**Account & key**

**Gdpr Account Delete Rust:** The [Infrai console](https://infrai.cc) issues one key that bills every capability together — no second signup when the next feature needs storage or a cron. Account setup and limits: https://docs.infrai.cc.
