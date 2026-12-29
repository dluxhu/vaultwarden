//! Authenticator codes for the recipients of an Item Send, which never holds the authenticator secret itself.
//!
//! The sender's client encrypts the secret with a new key, hands it over here, and puts the key into the sealed item. So
//! the server can only read the secret while it answers a recipient, whose page sends the key along.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, MAX_TAG_LEN, NONCE_LEN, Nonce, UnboundKey};
use chrono::Utc;
use data_encoding::{BASE64, BASE64URL_NOPAD};
use rocket::serde::json::{Error as JsonError, Json};

use crate::{
    api::{
        ApiResult, EmptyResult, JsonResult,
        core::sends::{SEND_INACCESSIBLE_MSG, find_shareable_item},
    },
    auth::{ClientIp, Headers, SendAuthenticatorHeaders, SendHeaders, send::generate_send_authenticator_claims},
    config::item_sharing_enabled,
    db::{
        DbConn,
        models::{Cipher, CipherId, PendingSendAuthenticator, Send, SendAuthenticator, SendId},
    },
    ratelimit,
    totp::Totp,
};

const MAX_CIPHERTEXT_LEN: usize = 4096;

pub fn routes() -> Vec<rocket::Route> {
    routes![post_authenticator, post_session, post_code]
}

/// Rocket logs the whole body when a plain `Json` guard fails, and these bodies have secrets.
type SecretJson<'r, T> = Result<Json<T>, JsonError<'r>>;

fn lower_case(item_id: &CipherId) -> CipherId {
    item_id.to_lowercase().into()
}

fn aad(item_id: &CipherId) -> Aad<Vec<u8>> {
    Aad::from(format!("vw-send-authenticator-v1|{}", lower_case(item_id)).into_bytes())
}

const HAS_AUTHENTICATOR_MSG: &str = "This entry has an authenticator. Share it from the web vault.";

/// What this device handed over for the item of the Send. A login that has an authenticator, or whose data the server
/// can't read, is refused without it: the sealed item would hold the authenticator secret.
pub async fn find_pending_authenticator(
    send: &Send,
    headers: &Headers,
    conn: &DbConn,
) -> ApiResult<Option<PendingSendAuthenticator>> {
    let Some(item_id) = send.item_id() else {
        return Ok(None);
    };
    let pending =
        PendingSendAuthenticator::find(&headers.user.uuid, &headers.device.uuid, &lower_case(&item_id), conn).await;
    if pending.is_none()
        && let Some(cipher) = Cipher::find_by_uuid(&item_id, conn).await
    {
        match cipher.has_authenticator() {
            Some(false) => {}
            Some(true) => err!(HAS_AUTHENTICATOR_MSG),
            None => err!("This entry may have an authenticator. Share it from the web vault."),
        }
    }
    Ok(pending)
}

/// Without `iv` and `ciphertext` it says that the item has no authenticator.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticatorData {
    item_id: CipherId,
    version: i32,
    iv: Option<String>,
    ciphertext: Option<String>,
}

impl AuthenticatorData {
    /// The IV, then the ciphertext
    fn secret(&self) -> ApiResult<Option<Vec<u8>>> {
        let (iv, ciphertext) = match (&self.iv, &self.ciphertext) {
            (None, None) => return Ok(None),
            (Some(iv), Some(ciphertext)) => (BASE64.decode(iv.as_bytes()), BASE64.decode(ciphertext.as_bytes())),
            _ => err!("Invalid authenticator data"),
        };
        let (Ok(mut secret), Ok(ciphertext)) = (iv, ciphertext) else {
            err!("Invalid authenticator data")
        };
        if secret.len() != NONCE_LEN || ciphertext.len() <= MAX_TAG_LEN || ciphertext.len() > MAX_CIPHERTEXT_LEN {
            err!("The authenticator is empty or too large")
        }
        secret.extend(ciphertext);
        Ok(Some(secret))
    }
}

#[post("/sends/authenticator", data = "<data>")]
async fn post_authenticator(data: SecretJson<'_, AuthenticatorData>, headers: Headers, conn: DbConn) -> EmptyResult {
    if !item_sharing_enabled() {
        err!("Item Sends are disabled on this server")
    }
    let Ok(data) = data else {
        err!("Invalid authenticator data")
    };
    if data.version != 1 {
        err!("Unsupported authenticator version")
    }
    let secret = data.secret()?;
    let cipher = find_shareable_item(&data.item_id, &headers.user.uuid, &conn).await?;
    if secret.is_none() && cipher.has_authenticator() == Some(true) {
        err!(HAS_AUTHENTICATOR_MSG)
    }

    PendingSendAuthenticator::new(headers.user.uuid, headers.device.uuid, lower_case(&data.item_id), secret)
        .save(&conn)
        .await
}

/// The Send and its authenticator, while the Send is available. Doesn't look at the number of openings: the last one
/// is used up when the recipient asks for codes.
async fn find_authenticator(send_id: &SendId, conn: &DbConn) -> ApiResult<(Send, SendAuthenticator)> {
    if let Some(send) = Send::find_by_uuid(send_id, conn).await
        && send.is_accessible()
        && send.is_item_available(conn).await
        && let Some(authenticator) = SendAuthenticator::find_by_send(send_id, conn).await
    {
        Ok((send, authenticator))
    } else {
        err_code!(SEND_INACCESSIBLE_MSG, 404)
    }
}

#[post("/sends/access/authenticator/session")]
async fn post_session(headers: SendHeaders, conn: DbConn) -> JsonResult {
    let (send, _) = find_authenticator(&headers.send_id, &conn).await?;
    let claims = generate_send_authenticator_claims(&send);
    Ok(Json(json!({
        "token": claims.token(),
        "expiresIn": claims.expires_in(),
    })))
}

#[derive(Deserialize)]
struct CodeData {
    key: String,
}

#[post("/sends/access/authenticator", data = "<data>")]
async fn post_code(
    data: SecretJson<'_, CodeData>,
    headers: SendAuthenticatorHeaders,
    ip: ClientIp,
    conn: DbConn,
) -> JsonResult {
    ratelimit::check_limit_send_authenticator(&headers.send_id, &ip.ip)?;

    let (send, authenticator) = find_authenticator(&headers.send_id, &conn).await?;
    let Some(secret) =
        data.ok().zip(send.item_id()).and_then(|(data, item_id)| decrypt(authenticator, &item_id, &data.key))
    else {
        err!("Invalid authenticator key")
    };
    let Some(totp) = Totp::parse(&secret) else {
        err!("The authenticator secret of this entry is malformed or not supported")
    };

    let now = Utc::now().timestamp().cast_unsigned();
    Ok(Json(json!({
        "code": totp.code(now),
        "period": totp.period,
        "remaining": totp.remaining(now),
    })))
}

fn decrypt(authenticator: SendAuthenticator, item_id: &CipherId, key: &str) -> Option<String> {
    let key = BASE64URL_NOPAD.decode(key.as_bytes()).ok()?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).ok()?);
    let mut secret = authenticator.secret;
    let (iv, ciphertext) = secret.split_at_mut_checked(NONCE_LEN)?;
    let nonce = Nonce::try_assume_unique_for_key(iv).ok()?;
    let secret = key.open_in_place(nonce, aad(item_id), ciphertext).ok()?;
    str::from_utf8(secret).ok().map(ToOwned::to_owned)
}

#[cfg(all(test, sqlite))]
mod tests {
    use std::sync::Arc;

    use chrono::TimeDelta;
    use rocket::{
        http::{ContentType, Header, Method, Status},
        local::asynchronous::Client,
    };
    use serde_json::Value;

    use super::*;
    use crate::{
        api::{WS_ANONYMOUS_SUBSCRIPTIONS, WS_USERS, core_routes},
        auth::{AuthMethod, LoginJwtClaims, initialize_keys, send::generate_send_access_claims},
        db::{
            models::{Device, User},
            test_db::{self, TestDb},
        },
        util::get_uuid,
    };

    const SECRET: &str = "WQIQ25BRKZYCJVYP";
    const KEY: [u8; 32] = [7; 32];
    const REFUSED: &str = "This entry has an authenticator. Share it from the web vault.";
    const MAYBE_REFUSED: &str = "This entry may have an authenticator. Share it from the web vault.";

    struct Server {
        conn: DbConn,
        client: Client,
        user: User,
        login: String,
    }

    fn run(test: impl AsyncFnOnce(&Server)) {
        // Nothing is mailed, the tests skip the code by email
        let mail = [("SMTP_HOST", "localhost"), ("SMTP_FROM", "vaultwarden@example.com")];
        test_db::run_with_env(&mail, async |db| test(&Server::new(db).await).await);
    }

    impl Server {
        async fn new(db: &TestDb) -> Self {
            initialize_keys().await.unwrap();
            let rocket = rocket::build()
                .mount("/api", core_routes())
                .manage(db.pool())
                .manage(Arc::clone(&WS_USERS))
                .manage(Arc::clone(&WS_ANONYMOUS_SUBSCRIPTIONS));
            let conn = db.conn();
            let mut user = User::new("sender@example.com", None);
            user.password_hash = b"existing-account".to_vec();
            user.save(&conn).await.unwrap();
            let login = Self::login(&user, &conn).await;
            Self {
                conn,
                client: Client::untracked(rocket).await.unwrap(),
                user,
                login,
            }
        }

        /// The token of a new device
        async fn login(user: &User, conn: &DbConn) -> String {
            let mut device = Device::new(get_uuid().into(), user.uuid.clone(), "Test".into(), 9);
            device.save(true, conn).await.unwrap();
            LoginJwtClaims::default(&device, user, &AuthMethod::Password, Some("web".into())).token()
        }

        async fn request(&self, method: Method, path: &str, token: &str, body: &str) -> (Status, Value) {
            let response = self
                .client
                .req(method, format!("/api/sends{path}"))
                .header(Header::new("Authorization", format!("Bearer {token}")))
                .header(Header::new("Bitwarden-Client-Version", "2026.11.0"))
                .header(ContentType::JSON)
                .remote("192.0.2.1:1234".parse().unwrap())
                .body(body)
                .dispatch()
                .await;
            let status = response.status();
            let body = response.into_string().await.unwrap_or_default();
            assert!(!body.contains(SECRET));
            (status, serde_json::from_str(&body).unwrap_or_default())
        }

        async fn post(&self, path: &str, token: &str, body: Value) -> (Status, Value) {
            self.request(Method::Post, path, token, &body.to_string()).await
        }

        async fn item(&self, data: Value) -> Cipher {
            let mut cipher = Cipher::new(1);
            cipher.name = "2.name".into();
            cipher.data = data.to_string();
            cipher.user_uuid = Some(self.user.uuid.clone());
            cipher.save(&self.conn).await.unwrap();
            cipher
        }

        async fn item_with_authenticator(&self) -> Cipher {
            self.item(json!({"username": "2.user", "totp": "2.encrypted"})).await
        }

        async fn hand_over(&self, item: &Cipher, secret: &str) -> Status {
            self.post("/authenticator", &self.login, sealed(&item.uuid, &item.uuid, secret)).await.0
        }

        async fn create(&self, item: &Cipher) -> (Status, Value) {
            self.post("", &self.login, send_data(item)).await
        }

        /// Shares an entry with an authenticator
        async fn share(&self, secret: &str) -> Send {
            let item = self.item_with_authenticator().await;
            assert_eq!(self.hand_over(&item, secret).await, Status::Ok);
            let (status, send) = self.create(&item).await;
            assert_eq!(status, Status::Ok);
            self.find(&send).await
        }

        async fn find(&self, send: &Value) -> Send {
            Send::find_by_uuid(&send["id"].as_str().unwrap().to_owned().into(), &self.conn).await.unwrap()
        }

        async fn session(&self, send: &Send) -> (Status, Value) {
            let access = generate_send_access_claims(&send.uuid).token();
            self.post("/access/authenticator/session", &access, Value::Null).await
        }

        async fn session_token(&self, send: &Send) -> String {
            let (status, session) = self.session(send).await;
            assert_eq!(status, Status::Ok);
            session["token"].as_str().unwrap().to_owned()
        }

        async fn code(&self, token: &str) -> (Status, Value) {
            self.post("/access/authenticator", token, json!({"key": BASE64URL_NOPAD.encode(&KEY)})).await
        }
    }

    /// The secret as the web vault hands it over for `item_id`, encrypted for `sealed_for`
    fn sealed(item_id: &CipherId, sealed_for: &CipherId, secret: &str) -> Value {
        let iv = [3; NONCE_LEN];
        let mut data = secret.as_bytes().to_vec();
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &KEY).unwrap())
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), aad(sealed_for), &mut data)
            .unwrap();
        json!({"itemId": item_id, "version": 1, "iv": BASE64.encode(&iv), "ciphertext": BASE64.encode(&data)})
    }

    fn send_data(item: &Cipher) -> Value {
        json!({
            "type": 2,
            "authType": 0,
            "key": "2.key",
            "name": "2.name",
            "emails": "recipient@example.com",
            "maxAccessCount": 1,
            "deletionDate": Utc::now() + TimeDelta::try_days(1).unwrap(),
            "disabled": false,
            "data": {"encryptionVersion": 1, "data": "sealed", "metadata": {"itemId": item.uuid}},
        })
    }

    #[test]
    fn the_layout_matches_webcrypto() {
        // Encrypted with WebCrypto's AES-GCM, with an all-zero key and IV
        let item_id: CipherId = "ABCDEF00-0000-4000-8000-000000000000".to_owned().into();
        assert_eq!(aad(&item_id).as_ref(), b"vw-send-authenticator-v1|abcdef00-0000-4000-8000-000000000000");
        let mut secret = vec![0; NONCE_LEN];
        secret.extend(BASE64.decode(b"mfYJbH9VKTxMFJyQ8KXESAojFqhdgPbISaAMPX97ucc=").unwrap());
        let authenticator = SendAuthenticator {
            send_uuid: "send".to_owned().into(),
            secret,
        };
        let key = BASE64URL_NOPAD.encode(&[0; 32]);
        assert_eq!(decrypt(authenticator, &item_id, &key).as_deref(), Some(SECRET));
    }

    #[test]
    fn codes_after_the_only_opening() {
        run(async |server| {
            for secret in
                [SECRET, &format!("otpauth://totp/a?secret={SECRET}&period=60&digits=8"), &format!("steam://{SECRET}")]
            {
                let send = server.share(secret).await;
                let access = generate_send_access_claims(&send.uuid).token();
                let (status, opened) = server.post("/access", &access, Value::Null).await;
                assert_eq!((status, &opened["data"]["data"]), (Status::Ok, &json!("sealed")));
                assert_eq!(server.post("/access", &access, Value::Null).await.0, Status::NotFound);

                let token = server.session_token(&send).await;
                let totp = Totp::parse(secret).unwrap();
                let before = Utc::now().timestamp().cast_unsigned();
                let (status, answer) = server.code(&token).await;
                let after = Utc::now().timestamp().cast_unsigned();
                assert_eq!(status, Status::Ok);
                assert!([totp.code(before), totp.code(after)].iter().any(|code| answer["code"] == *code));
                assert_eq!(answer["period"], totp.period);
                assert!((1..=totp.period).contains(&answer["remaining"].as_u64().unwrap()));
                assert_eq!(answer.as_object().unwrap().len(), 3);
            }
        });
    }

    #[test]
    fn wrong_keys_and_malformed_secrets() {
        run(async |server| {
            let send = server.share(SECRET).await;
            let token = server.session_token(&send).await;
            for body in [
                json!({"key": BASE64URL_NOPAD.encode(&[8; 32])}),
                json!({"key": BASE64URL_NOPAD.encode(&[7; 16])}),
                json!({"key": "?"}),
                json!({"key": 1}),
                json!({}),
            ] {
                assert_eq!(server.post("/access/authenticator", &token, body).await.0, Status::BadRequest);
            }

            // Encrypted for another item
            let item = server.item_with_authenticator().await;
            let other = server.item_with_authenticator().await;
            let data = sealed(&item.uuid, &other.uuid, SECRET);
            assert_eq!(server.post("/authenticator", &server.login, data).await.0, Status::Ok);
            let send = server.find(&server.create(&item).await.1).await;
            assert_eq!(server.code(&server.session_token(&send).await).await.0, Status::BadRequest);

            let send = server.share("otpauth://totp/a?secret=&period=0").await;
            let (status, error) = server.code(&server.session_token(&send).await).await;
            assert_eq!(status, Status::BadRequest);
            assert!(error["message"].as_str().unwrap().contains("malformed"));
        });
    }

    #[test]
    fn handing_over_checks_the_item_and_the_size() {
        run(async |server| {
            let item = server.item_with_authenticator().await;
            let mut foreign = server.item_with_authenticator().await;
            let mut other = User::new("other@example.com", None);
            other.save(&server.conn).await.unwrap();
            foreign.user_uuid = Some(other.uuid);
            foreign.save(&server.conn).await.unwrap();
            assert_eq!(server.hand_over(&foreign, SECRET).await, Status::BadRequest);
            assert_eq!(server.hand_over(&item, "").await, Status::BadRequest);
            assert_eq!(server.hand_over(&item, &"A".repeat(4096 - 16)).await, Status::Ok);
            assert_eq!(server.hand_over(&item, &"A".repeat(4096 - 15)).await, Status::BadRequest);
            for (field, value) in [
                ("version", json!(2)),
                ("iv", json!("AAAA")),
                ("iv", Value::Null),
                ("ciphertext", json!("not base64")),
                ("ciphertext", Value::Null),
            ] {
                let mut data = sealed(&item.uuid, &item.uuid, SECRET);
                data[field] = value;
                assert_eq!(server.post("/authenticator", &server.login, data).await.0, Status::BadRequest);
            }
            let (status, _) = server.post("/authenticator", "", sealed(&item.uuid, &item.uuid, SECRET)).await;
            assert_eq!(status, Status::Unauthorized);
        });
    }

    #[test]
    fn an_entry_with_an_authenticator_needs_it_handed_over() {
        run(async |server| {
            let refused = async |item: &Cipher| {
                let (status, error) = server.create(item).await;
                assert_eq!((status, error["message"].as_str()), (Status::BadRequest, Some(REFUSED)));
            };
            let item = server.item_with_authenticator().await;
            refused(&item).await;

            // Handed over for another item, or by another device
            let other = server.item_with_authenticator().await;
            assert_eq!(server.hand_over(&other, SECRET).await, Status::Ok);
            refused(&item).await;
            let device = Server::login(&server.user, &server.conn).await;
            let data = sealed(&item.uuid, &item.uuid, SECRET);
            assert_eq!(server.post("/authenticator", &device, data).await.0, Status::Ok);
            refused(&item).await;

            // Each one is for a single Send, and handing it over again replaces it
            assert_eq!(server.hand_over(&item, "malformed!").await, Status::Ok);
            assert_eq!(server.hand_over(&item, SECRET).await, Status::Ok);
            let (status, send) = server.create(&item).await;
            assert_eq!(status, Status::Ok);
            let send = server.find(&send).await;
            assert_eq!(server.code(&server.session_token(&send).await).await.0, Status::Ok);
            refused(&item).await;

            // Too late
            assert_eq!(server.hand_over(&item, SECRET).await, Status::Ok);
            let device_uuid = crate::auth::decode_login(&server.login).unwrap().device;
            let find = async || {
                PendingSendAuthenticator::find(&server.user.uuid, &device_uuid, &item.uuid, &server.conn).await
            };
            let mut pending = find().await.unwrap();
            pending.expiration_date = (Utc::now() - TimeDelta::try_seconds(1).unwrap()).naive_utc();
            pending.save(&server.conn).await.unwrap();
            refused(&item).await;
            PendingSendAuthenticator::delete_expired(&server.conn).await.unwrap();
            pending.expiration_date = (Utc::now() + TimeDelta::try_minutes(5).unwrap()).naive_utc();
            assert!(
                server
                    .find(&json!({"id": send.uuid}))
                    .await
                    .save_with_authenticator(Some(pending), &server.conn)
                    .await
                    .is_err()
            );
        });
    }

    #[test]
    fn a_login_without_an_authenticator() {
        run(async |server| {
            let hand_over_none = async |item: &Cipher| {
                let data = json!({"itemId": item.uuid, "version": 1, "iv": null, "ciphertext": null});
                server.post("/authenticator", &server.login, data).await
            };
            let create = async |item: &Cipher| {
                let (status, answer) = server.create(item).await;
                if status == Status::Ok {
                    let send = server.find(&answer).await;
                    assert_eq!(server.session(&send).await.0, Status::NotFound);
                    return None;
                }
                answer["message"].as_str().map(ToOwned::to_owned)
            };

            for data in [json!({"username": "2.user"}), json!({"totp": null}), json!({"totp": ""})] {
                assert_eq!(create(&server.item(data).await).await, None);
            }
            let old_format = server.item(json!({"Totp": "2.encrypted"})).await;
            assert_eq!(create(&old_format).await.as_deref(), Some(REFUSED));
            assert_eq!(hand_over_none(&old_format).await.1["message"], REFUSED);

            // Only the web vault can tell for a blob
            let blob = server.item(json!({"format_version": 1, "envelope": "sealed"})).await;
            assert_eq!(create(&blob).await.as_deref(), Some(MAYBE_REFUSED));
            assert_eq!(hand_over_none(&blob).await.0, Status::Ok);
            assert_eq!(create(&blob).await, None);
            assert_eq!(create(&blob).await.as_deref(), Some(MAYBE_REFUSED));

            // The last one counts
            assert_eq!(server.hand_over(&blob, SECRET).await, Status::Ok);
            assert_eq!(hand_over_none(&blob).await.0, Status::Ok);
            assert_eq!(create(&blob).await, None);
            assert_eq!(hand_over_none(&blob).await.0, Status::Ok);
            assert_eq!(server.hand_over(&blob, SECRET).await, Status::Ok);
            let send = server.find(&server.create(&blob).await.1).await;
            assert_eq!(server.code(&server.session_token(&send).await).await.0, Status::Ok);
        });
    }

    #[test]
    fn a_pending_authenticator_is_taken_over_once() {
        run(async |server| {
            let send = server.share(SECRET).await;
            let item = server.item_with_authenticator().await;
            assert_eq!(server.hand_over(&item, SECRET).await, Status::Ok);
            let device_uuid = crate::auth::decode_login(&server.login).unwrap().device;
            let find = async || {
                PendingSendAuthenticator::find(&server.user.uuid, &device_uuid, &item.uuid, &server.conn).await
            };
            // Two requests that both found it
            let (first, second) = (find().await, find().await);
            let mut saved = server.find(&json!({"id": send.uuid})).await;
            saved.save_with_authenticator(first, &server.conn).await.unwrap();
            saved.name = "2.changed".into();
            assert!(saved.save_with_authenticator(second, &server.conn).await.is_err());
            // Rolled back as a whole
            assert_eq!(server.find(&json!({"id": send.uuid})).await.name, "2.name");
            assert!(SendAuthenticator::find_by_send(&send.uuid, &server.conn).await.is_some());
        });
    }

    #[test]
    fn edits() {
        run(async |server| {
            let send = server.share(SECRET).await;
            let token = server.session_token(&send).await;
            let item = Cipher::find_by_uuid(&send.item_id().unwrap(), &server.conn).await.unwrap();
            let path = format!("/{}", send.uuid);
            let put = async |data: &Value| server.request(Method::Put, &path, &server.login, &data.to_string()).await;

            // The same item: only the recipients and the expiry, which seals the copy again
            let mut data = send_data(&item);
            data["emails"] = json!("someone.else@example.com");
            data["expirationDate"] = json!(Utc::now() + TimeDelta::try_hours(2).unwrap());
            data["data"]["data"] = json!("sealed again");
            assert_eq!(put(&data).await.0, Status::Ok);
            assert_eq!(server.code(&token).await.0, Status::Ok);

            // Another item: like a new Send
            let other = server.item_with_authenticator().await;
            let (status, error) = put(&send_data(&other)).await;
            assert_eq!((status, error["message"].as_str()), (Status::BadRequest, Some(REFUSED)));
            assert_eq!(server.code(&token).await.0, Status::Ok);
            assert_eq!(server.hand_over(&other, "steam://WQIQ25BRKZYCJVYP").await, Status::Ok);
            assert_eq!(put(&send_data(&other)).await.0, Status::Ok);
            assert_eq!(server.code(&token).await.1["code"].as_str().unwrap().len(), 5);

            let plain = server.item(json!({"username": "2.user"})).await;
            assert_eq!(put(&send_data(&plain)).await.0, Status::Ok);
            assert_eq!(server.code(&token).await.0, Status::NotFound);
        });
    }

    #[test]
    fn no_codes_once_the_send_is_gone() {
        run(async |server| {
            let mut send = server.share(SECRET).await;
            let token = server.session_token(&send).await;
            assert_eq!(server.code(&token).await.0, Status::Ok);

            send.disabled = true;
            send.save(&server.conn).await.unwrap();
            assert_eq!(server.code(&token).await.0, Status::NotFound);
            assert_eq!(server.session(&send).await.0, Status::NotFound);

            send.disabled = false;
            send.expiration_date = Some((Utc::now() - TimeDelta::try_seconds(1).unwrap()).naive_utc());
            send.save(&server.conn).await.unwrap();
            assert_eq!(server.code(&token).await.0, Status::NotFound);

            send.expiration_date = Some((Utc::now() + TimeDelta::try_minutes(10).unwrap()).naive_utc());
            send.save(&server.conn).await.unwrap();
            assert_eq!(server.code(&token).await.0, Status::Ok);
            let lifetime = server.session(&send).await.1["expiresIn"].as_i64().unwrap();
            assert!((590..=600).contains(&lifetime));

            let path = format!("/{}", send.uuid);
            assert_eq!(server.request(Method::Delete, &path, &server.login, "").await.0, Status::Ok);
            assert_eq!(server.code(&token).await.0, Status::NotFound);
            assert!(SendAuthenticator::find_by_send(&send.uuid, &server.conn).await.is_none());

            // The rest of the user's rows go with the account
            let item = server.item_with_authenticator().await;
            assert_eq!(server.hand_over(&item, SECRET).await, Status::Ok);
            server.share(SECRET).await;
            server.user.delete(&server.conn).await.unwrap();
        });
    }

    #[test]
    fn each_token_only_works_for_its_own_requests() {
        run(async |server| {
            let send = server.share(SECRET).await;
            let access = generate_send_access_claims(&send.uuid).token();
            let (status, session) = server.session(&send).await;
            assert_eq!(status, Status::Ok);
            assert!((3590..=3600).contains(&session["expiresIn"].as_i64().unwrap()));
            let token = session["token"].as_str().unwrap();

            for wrong in [&access, &server.login, "", "x"] {
                assert_eq!(server.code(wrong).await.0, Status::Unauthorized);
            }
            for path in ["/access", "/access/authenticator/session", ""] {
                assert_eq!(server.post(path, token, send_data(&Cipher::new(1))).await.0, Status::Unauthorized);
            }
            assert_eq!(server.request(Method::Get, "", token, "").await.0, Status::Unauthorized);
            assert_eq!(server.code(token).await.0, Status::Ok);
        });
    }

    #[test]
    fn codes_are_rate_limited_per_send() {
        run(async |server| {
            let send = server.share(SECRET).await;
            let token = server.session_token(&send).await;
            let mut answers = 0;
            while server.code(&token).await.0 != Status::TooManyRequests {
                answers += 1;
                assert!(answers < 200);
            }
            assert!(answers >= 20);
            let other = server.share(SECRET).await;
            assert_eq!(server.code(&server.session_token(&other).await).await.0, Status::Ok);
        });
    }
}
