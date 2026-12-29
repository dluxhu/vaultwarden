use chrono::{NaiveDateTime, TimeDelta, Utc};
use diesel::prelude::*;

use crate::{
    api::EmptyResult,
    db::{
        DbConn,
        schema::{sends_authenticator, sends_authenticator_pending},
    },
    error::MapResult,
};

use super::{CipherId, DeviceId, Send, SendId, SendType, UserId};

/// The authenticator secret of an Item Send, encrypted with a key that only the sealed item holds.
#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = sends_authenticator)]
#[diesel(primary_key(send_uuid))]
pub struct SendAuthenticator {
    pub send_uuid: SendId,
    pub iv: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl SendAuthenticator {
    pub async fn find_by_send(send_uuid: &SendId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            sends_authenticator::table.filter(sends_authenticator::send_uuid.eq(send_uuid)).first::<Self>(conn).ok()
        })
        .await
    }

    async fn save(&self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::insert_into(sends_authenticator::table)
                .values(self)
                .execute(conn)
                .map_res("Error saving the authenticator of a send")
        })
        .await
    }

    pub async fn delete_by_send(send_uuid: &SendId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(sends_authenticator::table.filter(sends_authenticator::send_uuid.eq(send_uuid)))
                .execute(conn)
                .map_res("Error deleting the authenticator of a send")
        })
        .await
    }
}

/// An authenticator that a device handed over for the Send it is about to create for this item.
#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = sends_authenticator_pending)]
#[diesel(primary_key(user_uuid, device_uuid, item_uuid))]
pub struct PendingSendAuthenticator {
    pub user_uuid: UserId,
    pub device_uuid: DeviceId,
    pub item_uuid: CipherId,
    pub iv: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub expiration_date: NaiveDateTime,
}

impl PendingSendAuthenticator {
    pub fn new(
        user_uuid: UserId,
        device_uuid: DeviceId,
        item_uuid: CipherId,
        iv: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Self {
        Self {
            user_uuid,
            device_uuid,
            item_uuid,
            iv,
            ciphertext,
            expiration_date: Utc::now().naive_utc() + TimeDelta::try_minutes(5).unwrap(),
        }
    }

    /// Saves it, replacing the one the device handed over for this item before.
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        db_run! { conn:
            mysql {
                diesel::insert_into(sends_authenticator_pending::table)
                    .values(self)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set(self)
                    .execute(conn)
                    .map_res("Error saving a pending send authenticator")
            }
            postgresql, sqlite {
                diesel::insert_into(sends_authenticator_pending::table)
                    .values(self)
                    .on_conflict((
                        sends_authenticator_pending::user_uuid,
                        sends_authenticator_pending::device_uuid,
                        sends_authenticator_pending::item_uuid,
                    ))
                    .do_update()
                    .set(self)
                    .execute(conn)
                    .map_res("Error saving a pending send authenticator")
            }
        }
    }

    pub async fn find(user_uuid: &UserId, device_uuid: &DeviceId, item_uuid: &CipherId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            sends_authenticator_pending::table
                .filter(sends_authenticator_pending::user_uuid.eq(user_uuid))
                .filter(sends_authenticator_pending::device_uuid.eq(device_uuid))
                .filter(sends_authenticator_pending::item_uuid.eq(item_uuid))
                .filter(sends_authenticator_pending::expiration_date.gt(Utc::now().naive_utc()))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    /// Deletes it, and fails when another Send already took it over or a newer one replaced it.
    async fn take(&self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            let deleted: usize = diesel::delete(
                sends_authenticator_pending::table
                    .filter(sends_authenticator_pending::user_uuid.eq(&self.user_uuid))
                    .filter(sends_authenticator_pending::device_uuid.eq(&self.device_uuid))
                    .filter(sends_authenticator_pending::item_uuid.eq(&self.item_uuid))
                    .filter(sends_authenticator_pending::iv.eq(&self.iv)),
            )
            .execute(conn)
            .map_res("Error deleting a pending send authenticator")?;
            if deleted == 0 {
                err!("The authenticator of this entry was already used. Please share it again.")
            }
            Ok(())
        })
        .await
    }

    pub async fn delete_expired(conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(
                sends_authenticator_pending::table
                    .filter(sends_authenticator_pending::expiration_date.lt(Utc::now().naive_utc())),
            )
            .execute(conn)
            .map_res("Error deleting expired pending send authenticators")
        })
        .await
    }

    pub async fn delete_all_by_user(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(
                sends_authenticator_pending::table.filter(sends_authenticator_pending::user_uuid.eq(user_uuid)),
            )
            .execute(conn)
            .map_res("Error deleting the pending send authenticators of a user")
        })
        .await
    }
}

impl Send {
    /// Saves a Send that is new or got another item, together with the authenticator handed over for that item.
    pub async fn save_with_authenticator(
        &mut self,
        pending: Option<PendingSendAuthenticator>,
        conn: &DbConn,
    ) -> EmptyResult {
        if self.atype != SendType::Item as i32 {
            return self.save(conn).await;
        }
        // Writes first, so SQLite waits for its write lock instead of failing on a stale read snapshot
        conn.transaction(async move || {
            if let Some(pending) = &pending {
                pending.take(conn).await?;
            }
            SendAuthenticator::delete_by_send(&self.uuid, conn).await?;
            self.save(conn).await?;
            if let Some(pending) = pending {
                let authenticator = SendAuthenticator {
                    send_uuid: self.uuid.clone(),
                    iv: pending.iv,
                    ciphertext: pending.ciphertext,
                };
                authenticator.save(conn).await?;
            }
            Ok(())
        })
        .await
    }
}
