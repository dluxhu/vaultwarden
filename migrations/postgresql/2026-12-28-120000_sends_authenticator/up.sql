-- The authenticator secret of an Item Send, encrypted with a key that only the sealed item holds. The IV comes first.
CREATE TABLE sends_authenticator (
    send_uuid       TEXT NOT NULL   PRIMARY KEY REFERENCES sends(uuid) ON DELETE CASCADE ON UPDATE CASCADE,
    secret          BYTEA NOT NULL
);

-- Handed over by a device just before it creates the Send. NULL says that the item has no authenticator.
CREATE TABLE sends_authenticator_pending (
    user_uuid         TEXT NOT NULL   REFERENCES users(uuid) ON DELETE CASCADE ON UPDATE CASCADE,
    device_uuid       TEXT NOT NULL,
    item_uuid         TEXT NOT NULL,
    secret            BYTEA,
    expiration_date   TIMESTAMP NOT NULL,

    PRIMARY KEY(user_uuid, device_uuid, item_uuid)
);
