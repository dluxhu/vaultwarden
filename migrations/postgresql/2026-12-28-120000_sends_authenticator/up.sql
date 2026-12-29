-- The authenticator secret of an Item Send, encrypted with a key that only the sealed item holds
CREATE TABLE sends_authenticator (
    send_uuid       TEXT NOT NULL   PRIMARY KEY REFERENCES sends(uuid) ON DELETE CASCADE ON UPDATE CASCADE,
    iv              BYTEA NOT NULL,
    ciphertext      BYTEA NOT NULL
);

-- Handed over by a device just before it creates the Send
CREATE TABLE sends_authenticator_pending (
    user_uuid         TEXT NOT NULL   REFERENCES users(uuid) ON DELETE CASCADE ON UPDATE CASCADE,
    device_uuid       TEXT NOT NULL,
    item_uuid         TEXT NOT NULL,
    iv                BYTEA NOT NULL,
    ciphertext        BYTEA NOT NULL,
    expiration_date   TIMESTAMP NOT NULL,

    PRIMARY KEY(user_uuid, device_uuid, item_uuid)
);
