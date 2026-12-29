-- The authenticator secret of an Item Send, encrypted with a key that only the sealed item holds
CREATE TABLE sends_authenticator (
    send_uuid       CHAR(36) NOT NULL PRIMARY KEY,
    iv              BLOB NOT NULL,
    ciphertext      BLOB NOT NULL,

    FOREIGN KEY (send_uuid) REFERENCES sends(uuid) ON DELETE CASCADE ON UPDATE CASCADE
);

-- Handed over by a device just before it creates the Send
CREATE TABLE sends_authenticator_pending (
    user_uuid         CHAR(36) NOT NULL,
    device_uuid       CHAR(36) NOT NULL,
    item_uuid         CHAR(36) NOT NULL,
    iv                BLOB NOT NULL,
    ciphertext        BLOB NOT NULL,
    expiration_date   DATETIME(6) NOT NULL,

    PRIMARY KEY(user_uuid, device_uuid, item_uuid),
    FOREIGN KEY (user_uuid) REFERENCES users(uuid) ON DELETE CASCADE ON UPDATE CASCADE
);
