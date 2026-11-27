-- TPM-sealed hmac-secret material is stored separately from credential keyslots.
-- Rows are absent for legacy credentials; callers must treat absence as unsupported.
CREATE TABLE credential_hmac_secret (
    credential_id BLOB PRIMARY KEY NOT NULL,
    tpm_private BLOB NOT NULL,
    tpm_public BLOB NOT NULL,
    signing_key_name BLOB NOT NULL,
    format_version INTEGER NOT NULL CHECK (format_version = 1),
    FOREIGN KEY (credential_id) REFERENCES credential_metadata(credential_id) ON DELETE CASCADE
);
