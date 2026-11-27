ALTER TABLE credential_metadata ADD COLUMN cred_protect INTEGER CHECK (cred_protect IS NULL OR cred_protect IN (1, 2, 3));
