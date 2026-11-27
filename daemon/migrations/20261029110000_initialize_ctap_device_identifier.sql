-- Internal per-authenticator identifier, distinct from the public model AAGUID.
INSERT INTO daemon_config (key, value) VALUES ('ctap_device_identifier', randomblob(16));
