use crate::{store, tpm};

/// Credential model used by CTAP command handling.
///
/// Persistence-specific encoding remains in `store`; conversions at this
/// boundary keep storage representation details out of protocol handlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Credential {
    pub id: Vec<u8>,
    pub rp_id: String,
    pub discoverable: bool,
    pub cred_protect: Option<u8>,
    pub user_handle: Vec<u8>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub key: tpm::TpmCredential,
    pub policy: Option<store::StoredPcrPolicy>,
    pub sealed: Option<tpm::SealedCredRandom>,
    pub migration_authority: Option<store::StoredMigrationAuthority>,
    pub sign_count: u32,
}

impl From<store::StoredCtap2Credential> for Credential {
    fn from(stored: store::StoredCtap2Credential) -> Self {
        Self {
            id: stored.id,
            rp_id: stored.rp_id,
            discoverable: stored.discoverable,
            cred_protect: stored.cred_protect,
            user_handle: stored.user_handle,
            user_name: stored.user_name,
            user_display_name: stored.user_display_name,
            key: tpm::TpmCredential {
                private: stored.key.private,
                public: stored.key.public,
                public_key_x: stored.key.public_key_x,
                public_key_y: stored.key.public_key_y,
                auth_value: None,
            },
            policy: stored.policy,
            sealed: stored.sealed,
            migration_authority: stored.migration_authority,
            sign_count: stored.sign_count,
        }
    }
}

impl From<&Credential> for store::StoredCtap2Credential {
    fn from(credential: &Credential) -> Self {
        Self {
            id: credential.id.clone(),
            rp_id: credential.rp_id.clone(),
            discoverable: credential.discoverable,
            cred_protect: credential.cred_protect,
            user_handle: credential.user_handle.clone(),
            user_name: credential.user_name.clone(),
            user_display_name: credential.user_display_name.clone(),
            key: store::StoredTpmKey {
                private: credential.key.private.clone(),
                public: credential.key.public.clone(),
                public_key_x: credential.key.public_key_x.clone(),
                public_key_y: credential.key.public_key_y.clone(),
            },
            policy: credential.policy.clone(),
            sealed: credential.sealed.clone(),
            migration_authority: credential.migration_authority.clone(),
            sign_count: credential.sign_count,
            integrity_mac: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_conversion_preserves_protocol_fields() {
        let stored = store::StoredCtap2Credential {
            id: vec![1, 2, 3],
            rp_id: "example.com".to_owned(),
            discoverable: true,
            cred_protect: None,
            user_handle: vec![4, 5],
            user_name: Some("alice".to_owned()),
            user_display_name: Some("Alice".to_owned()),
            key: store::StoredTpmKey {
                private: vec![6],
                public: vec![7],
                public_key_x: vec![8; 32],
                public_key_y: vec![9; 32],
            },
            policy: None,
            sealed: None,
            migration_authority: None,
            sign_count: 42,
            integrity_mac: Some(vec![11; 32]),
        };

        let credential = Credential::from(stored.clone());
        let round_trip = store::StoredCtap2Credential::from(&credential);

        assert_eq!(round_trip.id, stored.id);
        assert_eq!(round_trip.rp_id, stored.rp_id);
        assert_eq!(round_trip.discoverable, stored.discoverable);
        assert_eq!(round_trip.user_handle, stored.user_handle);
        assert_eq!(round_trip.key.private, stored.key.private);
        assert_eq!(round_trip.sign_count, stored.sign_count);
        assert_eq!(round_trip.integrity_mac, None);
    }
}
