use std::fs;
use std::path::PathBuf;
use umbra_crypto::{
    combine_shares, create_container, open_container, random_array, read_container_identifier,
    split_secret, CreateContainerOptions, CryptoError, KdfProfile, MaskedKey64, RecoveryShare,
    SecretString, SlotKind, TotpAlgorithm, TotpConfig, UnlockCredentials, VaultEntrySecret,
};
use zeroize::Zeroizing;

fn temp_vault_path(name: &str) -> PathBuf {
    let rnd = hex::encode(random_array::<4>().unwrap());
    let mut p = std::env::temp_dir();
    p.push(format!("umbra_test_{name}_{rnd}.bin"));
    p
}

#[test]
fn hidden_vault_identifier_matches_masked_envelope_salt() {
    let path = temp_vault_path("vault_id");
    let tpm = [0x79u8; 32];
    let keyfile = umbra_crypto::hash_keyfile(b"identifier-keyfile");
    create_container(CreateContainerOptions {
        path: &path,
        total_blocks: 512,
        hidden_creds: UnlockCredentials {
            password: b"identifier-password",
            keyfile_hash: Some(&keyfile),
            tpm_secret: Some(&tpm),
            profile: KdfProfile::TestOnly,
        },
        decoy_creds: None,
    })
    .unwrap();

    let opened = open_container(
        &path,
        &UnlockCredentials {
            password: b"identifier-password",
            keyfile_hash: Some(&keyfile),
            tpm_secret: Some(&tpm),
            profile: KdfProfile::TestOnly,
        },
    )
    .unwrap();
    assert_eq!(
        opened.vault_identifier(),
        read_container_identifier(&path, Some(&tpm), Some(&keyfile)).unwrap()
    );
    assert_ne!(
        opened.vault_identifier(),
        read_container_identifier(&path, Some(&[0x11u8; 32]), Some(&keyfile)).unwrap()
    );

    drop(opened);
    fs::remove_file(path).unwrap();
}

fn sample_entry(id: &str, title: &str, password: &str) -> VaultEntrySecret {
    VaultEntrySecret {
        id: id.into(),
        title: title.into(),
        username: "user@example.com".into(),
        password: SecretString::new(password),
        url: "https://example.com".into(),
        category: "General".into(),
        notes: SecretString::new("secret note"),
        totp: Some(TotpConfig {
            secret_base32: SecretString::new("JBSWY3DPEHPK3PXP"),
            issuer: "Example".into(),
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        }),
        custom_fields: vec![],
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
        password_history: Vec::new(),
        kind: Default::default(),
    }
}

#[test]
fn dual_slot_plausible_deniability_and_zero_plaintext() {
    let path = temp_vault_path("dual");
    let tpm = [0x42u8; 32];
    let kf = umbra_crypto::hash_keyfile(b"my-usb-keyfile-material");

    create_container(CreateContainerOptions {
        path: &path,
        total_blocks: 512, // 2 MiB
        hidden_creds: UnlockCredentials {
            password: b"real-ultra-secret-pass",
            keyfile_hash: Some(&kf),
            tpm_secret: Some(&tpm),
            profile: KdfProfile::TestOnly,
        },
        decoy_creds: Some(UnlockCredentials {
            password: b"decoy-simple-pass",
            keyfile_hash: None,
            tpm_secret: None,
            profile: KdfProfile::TestOnly,
        }),
    })
    .unwrap();

    // Open Hidden slot and write sensitive entry
    {
        let mut hidden = open_container(
            &path,
            &UnlockCredentials {
                password: b"real-ultra-secret-pass",
                keyfile_hash: Some(&kf),
                tpm_secret: Some(&tpm),
                profile: KdfProfile::TestOnly,
            },
        )
        .unwrap();
        assert_eq!(hidden.slot(), SlotKind::Hidden);
        hidden
            .upsert_entry(sample_entry(
                "btc-cold",
                "ColdWallet",
                "correct-horse-battery-staple",
            ))
            .unwrap();
    }

    // Open Decoy slot and perform writes -> must NOT reveal or corrupt Hidden slot
    {
        let mut decoy = open_container(
            &path,
            &UnlockCredentials {
                password: b"decoy-simple-pass",
                keyfile_hash: None,
                tpm_secret: None,
                profile: KdfProfile::TestOnly,
            },
        )
        .unwrap();
        assert_eq!(decoy.slot(), SlotKind::Decoy);
        assert_eq!(decoy.entries().len(), 0);
        decoy
            .upsert_entry(sample_entry("forum", "CookingForum", "pancake123"))
            .unwrap();
        assert_eq!(decoy.entries().len(), 1);
    }

    // Re-open Hidden slot -> entry must still be intact
    {
        let hidden = open_container(
            &path,
            &UnlockCredentials {
                password: b"real-ultra-secret-pass",
                keyfile_hash: Some(&kf),
                tpm_secret: Some(&tpm),
                profile: KdfProfile::TestOnly,
            },
        )
        .unwrap();
        assert_eq!(hidden.entries().len(), 1);
        let secret = hidden.read_entry("btc-cold").unwrap();
        assert_eq!(secret.password.expose(), "correct-horse-battery-staple");
    }

    // Wrong password must fail cleanly
    let bad = open_container(
        &path,
        &UnlockCredentials {
            password: b"wrong-pass",
            keyfile_hash: Some(&kf),
            tpm_secret: Some(&tpm),
            profile: KdfProfile::TestOnly,
        },
    );
    assert!(matches!(bad, Err(CryptoError::DecryptionFailed)));

    // Verify zero plaintext leakage on disk
    let raw = fs::read(&path).unwrap();
    assert_eq!(raw.len(), 512 * 4096);
    assert!(!raw.windows(10).any(|w| w == b"ColdWallet"));
    assert!(!raw.windows(10).any(|w| w == b"pancake123"));
    assert!(!raw.windows(5).any(|w| w == b"UMBRA"));

    let _ = fs::remove_file(&path);
}

#[test]
fn multi_block_index_overflow_and_delete() {
    let path = temp_vault_path("overflow");
    create_container(CreateContainerOptions {
        path: &path,
        total_blocks: 512,
        hidden_creds: UnlockCredentials {
            password: b"master",
            keyfile_hash: None,
            tpm_secret: None,
            profile: KdfProfile::TestOnly,
        },
        decoy_creds: None,
    })
    .unwrap();

    {
        let mut vault = open_container(
            &path,
            &UnlockCredentials {
                password: b"master",
                keyfile_hash: None,
                tpm_secret: None,
                profile: KdfProfile::TestOnly,
            },
        )
        .unwrap();

        // 75 entries guarantees > 4 KB serialized index -> chained overflow index blocks
        for i in 0..75 {
            vault
                .upsert_entry(sample_entry(
                    &format!("id-{i:03}"),
                    &format!("Service {i}"),
                    &format!("Pass!{i}#Long"),
                ))
                .unwrap();
        }
        assert_eq!(vault.entries().len(), 75);
        assert!(vault.delete_entry("id-042").unwrap());
    }

    let vault = open_container(
        &path,
        &UnlockCredentials {
            password: b"master",
            keyfile_hash: None,
            tpm_secret: None,
            profile: KdfProfile::TestOnly,
        },
    )
    .unwrap();
    assert_eq!(vault.entries().len(), 74);
    assert!(vault.read_entry("id-042").is_err());
    assert_eq!(
        vault.read_entry("id-074").unwrap().password.expose(),
        "Pass!74#Long"
    );

    let _ = fs::remove_file(&path);
}

#[test]
fn tamper_detection_on_entry_block() {
    let path = temp_vault_path("tamper");
    create_container(CreateContainerOptions {
        path: &path,
        total_blocks: 512,
        hidden_creds: UnlockCredentials {
            password: b"master",
            keyfile_hash: None,
            tpm_secret: None,
            profile: KdfProfile::TestOnly,
        },
        decoy_creds: None,
    })
    .unwrap();

    let blk_idx = {
        let mut vault = open_container(
            &path,
            &UnlockCredentials {
                password: b"master",
                keyfile_hash: None,
                tpm_secret: None,
                profile: KdfProfile::TestOnly,
            },
        )
        .unwrap();
        vault
            .upsert_entry(sample_entry("e1", "Bank", "TopSecret99"))
            .unwrap();
        vault.entries()[0].block_index
    };

    // Flip 1 byte in the entry's encrypted 4 KB block
    let mut raw = fs::read(&path).unwrap();
    raw[(blk_idx as usize) * 4096 + 100] ^= 0x01;
    fs::write(&path, &raw).unwrap();

    let vault = open_container(
        &path,
        &UnlockCredentials {
            password: b"master",
            keyfile_hash: None,
            tpm_secret: None,
            profile: KdfProfile::TestOnly,
        },
    )
    .unwrap();
    assert!(matches!(
        vault.read_entry("e1"),
        Err(CryptoError::DecryptionFailed)
    ));

    let _ = fs::remove_file(&path);
}

#[test]
fn shamir_split_and_recovery_codes() {
    let secret = random_array::<32>().unwrap();
    let shares = split_secret(&secret, 2, 3).unwrap();
    assert_eq!(shares.len(), 3);

    let codes: Vec<String> = shares.iter().map(|s| s.to_recovery_code()).collect();
    let parsed_0 = RecoveryShare::from_recovery_code(&codes[0]).unwrap();
    let parsed_2 = RecoveryShare::from_recovery_code(&codes[2]).unwrap();

    let recovered = combine_shares(&[parsed_0, parsed_2]).unwrap();
    assert_eq!(&recovered[..], &secret[..]);

    // Corrupted recovery code checksum must fail
    let mut bad_code = codes[1].clone();
    let last = bad_code.pop().unwrap();
    bad_code.push(if last == 'A' { 'B' } else { 'A' });
    assert!(RecoveryShare::from_recovery_code(&bad_code).is_err());
}

#[test]
fn protected_key_round_trips() {
    let raw = [0xABu8; 64];
    let mut masked = MaskedKey64::from_raw(Zeroizing::new(raw)).unwrap();
    masked.with_unmasked(|k| assert_eq!(k, &raw)).unwrap();
    masked.rotate_mask().unwrap();
    masked.with_unmasked(|k| assert_eq!(k, &raw)).unwrap();

    let protection = masked.protection();
    assert!(protection.locked_in_ram, "VirtualLock failed");
    assert!(protection.encrypted_in_ram, "CryptProtectMemory failed");
}

#[test]
fn the_revision_changes_with_an_edit_that_keeps_the_count_and_the_latest_date() {
    let path = temp_vault_path("revision");
    let creds = || UnlockCredentials { password: b"rev", keyfile_hash: None, tpm_secret: None, profile: KdfProfile::TestOnly };
    create_container(CreateContainerOptions { path: &path, total_blocks: 512, hidden_creds: creds(), decoy_creds: None }).unwrap();
    let mut vault = open_container(&path, &creds()).unwrap();
    let mut old = sample_entry("vechi", "Vechi", "a");
    old.updated_at -= 100;
    vault.upsert_entry(old.clone()).unwrap();
    vault.upsert_entry(sample_entry("nou", "Nou", "b")).unwrap();
    let before = vault.revision();
    old.notes = SecretString::new("alta nota");
    vault.upsert_entry(old).unwrap();
    assert_ne!(vault.revision(), before);
    drop(vault);
    let _ = fs::remove_file(&path);
}
