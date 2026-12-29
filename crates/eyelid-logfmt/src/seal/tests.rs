use super::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn seed(n: u8) -> Seed {
    Seed([n; 32])
}

fn state(gen: u64) -> SealState {
    SealState {
        generation: gen,
        epoch_len_s: 900,
        epoch_start_ns: 123,
        epoch: 4,
        run: 5,
        last_segment: 6,
        key: [9; 32],
        fingerprint: [8; 16],
        manifest_fp: None,
        hardware_fp: None,
    }
}

fn baseline(path: &str, hex: &str) -> BaselineFp {
    BaselineFp::from_notice(path, hex).unwrap()
}

fn file_of(a: &SealState, b: &SealState) -> Vec<u8> {
    let mut f = vec![0u8; FILE_LEN];
    f[..SLOT_LEN].copy_from_slice(&encode_slot(a));
    f[SLOT_STRIDE..SLOT_STRIDE + SLOT_LEN].copy_from_slice(&encode_slot(b));
    f
}

#[test]
fn slots_live_in_separate_blocks_and_wrong_length_is_rejected() {
    let f = file_of(&state(1), &state(2));
    assert_eq!(select_active(&f).unwrap().1.generation, 2);
    // The old packed layout (slot 1 right after slot 0) is not a state file.
    let mut packed = vec![0u8; 2 * SLOT_LEN];
    packed[..SLOT_LEN].copy_from_slice(&encode_slot(&state(1)));
    assert!(select_active(&packed).is_err());
    assert!(select_active(&f[..FILE_LEN - 1]).is_err());
}

#[test]
fn checkpoint_avoids_restarting_from_k0() {
    let s = seed(7);
    let prev = ChainState([1; 16]);
    let mut v = SeedKeys::new(&s);
    let mac7 = epoch_key(&s, 7).mac(&prev, b"h", b"p");
    assert!(v.verify(7, &prev, b"h", b"p", &mac7));
    assert_eq!(v.derived, 7);
    v.mark_run_start();
    // A later run: epoch 7 again and 9 resume from the checkpoint.
    let mac9 = epoch_key(&s, 9).mac(&prev, b"h", b"p");
    let before = v.derived;
    assert!(v.verify(9, &prev, b"h", b"p", &mac9));
    assert_eq!(v.derived - before, 2);
    assert!(v.verify(7, &prev, b"h", b"p", &mac7));
    assert_eq!(
        v.derived - before,
        2,
        "epoch 7 restarts at the checkpoint, no derivation"
    );
    // Below the checkpoint it does restart from K_0, and stays correct.
    let mac3 = epoch_key(&s, 3).mac(&prev, b"h", b"p");
    assert!(v.verify(3, &prev, b"h", b"p", &mac3));
}

#[test]
fn failed_attempts_derive_once_and_never_become_the_checkpoint() {
    let s = seed(7);
    let prev = ChainState([1; 16]);
    let mut v = SeedKeys::new(&s);
    let bad = [0u8; 32];
    assert!(!v.verify(5, &prev, b"h", b"p", &bad));
    assert_eq!(v.derived, 5);
    // The same forged epoch again costs nothing: the cursor stayed there.
    assert!(!v.verify(5, &prev, b"h", b"p", &bad));
    assert_eq!(v.derived, 5);
    // A new run: the checkpoint is the highest *verified* key (epoch 0), so a genuine
    // seal below the forged cursor restarts there and stays correct.
    v.mark_run_start();
    let mac2 = epoch_key(&s, 2).mac(&prev, b"h", b"p");
    assert!(v.verify(2, &prev, b"h", b"p", &mac2));
    assert_eq!(v.derived, 7);
}

#[test]
fn derivation_budget_refuses_without_deriving() {
    let s = seed(7);
    let prev = ChainState([1; 16]);
    let mut v = SeedKeys::new(&s);
    v.budget = 10;
    let mac = epoch_key(&s, 11).mac(&prev, b"h", b"p");
    assert!(
        !v.verify(11, &prev, b"h", b"p", &mac),
        "11 steps > budget 10"
    );
    assert_eq!(v.derived, 0);
    let mac = epoch_key(&s, 10).mac(&prev, b"h", b"p");
    assert!(v.verify(10, &prev, b"h", b"p", &mac));
    assert_eq!(v.budget, 0);
}

#[test]
fn seals_verify_across_ratchet_0_to_5() {
    let s = seed(1);
    let prev = ChainState([3; 16]);
    let mut signer = SealKey::from_seed(&s);
    let mut verifier = SeedKeys::new(&s);
    for e in 0..=5u64 {
        signer.ratchet_to(e);
        assert_eq!(signer.epoch(), e);
        let mac = signer.mac(&prev, b"header", b"payload");
        assert!(verifier.verify(e, &prev, b"header", b"payload", &mac));
        assert!(!verifier.verify(e, &prev, b"header", b"payloae", &mac));
        assert!(!verifier.verify(e, &ChainState::ZERO, b"header", b"payload", &mac));
    }
    // Going back down restarts from K_0.
    let mac0 = epoch_key(&s, 0).mac(&prev, b"h", b"p");
    assert!(verifier.verify(0, &prev, b"h", b"p", &mac0));
}

#[test]
fn mac_with_next_epoch_key_labelled_e_is_invalid() {
    let s = seed(2);
    let prev = ChainState::ZERO;
    let mac = epoch_key(&s, 3).mac(&prev, b"h", b"p");
    let mut v = SeedKeys::new(&s);
    assert!(!v.verify(2, &prev, b"h", b"p", &mac));
    assert!(v.verify(3, &prev, b"h", b"p", &mac));
}

#[test]
fn wrong_seed_detected_by_fingerprint() {
    let a = seed(1);
    let b = seed(2);
    // Computed once from the current implementation (SEAL_FINGERPRINT_CONTEXT over [1; 32]).
    assert_eq!(hex(&a.fingerprint()), "8821b7ae4e2ff1ef47e9f6d362b2a560");
    assert!(a.fingerprint_matches(&a.fingerprint()));
    assert!(!a.fingerprint_matches(&b.fingerprint()));
}

#[test]
fn seed_hex_round_trip_and_rejects() {
    let hex = "00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100".to_string();
    let s = Seed::from_hex(&hex.to_uppercase().replacen("FFFF", "ffFF", 1)).unwrap();
    assert_eq!(s.to_hex(), hex);
    assert_eq!(s.0[..3], [0x00, 0x11, 0x22]);
    assert_eq!(s.0[15..17], [0xff, 0xff]);
    assert_eq!(s.0[29..], [0x22, 0x11, 0x00]);
    let back = Seed::from_hex(&format!("  {hex}\n")).unwrap();
    assert_eq!(back.0, s.0);
    assert_ne!(Seed::generate().unwrap().0, Seed::generate().unwrap().0);
    assert!(Seed::from_hex(&hex[..63]).is_none());
    assert!(Seed::from_hex(&format!("{hex}00")).is_none());
    assert!(Seed::from_hex(&format!("zz{}", &hex[2..])).is_none());
    assert!(!format!("{s:?}").contains(&hex));
}

#[test]
fn ratchet_never_moves_backwards() {
    let s = seed(4);
    let mut k = epoch_key(&s, 3);
    let at3 = *k.key_bytes();
    k.ratchet_to(1);
    k.ratchet_to(3);
    assert_eq!(k.epoch(), 3);
    assert_eq!(*k.key_bytes(), at3);
    k.ratchet_to(4);
    assert_eq!(k.epoch(), 4);
    assert_ne!(*k.key_bytes(), at3);
    assert_eq!(*k.key_bytes(), *epoch_key(&s, 4).key_bytes());
}

#[test]
fn slot_layout_is_pinned_and_round_trips() {
    let mut st = state(7);
    st.manifest_fp = Some(BaselineFp {
        path_tag: [3; 8],
        fp: [1; 8],
    });
    st.hardware_fp = Some(BaselineFp {
        path_tag: [4; 8],
        fp: [2; 8],
    });
    let slot = encode_slot(&st);
    assert_eq!(slot[0..5], *b"EYSK\x02");
    assert_eq!(slot[5..8], [0; 3]);
    assert_eq!(slot[8..16], 7u64.to_le_bytes());
    assert_eq!(slot[16..20], 900u32.to_le_bytes());
    assert_eq!(slot[20..24], [0; 4]);
    assert_eq!(slot[24..32], 123u64.to_le_bytes());
    assert_eq!(slot[32..40], 4u64.to_le_bytes());
    assert_eq!(slot[40..48], 5u64.to_le_bytes());
    assert_eq!(slot[48..56], 6u64.to_le_bytes());
    assert_eq!(slot[56..88], [9; 32]);
    assert_eq!(slot[88..104], [8; 16]);
    assert_eq!(slot[104..112], [1; 8]);
    assert_eq!(slot[112..120], [3; 8]);
    assert_eq!(slot[120..128], [2; 8]);
    assert_eq!(slot[128..136], [4; 8]);
    assert_eq!(slot[136], 3);
    assert_eq!(slot[137..144], [0; 7]);
    assert_eq!(decode_slot(&slot).unwrap(), st);
    assert_eq!(decode_slot(&encode_slot(&state(1))).unwrap(), state(1));
}

#[test]
fn version_1_slot_decodes_without_baselines() {
    // A slot as the previous release wrote it: 128 bytes, check value over 0..104.
    let st = state(7);
    let mut slot = [0u8; SLOT_LEN];
    slot[0..5].copy_from_slice(b"EYSK\x01");
    slot[8..16].copy_from_slice(&7u64.to_le_bytes());
    slot[16..20].copy_from_slice(&900u32.to_le_bytes());
    slot[24..32].copy_from_slice(&123u64.to_le_bytes());
    slot[32..40].copy_from_slice(&4u64.to_le_bytes());
    slot[40..48].copy_from_slice(&5u64.to_le_bytes());
    slot[48..56].copy_from_slice(&6u64.to_le_bytes());
    slot[56..88].copy_from_slice(&[9; 32]);
    slot[88..104].copy_from_slice(&[8; 16]);
    assert_eq!(decode_slot(&slot), None, "check value still missing");
    let check = check_value(&slot, 104);
    slot[104..120].copy_from_slice(&check);
    assert_eq!(hex(&slot[104..120]), "aa2cb4bff04e97b3b6dc30ca42bbea9f");
    assert_eq!(decode_slot(&slot).unwrap(), st);
}

#[test]
fn check_value_covers_the_baseline_fingerprints() {
    let mut st = state(1);
    st.manifest_fp = Some(baseline("/etc/eyelid/manifest.toml", "0123456789abcdef"));
    st.hardware_fp = Some(baseline("/etc/eyelid/hw.toml", "fedcba9876543210"));
    let slot = encode_slot(&st);
    assert_eq!(decode_slot(&slot).unwrap(), st);
    for at in [104, 112, 120, 128, 136] {
        let mut bad = slot;
        bad[at] ^= 1;
        assert!(decode_slot(&bad).is_none(), "byte {at} is not covered");
    }
}

#[test]
fn baseline_fp_binds_the_path_and_the_notice_text() {
    let fp = baseline("/etc/eyelid/manifest.toml", "0123456789abcdef");
    assert!(fp.is_for("/etc/eyelid/manifest.toml"));
    assert!(!fp.is_for("/etc/eyelid/other.toml"));
    assert_eq!(fp.hex(), "0123456789abcdef");
    assert!(BaselineFp::from_notice("/m", "0123").is_none());
    assert!(BaselineFp::from_notice("/m", "0123456789abcdeg").is_none());
}

#[test]
fn corrupted_slot_picks_the_other() {
    let mut f = file_of(&state(5), &state(4));
    f[40] ^= 1; // inside slot 0 payload
    let (i, st) = select_active(&f).unwrap();
    assert_eq!((i, st.generation), (1, 4));
}

#[test]
fn both_corrupt_is_error() {
    let mut f = file_of(&state(5), &state(4));
    f[40] ^= 1;
    f[SLOT_STRIDE + 40] ^= 1;
    assert_eq!(select_active(&f).unwrap_err(), SealStateError::NoValidSlot);
}

#[test]
fn higher_generation_wins_either_position() {
    let (i, st) = select_active(&file_of(&state(2), &state(3))).unwrap();
    assert_eq!((i, st.generation), (1, 3));
    let (i, st) = select_active(&file_of(&state(9), &state(3))).unwrap();
    assert_eq!((i, st.generation), (0, 9));
}

#[test]
fn all_zero_slot_is_ignored() {
    assert!(decode_slot(&[0u8; SLOT_LEN]).is_none());
    let mut f = vec![0u8; FILE_LEN];
    f[SLOT_STRIDE..SLOT_STRIDE + SLOT_LEN].copy_from_slice(&encode_slot(&state(1)));
    assert_eq!(select_active(&f).unwrap().0, 1);
    assert!(select_active(&[0u8; FILE_LEN]).is_err());
}

#[test]
fn initial_file_holds_k0_in_slot_zero() {
    let s = seed(6);
    let f = initial_file(&s, 900, 42);
    assert_eq!(f.len(), FILE_LEN);
    assert!(f[SLOT_LEN..].iter().all(|b| *b == 0));
    let (i, st) = select_active(&f).unwrap();
    assert_eq!(i, 0);
    assert_eq!(
        (
            st.generation,
            st.epoch,
            st.run,
            st.last_segment,
            st.epoch_start_ns,
            st.epoch_len_s
        ),
        (1, 0, 0, 0, 42, 900)
    );
    assert_eq!(st.fingerprint, s.fingerprint());
    // K_0 of seed(6), computed once from the current implementation (SEAL_KEY_CONTEXT).
    assert_eq!(
        hex(&st.key),
        "73bac9b31662f79be9fd2da6ae95c9788be9cc7c6f36c9c766c3e6d58c6749aa"
    );
    assert_eq!(st.key().epoch(), 0);
}

#[test]
fn epoch_at_edges() {
    let ns = 1_000_000_000u64;
    assert_eq!(epoch_at(100 * ns, 10, 99 * ns), 0);
    assert_eq!(epoch_at(100 * ns, 10, 100 * ns), 0);
    assert_eq!(epoch_at(100 * ns, 10, 110 * ns - 1), 0);
    assert_eq!(epoch_at(100 * ns, 10, 110 * ns), 1);
    assert_eq!(epoch_at(100 * ns, 10, 135 * ns), 3);
    assert_eq!(epoch_at(0, 0, 999 * ns), 0);
    assert_eq!(epoch_at(0, u32::MAX, u64::MAX), 4);
}
