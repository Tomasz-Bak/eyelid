use super::*;
use crate::body::{Boot, Heartbeat, PrevSegment, SegmentEnd, SegmentStart, Shutdown};
use crate::encoder::FrameEncoder;
use crate::seal::{epoch_key, SealKey};
use eyelid_common::{DnsAction, DnsEvent, ProcessEvent, ProcessExitEvent, TelemetryRecord};

const SEC: u64 = 1_000_000_000;
const EPOCH_LEN_S: u32 = 1000;

fn seed(n: u8) -> Seed {
    Seed::from_hex(&format!("{n:02x}").repeat(32)).unwrap()
}

fn seg_start(ts: u64, segment: u64, prev: Option<PrevSegment>) -> Body {
    Body::SegmentStart(SegmentStart {
        timestamp_ns: ts,
        segment,
        prev,
        prev_unreadable: false,
    })
}

fn boot(ts: u64, seal: Option<SealInfo>) -> Body {
    Body::Boot(Boot {
        timestamp_ns: ts,
        daemon_pid: 7,
        version: "t".to_string(),
        bpf: true,
        observe: false,
        taps_loaded: false,
        boot_id: None,
        boot_time_ns: None,
        seal,
    })
}

fn info(seed: &Seed) -> SealInfo {
    SealInfo {
        run: 1,
        prev_segment: 0,
        epoch_len_s: EPOCH_LEN_S,
        epoch_start_ns: 0,
        fingerprint: seed.fingerprint(),
    }
}

fn exit(pid: u32, ts: u64) -> Body {
    Body::Record(TelemetryRecord::ProcessExit(ProcessExitEvent {
        pid,
        exit_code: 3,
        duration_ms: None,
        timestamp_ns: ts,
    }))
}

fn snapshot_exec(ts: u64) -> Body {
    Body::Record(TelemetryRecord::ProcessExec(ProcessEvent {
        pid: 5,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: "x".to_string(),
        filename: "/bin/x".to_string(),
        exe_hash: None,
        exe_path: None,
        snapshot: true,
        unlinked: false,
        exe_name: String::new(),
        timestamp_ns: ts,
    }))
}

fn dns(ts: u64) -> Body {
    Body::Record(TelemetryRecord::DnsQuery(DnsEvent {
        client_addr: "10.0.0.2:5353".parse().unwrap(),
        server_addr: "10.0.0.1:53".parse().unwrap(),
        client_pid: None,
        client_comm: None,
        domain: "example.com".to_string(),
        qtype: 1,
        action: DnsAction::Observed,
        rcode: None,
        latency_us: 0,
        timestamp_ns: ts,
        answers: Vec::new(),
        truncated: false,
        unsolicited: false,
        late: false,
    }))
}

fn beat(n: u64, ts: u64) -> Body {
    Body::Heartbeat(Heartbeat {
        timestamp_ns: ts,
        beat: n,
    })
}

/// Frames as separate byte vectors.
fn encode_all(enc: &mut FrameEncoder, bodies: &[Body]) -> Vec<Vec<u8>> {
    bodies.iter().map(|b| enc.encode(b).to_vec()).collect()
}

/// SegmentStart, Boot, 46 records with a heartbeat every 10th, closing heartbeat: 50 frames.
fn run50() -> Vec<Vec<u8>> {
    let mut bodies = vec![seg_start(SEC, 0, None), boot(SEC + 1, None)];
    for i in 0..47u64 {
        let ts = SEC + 10 + i;
        if i % 10 == 9 {
            bodies.push(beat(i, ts));
        } else {
            bodies.push(exit(1000 + i as u32, ts));
        }
    }
    bodies.push(beat(99, SEC + 100));
    assert_eq!(bodies.len(), 50);
    encode_all(&mut FrameEncoder::new(None), &bodies)
}

fn decode_all(buf: &[u8]) -> (Vec<Frame>, Vec<Anomaly>) {
    decode_with(StreamDecoder::new(), buf)
}

fn decode_with(mut dec: StreamDecoder, buf: &[u8]) -> (Vec<Frame>, Vec<Anomaly>) {
    drain(&mut dec, buf)
}

fn drain(dec: &mut StreamDecoder, buf: &[u8]) -> (Vec<Frame>, Vec<Anomaly>) {
    let (mut frames, mut anomalies) = (Vec::new(), Vec::new());
    let mut at = 0;
    loop {
        match dec.next(&buf[at..], true) {
            Step::NeedMore => break,
            Step::Frame { frame, consumed } => {
                frames.push(frame);
                at += consumed;
            }
            Step::Anomaly { anomaly, consumed } => {
                anomalies.push(anomaly);
                at += consumed;
            }
        }
    }
    (frames, anomalies)
}

fn names(a: &[Anomaly]) -> Vec<&'static str> {
    a.iter().map(Anomaly::name).collect()
}

fn offsets(fr: &[Vec<u8>]) -> Vec<u64> {
    let mut v = Vec::new();
    let mut at = 0;
    for f in fr {
        v.push(at);
        at += f.len() as u64;
    }
    v
}

#[test]
fn clean_run_decodes_without_anomalies() {
    let fr = run50();
    let (frames, anomalies) = decode_all(&fr.concat());
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert_eq!(frames.len(), 50);
    for (i, f) in frames.iter().enumerate() {
        assert_eq!(f.seq, i as u64);
    }
    assert_eq!(frames[0].offset, 0);
    assert_eq!(frames[1].offset, fr[0].len() as u64);
    // Unsealed heartbeats say so; other kinds have no seal.
    assert_eq!(frames[0].seal, SealCheck::NotApplicable);
    // Four heartbeats in the loop (i = 9, 19, 29, 39) plus the closing one.
    assert_eq!(seals(&frames), vec![SealCheck::Unsealed; 5]);
}

#[test]
fn payload_flip_is_one_chain_break_at_that_offset() {
    let fr = run50();
    let offs = offsets(&fr);
    let mut buf = fr.concat();
    // The pid of frame 20 (a record).
    let at = offs[20] as usize + HEADER_LEN + 1;
    buf[at] ^= 0x40;
    let (frames, anomalies) = decode_all(&buf);
    assert_eq!(frames.len(), 50);
    assert_eq!(
        anomalies,
        vec![Anomaly::ChainBreak {
            offset: offs[20],
            seq: 20
        }]
    );
}

#[test]
fn deleted_frame_is_chain_break_and_seq_gap() {
    let fr = run50();
    let offs = offsets(&fr);
    let mut parts = fr.clone();
    parts.remove(20);
    let (frames, anomalies) = decode_all(&parts.concat());
    assert_eq!(frames.len(), 49);
    let mut n = names(&anomalies);
    n.sort_unstable();
    assert_eq!(n, vec!["chain-break", "seq-gap"]);
    assert!(anomalies.iter().all(|a| a.offset() == offs[20]));
    assert!(anomalies.contains(&Anomaly::SeqGap {
        offset: offs[20],
        expected: 20,
        got: 21
    }));
}

#[test]
fn swapped_frames_break_at_both() {
    let fr = run50();
    let offs = offsets(&fr);
    let mut parts = fr.clone();
    parts.swap(20, 21);
    let (frames, anomalies) = decode_all(&parts.concat());
    assert_eq!(frames.len(), 50);
    // Frame 22 was chained after the old frame 21, so it breaks too; the first two are
    // the swapped frames themselves.
    assert_eq!(
        anomalies,
        [
            Anomaly::ChainBreak {
                offset: offs[20],
                seq: 21
            },
            Anomaly::SeqGap {
                offset: offs[20],
                expected: 20,
                got: 21
            },
            Anomaly::ChainBreak {
                offset: offs[21],
                seq: 20
            },
            Anomaly::SeqGap {
                offset: offs[21],
                expected: 22,
                got: 20
            },
            Anomaly::ChainBreak {
                offset: offs[22],
                seq: 22
            },
            Anomaly::SeqGap {
                offset: offs[22],
                expected: 21,
                got: 22
            },
        ]
    );
}

#[test]
fn inserted_frame_is_chain_break_and_seq_gap() {
    let fr = run50();
    let mut parts = fr.clone();
    parts.insert(21, fr[10].clone());
    let (frames, anomalies) = decode_all(&parts.concat());
    assert_eq!(frames.len(), 51);
    let offs = offsets(&parts);
    // The foreign frame (seq 10) breaks and gaps, and the real frame 21 after it does too;
    // verification then resumes.
    assert_eq!(
        anomalies,
        [
            Anomaly::ChainBreak {
                offset: offs[21],
                seq: 10
            },
            Anomaly::SeqGap {
                offset: offs[21],
                expected: 21,
                got: 10
            },
            Anomaly::ChainBreak {
                offset: offs[22],
                seq: 21
            },
            Anomaly::SeqGap {
                offset: offs[22],
                expected: 11,
                got: 21
            },
        ]
    );
}

#[test]
fn garbage_between_frames_is_corrupt_with_exact_skip() {
    let fr = run50();
    let offs = offsets(&fr);
    let garbage = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
    let mut buf = Vec::new();
    for (i, f) in fr.iter().enumerate() {
        if i == 20 {
            buf.extend_from_slice(&garbage);
        }
        buf.extend_from_slice(f);
    }
    let (frames, anomalies) = decode_all(&buf);
    assert_eq!(frames.len(), 50);
    assert_eq!(
        anomalies,
        vec![Anomaly::Corrupt {
            offset: offs[20],
            skipped: garbage.len() as u64,
            reason: "bad magic".to_string()
        }]
    );
    assert_eq!(frames[20].offset, offs[20] + garbage.len() as u64);
    assert_eq!(frames[20].seq, 20);
}

#[test]
fn cut_tail_is_truncated_tail() {
    let fr = run50();
    let buf = fr.concat();
    let cut = buf.len() - 10;
    let (frames, anomalies) = decode_all(&buf[..cut]);
    assert_eq!(frames.len(), 49);
    let last_off = *offsets(&fr).last().unwrap();
    assert_eq!(
        anomalies,
        vec![Anomaly::TruncatedTail {
            offset: last_off,
            have: cut as u64 - last_off
        }]
    );
    // In follow mode a partial frame just waits.
    let mut dec = StreamDecoder::new();
    let tail_start = last_off as usize;
    let mut at = 0;
    loop {
        match dec.next(&buf[at..cut], false) {
            Step::Frame { consumed, .. } => at += consumed,
            Step::NeedMore => break,
            Step::Anomaly { anomaly, .. } => panic!("{anomaly}"),
        }
    }
    assert_eq!(at, tail_start);
}

#[test]
fn unanchored_start_lands_on_a_real_boundary_at_every_offset() {
    // pid 0x00011DE7 puts E7 1D 01 00 (magic, version, kind 0) into the payload.
    let mut enc = FrameEncoder::new(None);
    let bodies = [
        seg_start(SEC, 0, None),
        exit(0x0001_1DE7, SEC + 1),
        exit(0x0001_1DE7, SEC + 2),
    ];
    let fr = encode_all(&mut enc, &bodies);
    let buf = fr.concat();
    assert!(buf.windows(4).any(|w| w == [0xE7, 0x1D, 0x01, 0x00]));
    let bounds = offsets(&fr);
    for start in 0..=buf.len() {
        let (frames, _) = decode_with(StreamDecoder::new_unanchored(), &buf[start..]);
        if let Some(first) = frames.first() {
            let abs = start as u64 + first.offset;
            assert!(bounds.contains(&abs), "start {start}: first frame at {abs}");
        }
        if start <= bounds[2] as usize {
            assert!(!frames.is_empty(), "start {start}: found nothing");
        }
    }
}

// ---- seals ----

/// A sealed run with heartbeats at the given (epoch, ts) pairs; returns the frames.
fn sealed_run(seed: &Seed, beats: &[(u64, u64)]) -> Vec<Vec<u8>> {
    let mut enc = FrameEncoder::new(Some(SealKey::from_seed(seed)));
    let head = [seg_start(SEC, 0, None), boot(SEC + 1, Some(info(seed)))];
    let mut out = encode_all(&mut enc, &head);
    for (i, &(epoch, ts)) in beats.iter().enumerate() {
        enc.ratchet_to(epoch);
        out.push(enc.encode(&exit(1, ts)).to_vec());
        out.push(enc.encode(&beat(i as u64 + 1, ts + 1)).to_vec());
    }
    out
}

fn seals(frames: &[Frame]) -> Vec<SealCheck> {
    frames
        .iter()
        .map(|f| f.seal)
        .filter(|s| *s != SealCheck::NotApplicable)
        .collect()
}

#[test]
fn seeded_decoder_validates_across_ratchet() {
    let s = seed(1);
    let beats: Vec<(u64, u64)> = (0..=5).map(|e| (e, e * EPOCH_LEN_S as u64 * SEC)).collect();
    let buf = sealed_run(&s, &beats).concat();
    let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    let want: Vec<SealCheck> = (0..=5).map(|epoch| SealCheck::Valid { epoch }).collect();
    assert_eq!(seals(&frames), want);

    // Without a seed the same seals are merely unchecked.
    let (frames, _) = decode_all(&buf);
    let want: Vec<SealCheck> = (0..=5)
        .map(|epoch| SealCheck::Unchecked { epoch })
        .collect();
    assert_eq!(seals(&frames), want);
}

#[test]
fn flipped_mac_byte_is_invalid() {
    let s = seed(1);
    let fr = sealed_run(&s, &[(0, SEC), (1, 1001 * SEC)]);
    let mut parts = fr.clone();
    let last = parts.len() - 1;
    // Last 16 bytes are the link; the MAC ends right before.
    let at = parts[last].len() - LINK_LEN - 3;
    parts[last][at] ^= 1;
    let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &parts.concat());
    assert_eq!(names(&anomalies), vec!["chain-break"]);
    assert_eq!(
        seals(&frames),
        vec![
            SealCheck::Valid { epoch: 0 },
            SealCheck::Invalid { epoch: 1 }
        ]
    );
}

#[test]
fn relinked_chain_after_edit_keeps_original_mac_invalid() {
    let s = seed(1);
    let fr = sealed_run(&s, &[(0, SEC), (0, 2 * SEC)]);
    // Edit the first record's pid, then recompute every link but keep each MAC.
    let mut parts = fr.clone();
    parts[2][HEADER_LEN + 1] ^= 0x40;
    let mut state = ChainState::ZERO;
    for part in parts.iter_mut() {
        let n = part.len();
        state = state.next(&part[..HEADER_LEN], &part[HEADER_LEN..n - LINK_LEN]);
        part[n - LINK_LEN..].copy_from_slice(&state.0);
    }
    let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &parts.concat());
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert_eq!(
        seals(&frames),
        vec![
            SealCheck::Invalid { epoch: 0 },
            SealCheck::Invalid { epoch: 0 }
        ]
    );
}

#[test]
fn mac_under_next_epoch_key_labelled_old_epoch_is_invalid() {
    let s = seed(1);
    // Seal with K_1 but write epoch 0 into the trailer.
    let mut enc = FrameEncoder::new(Some(epoch_key(&s, 1)));
    let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
    buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
    let mut hb = enc.encode(&beat(1, SEC + 2)).to_vec();
    let epoch_at_off = hb.len() - LINK_LEN - SEAL_MAC_LEN - 8;
    hb[epoch_at_off..epoch_at_off + 8].copy_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&hb);
    let (frames, _) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
    assert_eq!(seals(&frames), vec![SealCheck::Invalid { epoch: 0 }]);
}

#[test]
fn seal_far_past_frames_epoch_is_late() {
    let s = seed(1);
    // A record in epoch 0 sits unsealed until a heartbeat in epoch 3, sealed with epoch 3.
    let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&s)));
    let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
    buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
    buf.extend_from_slice(enc.encode(&exit(1, SEC + 2)));
    enc.ratchet_to(3);
    buf.extend_from_slice(enc.encode(&beat(1, 3 * EPOCH_LEN_S as u64 * SEC + 5)));
    let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
    assert!(anomalies.is_empty());
    assert_eq!(
        seals(&frames),
        vec![SealCheck::Late {
            epoch: 3,
            frames_epoch: 0
        }]
    );

    // One past the frames' epoch is the tolerated boundary crossing.
    let fr = sealed_run(&s, &[(1, SEC)]);
    let (frames, _) = decode_with(StreamDecoder::new().with_seed(&s), &fr.concat());
    assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 1 }]);
}

#[test]
fn seal_epoch_far_past_its_own_timestamp_is_invalid_without_deriving() {
    let s = seed(1);
    let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&s)));
    let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
    buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
    // Epoch 3 on a frame stamped in epoch 0: more than two ahead of the clock.
    enc.ratchet_to(3);
    buf.extend_from_slice(enc.encode(&beat(1, SEC + 3)));
    let mut dec = StreamDecoder::new().with_seed(&s);
    let (frames, _) = drain(&mut dec, &buf);
    assert_eq!(seals(&frames), vec![SealCheck::Invalid { epoch: 3 }]);
    assert_eq!(dec.seeds.as_ref().unwrap().derived, 0);
}

#[test]
fn suspend_like_epoch_jump_between_seals_is_valid() {
    let s = seed(1);
    let fr = sealed_run(&s, &[(0, SEC), (10, 10 * EPOCH_LEN_S as u64 * SEC)]);
    let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &fr.concat());
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert_eq!(
        seals(&frames),
        vec![
            SealCheck::Valid { epoch: 0 },
            SealCheck::Valid { epoch: 10 }
        ]
    );
}

#[test]
fn epoch_going_backwards_in_a_run_is_invalid_across_files() {
    let s = seed(1);
    let ts = 2 * EPOCH_LEN_S as u64 * SEC + 1;
    let mut enc = FrameEncoder::new(Some(epoch_key(&s, 2)));
    let mut first = enc.encode(&seg_start(SEC, 0, None)).to_vec();
    first.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
    first.extend_from_slice(enc.encode(&beat(1, ts)));
    let (link, seq) = enc.state();
    let prev = PrevSegment {
        segment: 0,
        link,
        seq,
        truncated: false,
    };
    // The second file is sealed by an older key (epoch 1) than the first file's seal.
    let mut enc2 = FrameEncoder::new(Some(epoch_key(&s, 1)));
    let mut second = enc2.encode(&seg_start(ts + 1, 1, Some(prev))).to_vec();
    second.extend_from_slice(enc2.encode(&beat(2, ts + 2)));

    let mut dec = StreamDecoder::new().with_seed(&s);
    let (frames, _) = drain(&mut dec, &first);
    assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 2 }]);
    let (frames, _) = decode_with(dec.next_file(), &second);
    assert_eq!(seals(&frames), vec![SealCheck::Invalid { epoch: 1 }]);
    // A decoder that forgot the run would accept it.
    let (frames, _) = decode_with(
        StreamDecoder::new()
            .with_seed(&s)
            .with_run_seal_info(Some(info(&s))),
        &second,
    );
    assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 1 }]);
}

#[test]
fn backdated_frame_is_flagged_but_snapshot_exec_is_not() {
    let s = seed(1);
    let t = 5 * EPOCH_LEN_S as u64 * SEC;
    let mut enc = FrameEncoder::new(Some(epoch_key(&s, 5)));
    let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
    buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
    buf.extend_from_slice(enc.encode(&beat(1, t)));
    // A snapshot exec carries the process start time, however old.
    buf.extend_from_slice(enc.encode(&snapshot_exec(SEC)));
    let old_at = buf.len() as u64;
    buf.extend_from_slice(enc.encode(&exit(9, 2 * SEC)));
    // 59 s before the seal is within the slack.
    buf.extend_from_slice(enc.encode(&exit(9, t - 59 * SEC)));
    buf.extend_from_slice(enc.encode(&beat(2, t + 10 * SEC)));
    let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
    assert_eq!(
        anomalies,
        vec![Anomaly::Backdated {
            offset: old_at,
            ts: 2 * SEC,
            floor: t - 60 * SEC
        }]
    );
    // The old record is floored at the previous seal: no Late, no Invalid.
    assert_eq!(
        seals(&frames),
        vec![SealCheck::Valid { epoch: 5 }, SealCheck::Valid { epoch: 5 }]
    );
}

#[test]
fn snapshot_exec_after_a_live_record_is_backdated() {
    let s = seed(1);
    let t = 5 * EPOCH_LEN_S as u64 * SEC;
    let mut enc = FrameEncoder::new(Some(epoch_key(&s, 5)));
    let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
    buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
    buf.extend_from_slice(enc.encode(&beat(1, t)));
    buf.extend_from_slice(enc.encode(&exit(9, t + 1)));
    let fake_at = buf.len() as u64;
    buf.extend_from_slice(enc.encode(&snapshot_exec(SEC)));
    buf.extend_from_slice(enc.encode(&beat(2, t + 10 * SEC)));
    let (_, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
    assert_eq!(
        anomalies,
        vec![Anomaly::Backdated {
            offset: fake_at,
            ts: SEC,
            floor: t - 60 * SEC
        }]
    );
}

#[test]
fn backlog_older_than_boot_is_neither_late_nor_backdated() {
    let s = seed(1);
    let boot_ts = 3 * EPOCH_LEN_S as u64 * SEC;
    let mut enc = FrameEncoder::new(Some(epoch_key(&s, 3)));
    let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
    buf.extend_from_slice(enc.encode(&boot(boot_ts, Some(info(&s)))));
    // Records the tap kept while the daemon was down: epoch 0 timestamps.
    buf.extend_from_slice(enc.encode(&exit(8, SEC + 2)));
    buf.extend_from_slice(enc.encode(&beat(1, boot_ts + 5)));
    // More backlog after the first seal.
    buf.extend_from_slice(enc.encode(&exit(9, SEC + 3)));
    buf.extend_from_slice(enc.encode(&beat(2, boot_ts + 10)));
    let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert_eq!(
        seals(&frames),
        vec![SealCheck::Valid { epoch: 3 }, SealCheck::Valid { epoch: 3 }]
    );
}

#[test]
fn pre_boot_frame_after_the_first_live_record_is_backdated() {
    let s = seed(1);
    let boot_ts = 3 * EPOCH_LEN_S as u64 * SEC;
    let mut enc = FrameEncoder::new(Some(epoch_key(&s, 3)));
    let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
    buf.extend_from_slice(enc.encode(&boot(boot_ts, Some(info(&s)))));
    // The first live tap record closes the backlog window.
    buf.extend_from_slice(enc.encode(&exit(8, boot_ts + 1)));
    let forged_at = buf.len() as u64;
    buf.extend_from_slice(enc.encode(&exit(9, SEC + 3)));
    buf.extend_from_slice(enc.encode(&beat(1, boot_ts + 5)));
    let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
    assert_eq!(
        anomalies,
        vec![Anomaly::Backdated {
            offset: forged_at,
            ts: SEC + 3,
            floor: boot_ts - 60 * SEC
        }]
    );
    assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 3 }]);
}

#[test]
fn dns_query_in_the_backlog_does_not_close_the_window() {
    let s = seed(1);
    let boot_ts = 3 * EPOCH_LEN_S as u64 * SEC;
    let mut enc = FrameEncoder::new(Some(epoch_key(&s, 3)));
    let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
    buf.extend_from_slice(enc.encode(&boot(boot_ts, Some(info(&s)))));
    buf.extend_from_slice(enc.encode(&exit(8, SEC + 2)));
    // The DNS observer runs concurrently with the drain, and notices are markers.
    buf.extend_from_slice(enc.encode(&dns(boot_ts + 1)));
    buf.extend_from_slice(enc.encode(&exit(9, SEC + 3)));
    buf.extend_from_slice(enc.encode(&beat(1, boot_ts + 5)));
    let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 3 }]);
}

#[test]
fn alternating_forged_epochs_derive_each_range_once() {
    let s = seed(1);
    let e = 10u64;
    let t = e * EPOCH_LEN_S as u64 * SEC;
    let mut enc = FrameEncoder::new(Some(epoch_key(&s, e)));
    let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
    buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
    // Epoch E with a bad MAC, then epoch 0, then a genuine epoch E again.
    let mut hb1 = enc.encode(&beat(1, t + 1)).to_vec();
    let mac_at = hb1.len() - LINK_LEN - 3;
    hb1[mac_at] ^= 1;
    buf.extend_from_slice(&hb1);
    let mut hb2 = enc.encode(&beat(2, t + 2)).to_vec();
    let epoch_off = hb2.len() - LINK_LEN - SEAL_MAC_LEN - 8;
    hb2[epoch_off..epoch_off + 8].copy_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&hb2);
    buf.extend_from_slice(enc.encode(&beat(3, t + 3)));
    let mut dec = StreamDecoder::new().with_seed(&s);
    let (frames, _) = drain(&mut dec, &buf);
    assert_eq!(
        seals(&frames),
        vec![
            SealCheck::Invalid { epoch: e },
            SealCheck::Invalid { epoch: 0 },
            SealCheck::Valid { epoch: e }
        ]
    );
    assert_eq!(dec.seeds.as_ref().unwrap().derived, e);
}

#[test]
fn key_cache_handed_to_a_new_decoder_keeps_its_derivations() {
    let s = seed(1);
    let l = EPOCH_LEN_S as u64 * SEC;
    let run_at = |epoch: u64| {
        let mut enc = FrameEncoder::new(Some(epoch_key(&s, epoch)));
        let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
        buf.extend_from_slice(enc.encode(&beat(1, epoch * l + 5)));
        buf
    };
    let mut first = StreamDecoder::new().with_seed(&s);
    let (frames, _) = drain(&mut first, &run_at(10));
    assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 10 }]);
    let keys = first.take_seed_keys().unwrap();
    assert_eq!(keys.derived, 10);
    assert!(first.seeds.is_none() && first.seed_fp.is_none());
    // A later file of the same seed resumes from the verified key, not from `K_0`.
    let mut second = StreamDecoder::new().with_seed_keys(keys);
    let (frames, _) = drain(&mut second, &run_at(12));
    assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 12 }]);
    assert_eq!(second.seeds.as_ref().unwrap().derived, 12);
}

#[test]
fn epoch_beyond_the_verifiers_clock_is_invalid_without_deriving() {
    let s = seed(1);
    let l = EPOCH_LEN_S as u64 * SEC;
    let at_epoch = |epoch: u64| {
        let mut enc = FrameEncoder::new(Some(epoch_key(&s, epoch)));
        let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
        buf.extend_from_slice(enc.encode(&beat(1, epoch * l + 5)));
        buf
    };
    // The verifier's clock is in epoch 5: 7 is the furthest it will follow.
    let mut dec = StreamDecoder::new().with_seed(&s).with_now(5 * l);
    let (frames, _) = drain(&mut dec, &at_epoch(8));
    assert_eq!(seals(&frames), vec![SealCheck::Invalid { epoch: 8 }]);
    assert_eq!(dec.seeds.as_ref().unwrap().derived, 0);
    let (frames, _) = decode_with(
        StreamDecoder::new().with_seed(&s).with_now(5 * l),
        &at_epoch(7),
    );
    assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 7 }]);
}

#[test]
fn snapshot_exec_alone_after_a_seal_is_neither_backdated_nor_late() {
    let s = seed(1);
    let t = 5 * EPOCH_LEN_S as u64 * SEC;
    let mut enc = FrameEncoder::new(Some(epoch_key(&s, 5)));
    let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
    buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
    buf.extend_from_slice(enc.encode(&beat(1, t)));
    buf.extend_from_slice(enc.encode(&snapshot_exec(SEC)));
    buf.extend_from_slice(enc.encode(&beat(2, t + 5)));
    let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert_eq!(
        seals(&frames),
        vec![SealCheck::Valid { epoch: 5 }, SealCheck::Valid { epoch: 5 }]
    );
}

#[test]
fn file_not_starting_with_segment_start_is_reported() {
    let fr = run50();
    // Drop the SegmentStart: the Boot is now the first frame.
    let (frames, anomalies) = decode_all(&fr[1..].concat());
    assert_eq!(anomalies, [Anomaly::MissingSegmentStart { offset: 0 }]);
    // Decoding went on past it: every remaining frame came out.
    assert_eq!(frames.len(), 49);
    assert_eq!(frames.last().unwrap().seq, 49);
    // The next_file decoder reports likewise.
    let (_, anomalies) = decode_with(StreamDecoder::new().next_file(), &fr[1..].concat());
    assert_eq!(anomalies, [Anomaly::MissingSegmentStart { offset: 0 }]);
}

#[test]
fn wrong_seed_is_unchecked_never_invalid() {
    let s = seed(1);
    let buf = sealed_run(&s, &[(0, SEC), (2, 2000 * SEC)]).concat();
    let other = seed(2);
    let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&other), &buf);
    assert!(anomalies.is_empty());
    assert_eq!(
        seals(&frames),
        vec![
            SealCheck::Unchecked { epoch: 0 },
            SealCheck::Unchecked { epoch: 2 }
        ]
    );
}

#[test]
fn run_seal_info_carries_into_next_file() {
    let s = seed(1);
    let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&s)));
    let mut first = enc.encode(&seg_start(SEC, 0, None)).to_vec();
    first.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
    first.extend_from_slice(enc.encode(&Body::SegmentEnd(SegmentEnd {
        timestamp_ns: SEC + 2,
        next_segment: 1,
    })));
    let (link, seq) = enc.state();
    let mut dec = StreamDecoder::new().with_seed(&s);
    let mut at = 0;
    while let Step::Frame { consumed, .. } | Step::Anomaly { consumed, .. } =
        dec.next(&first[at..], true)
    {
        at += consumed;
    }
    let carried = dec.run_seal_info().cloned();
    assert_eq!(carried, Some(info(&s)));

    let prev = PrevSegment {
        segment: 0,
        link,
        seq,
        truncated: false,
    };
    // A record in epoch 0 stays unsealed until a Shutdown in epoch 3: that seal is Late only
    // when the run's seal info (epoch geometry) was carried over from the first file.
    let mut second = enc.encode(&seg_start(SEC + 3, 1, Some(prev))).to_vec();
    second.extend_from_slice(enc.encode(&exit(9, SEC + 3)));
    enc.ratchet_to(3);
    second.extend_from_slice(enc.encode(&Body::Shutdown(Shutdown {
        timestamp_ns: 3 * EPOCH_LEN_S as u64 * SEC + 5,
        boot_id: None,
    })));
    let dec = StreamDecoder::new()
        .with_seed(&s)
        .with_run_seal_info(carried);
    let (frames, anomalies) = decode_with(dec, &second);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert_eq!(
        seals(&frames),
        vec![SealCheck::Late {
            epoch: 3,
            frames_epoch: 0
        }]
    );
    let dec = StreamDecoder::new().with_seed(&s).with_run_seal_info(None);
    let (frames, anomalies) = decode_with(dec, &second);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 3 }]);
}

#[test]
fn segment_start_not_at_file_offset_zero_is_bad_seq() {
    let fr = run50();
    let mut parts = vec![fr[0].clone(), fr[1].clone()];
    // A second SegmentStart (same bytes as the first: its own link is checked too).
    parts.push(fr[0].clone());
    let (_, anomalies) = decode_all(&parts.concat());
    assert_eq!(
        anomalies,
        [Anomaly::BadSeq {
            offset: (fr[0].len() + fr[1].len()) as u64,
            seq: 0,
            kind: FrameKind::SegmentStart
        }]
    );
}

#[test]
fn bad_link_and_undecodable_payload_is_corrupt_and_resyncs() {
    let fr = run50();
    let offs = offsets(&fr);
    let mut buf = fr.concat();
    // Frame 20 is a record: break the payload tag (flags/tag area) and its link.
    let o = offs[20] as usize;
    let n = fr[20].len();
    for b in &mut buf[o + HEADER_LEN..o + n] {
        *b = 0xFF;
    }
    let (frames, anomalies) = decode_all(&buf);
    assert_eq!(
        anomalies,
        [
            Anomaly::Corrupt {
                offset: offs[20],
                skipped: fr[20].len() as u64,
                reason: "undefined flag bit set".into()
            },
            Anomaly::SeqGap {
                offset: offs[21],
                expected: 20,
                got: 21
            },
        ]
    );
    // The decoder recovers at the next frame.
    assert_eq!(frames.len(), 49);
    assert_eq!(frames[20].seq, 21);
    assert_eq!(frames.last().unwrap().seq, 49);
}
