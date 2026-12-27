use super::*;

const SEC: u64 = 1_000_000_000;

fn info(comm: &str, ppid: u32, exe: Option<&str>) -> ProcInfo {
    ProcInfo {
        comm: comm.into(),
        ppid,
        exe: exe.map(Into::into),
        started_ns: None,
    }
}

struct NoProc;
impl ProcLookup for NoProc {
    fn lookup(&self, _: u32) -> Option<ProcInfo> {
        None
    }
}

struct Fixed(Vec<(u32, ProcInfo)>);
impl ProcLookup for Fixed {
    fn lookup(&self, pid: u32) -> Option<ProcInfo> {
        self.0
            .iter()
            .find(|(p, _)| *p == pid)
            .map(|(_, i)| i.clone())
    }
}

fn names(steps: &[Step]) -> Vec<(u32, Option<&str>)> {
    steps.iter().map(|s| (s.pid, s.exe.as_deref())).collect()
}

#[test]
fn an_exited_writer_resolves_from_the_table_until_it_expires() {
    let t = Lineage::new(16);
    t.record_exec(10, info("dhclient", 1, Some("/sbin/dhclient")), SEC);
    t.record_exec(20, info("sh", 10, Some("/bin/sh")), 2 * SEC);
    t.record_exit(20, 3 * SEC);

    let steps = resolve(&t, &NoProc, 20, 4 * SEC);
    // Parent pid 1 ends the walk and is not listed.
    assert_eq!(
        names(&steps),
        [(20, Some("/bin/sh")), (10, Some("/sbin/dhclient"))]
    );
    assert_eq!(steps[0].comm.as_deref(), Some("sh"));

    // 30 s after the exit the entry is gone: unknown.
    let steps = resolve(&t, &NoProc, 20, 3 * SEC + EXITED_KEEP_NS);
    assert_eq!(names(&steps), [(20, None)]);
    assert_eq!(steps[0].comm, None);
}

#[test]
fn the_table_comes_first_then_proc_then_unknown_ends_the_walk() {
    let t = Lineage::new(16);
    t.record_exec(30, info("sh", 25, Some("/bin/sh")), SEC);
    let procs = Fixed(vec![
        (25, info("updater", 24, Some("/usr/bin/updater"))),
        // The table's view of 30 wins over a different one from /proc.
        (30, info("other", 1, Some("/bin/other"))),
    ]);
    let steps = resolve(&t, &procs, 30, SEC);
    assert_eq!(
        names(&steps),
        [
            (30, Some("/bin/sh")),
            (25, Some("/usr/bin/updater")),
            (24, None)
        ]
    );
}

#[test]
fn at_most_eight_ancestors_and_loops_end() {
    let t = Lineage::new(64);
    for pid in 2..=20u32 {
        t.record_exec(pid, info("p", pid + 1, Some("/bin/p")), SEC);
    }
    let steps = resolve(&t, &NoProc, 2, SEC);
    assert_eq!(steps.len(), 1 + MAX_ANCESTORS);
    assert_eq!(steps.last().unwrap().pid, 2 + MAX_ANCESTORS as u32);

    let t = Lineage::new(8);
    t.record_exec(5, info("loop", 5, None), SEC);
    assert_eq!(resolve(&t, &NoProc, 5, SEC).len(), 1 + MAX_ANCESTORS);
}

#[test]
fn a_reused_pid_replaces_the_exited_process() {
    let t = Lineage::new(8);
    t.record_exec(9, info("old", 1, Some("/bin/old")), SEC);
    t.record_exit(9, 2 * SEC);
    t.record_exec(9, info("new", 1, Some("/bin/new")), 3 * SEC);
    assert_eq!(t.get(9, 100 * SEC).unwrap().comm, "new");
}

#[test]
fn the_table_is_bounded_and_drops_the_oldest() {
    let t = Lineage::new(8);
    for pid in 0..100u32 {
        t.record_exec(pid + 100, info("p", 1, None), SEC + u64::from(pid));
        assert!(t.len() <= 8);
    }
    assert!(t.get(199, 2 * SEC).is_some());
    assert!(t.get(100, 2 * SEC).is_none());
}

#[test]
fn stat_parent_survives_odd_comms() {
    assert_eq!(parse_stat_ppid("42 (bash) S 7 42 42 0 -1"), Some(7));
    assert_eq!(parse_stat_ppid("42 (a) b (c)) S 9 1 1"), Some(9));
    assert_eq!(parse_stat_ppid("garbage"), None);
}

#[test]
fn procfs_reads_parent_and_name() {
    let root = std::env::temp_dir().join(format!("eyelid-lineage-proc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("77")).unwrap();
    std::fs::write(root.join("77/stat"), "77 (my sh) S 12 77 77 0\n").unwrap();
    std::fs::write(root.join("77/comm"), "my sh\n").unwrap();
    std::os::unix::fs::symlink("/bin/sh", root.join("77/exe")).unwrap();
    let fs = ProcFs::with_root(root.clone(), None);
    assert_eq!(fs.lookup(77), Some(info("my sh", 12, Some("/bin/sh"))));
    assert_eq!(fs.lookup(78), None);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_reused_pid_resolves_from_proc_not_from_the_exited_process() {
    let t = Lineage::new(16);
    t.record_exec(9, info("old", 1, Some("/bin/old")), SEC);
    t.record_exit(9, 5 * SEC);
    let mut now = info("forked", 1, Some("/bin/forked"));
    // Started after the old process exited: a new process under the same pid.
    now.started_ns = Some(6 * SEC);
    let steps = resolve(&t, &Fixed(vec![(9, now.clone())]), 9, 7 * SEC);
    assert_eq!(names(&steps), [(9, Some("/bin/forked"))]);
    // Started before the exit (the table's process): the table stays.
    now.started_ns = Some(4 * SEC);
    let steps = resolve(&t, &Fixed(vec![(9, now.clone())]), 9, 7 * SEC);
    assert_eq!(names(&steps), [(9, Some("/bin/old"))]);
    // Unknown start: the table stays.
    now.started_ns = None;
    let steps = resolve(&t, &Fixed(vec![(9, now)]), 9, 7 * SEC);
    assert_eq!(names(&steps), [(9, Some("/bin/old"))]);
}

#[test]
fn an_unknown_end_is_completed_once_its_exec_is_recorded() {
    let t = Lineage::new(16);
    t.record_exec(40, info("tmux", 1, Some("/usr/bin/tmux")), SEC);
    let mut steps = resolve(&t, &NoProc, 50, SEC);
    assert_eq!(names(&steps), [(50, None)]);
    assert!(has_unknown(&steps));
    // Nothing new: unchanged.
    complete(&t, &mut steps, SEC);
    assert_eq!(names(&steps), [(50, None)]);
    // The exec record of the writer (a child of 40) arrives late.
    t.record_exec(50, info("sh", 40, Some("/bin/sh")), SEC);
    complete(&t, &mut steps, SEC);
    assert_eq!(
        names(&steps),
        [(50, Some("/bin/sh")), (40, Some("/usr/bin/tmux"))]
    );
    assert!(!has_unknown(&steps));
}

#[test]
fn eviction_leaves_headroom_instead_of_sweeping_on_every_exec() {
    let t = Lineage::new(64);
    for pid in 0..64u32 {
        t.record_exec(pid + 100, info("p", 1, None), SEC + u64::from(pid));
    }
    // Full of live entries: one more drops the oldest quarter, not just one entry.
    t.record_exec(500, info("p", 1, None), 2 * SEC);
    assert!(t.len() <= 64 / 8 * 7, "{}", t.len());
    assert!(t.get(500, 2 * SEC).is_some());
    assert!(t.get(163, 2 * SEC).is_some());
}

#[test]
fn stat_start_time_is_boot_plus_ticks() {
    let stat = "5 (a b) S 1 5 5 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 250 0 0";
    assert_eq!(
        parse_stat_start(stat, 1000, 100),
        Some(1000 * SEC + 2 * SEC + SEC / 2)
    );
    assert_eq!(parse_stat_start("5 (a) S 1", 1000, 100), None);
}
