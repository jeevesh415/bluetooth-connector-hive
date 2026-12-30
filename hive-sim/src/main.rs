use std::path::PathBuf;

use hive_sim::{
    evaluate_suite, export_shard_jsonl, HeuristicV1, HeuristicV2, HiveSchedulerPolicy,
    OracleTeacher, PolicyMetrics, ScenarioKind, StaticWifiFirst,
};

fn print_row(m: &PolicyMetrics) {
    println!(
        "| {:<18} | {:<16} | {:>7.2} Mbps | {:>6.2}% | {:>7.1} ms | {:>6.2}% | {:>6.2}% | {:>6} |",
        m.suite,
        m.policy,
        m.mean_goodput_mbps,
        m.ctrl_success_pct,
        m.p95_ctrl_latency_ms,
        m.blackhole_stall_pct,
        m.thermal_violation_pct,
        m.shield_interventions
    );
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut export_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--export-dir" {
            let Some(val) = args.get(i + 1) else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "missing value for --export-dir",
                ));
            };
            export_dir = Some(PathBuf::from(val));
            i += 2;
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unknown argument: {}", args[i]),
            ));
        }
    }

    let suites = [
        ("id_val", ScenarioKind::Mixed, 50usize, 120usize, 100_000u64),
        ("ood_blackhole", ScenarioKind::OodBlackhole, 30, 120, 200_000),
        ("ood_telemetry_drop", ScenarioKind::OodTelemetryDrop, 30, 120, 300_000),
        ("ood_thermal_storm", ScenarioKind::OodThermalStorm, 30, 120, 400_000),
        ("adv_handover_flap", ScenarioKind::AdvHandoverFlap, 30, 120, 500_000),
        ("adv_false_rssi", ScenarioKind::AdvFalseOptimisticRssi, 30, 120, 600_000),
        ("adv_clock_jump", ScenarioKind::AdvClockJumpDrop, 30, 120, 700_000),
    ];

    println!("| Suite              | Policy           | Mean Goodput | Ctrl OK | P95 Ctrl   | Stall   | ThermV  | Shield |");
    println!("| :----------------- | :--------------- | -----------: | ------: | ---------: | ------: | ------: | -----: |");

    for (name, kind, eps, ticks, seed) in suites {
        let mut p1 = StaticWifiFirst;
        let mut p2 = HeuristicV1;
        let mut p2b = HeuristicV2::new();
        let mut p3 = HiveSchedulerPolicy::new();
        let mut p4 = OracleTeacher;
        print_row(&evaluate_suite(name, kind, eps, ticks, seed, &mut p1));
        print_row(&evaluate_suite(name, kind, eps, ticks, seed, &mut p2));
        print_row(&evaluate_suite(name, kind, eps, ticks, seed, &mut p2b));
        print_row(&evaluate_suite(name, kind, eps, ticks, seed, &mut p3));
        print_row(&evaluate_suite(name, kind, eps, ticks, seed, &mut p4));
        println!("| ---                | ---              |          --- |     --- |        --- |     --- |     --- |    --- |");
    }
    println!("\n*OracleTeacher uses privileged ground truth as the theoretical ceiling (never deployed).");

    if let Some(dir) = export_dir {
        let exports = [
            ("train.jsonl", "train", ScenarioKind::Mixed, 200usize, 120usize, 10_000u64),
            ("id_val.jsonl", "id_val", ScenarioKind::Mixed, 50, 120, 100_000),
            ("ood_blackhole.jsonl", "ood_blackhole", ScenarioKind::OodBlackhole, 30, 120, 200_000),
            ("ood_telemetry_drop.jsonl", "ood_telemetry_drop", ScenarioKind::OodTelemetryDrop, 30, 120, 300_000),
            ("ood_thermal_storm.jsonl", "ood_thermal_storm", ScenarioKind::OodThermalStorm, 30, 120, 400_000),
        ];
        println!("\nExporting coordinator-abi-v1 shards to {}:", dir.display());
        for (file, suite, kind, eps, ticks, seed) in exports {
            let out = dir.join(file);
            let rows = export_shard_jsonl(&out, suite, kind, eps, ticks, seed)?;
            println!("  - {} ({rows} rows)", out.display());
        }
    }
    Ok(())
}
