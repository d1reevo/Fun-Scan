pub mod filesystem;
pub mod forensics;
pub mod jar_analyzer;
mod jvm;
#[cfg(any(windows, test))]
mod network_local;
pub mod processes;

use std::time::Instant;

use crate::models::{
    ScannerFinding, ScannerReport, ScannerStats, ScannerSystemInfo, ScannerSystemSummary,
    ScannerTimelineEvent, Severity, Verdict,
};
use crate::rules::RuleEngine;

pub fn quick_system_summary() -> ScannerSystemSummary {
    ScannerSystemSummary {
        os: Some(std::env::consts::OS.to_string()),
        hostname: std::env::var("COMPUTERNAME").ok(),
        username: std::env::var("USERNAME").ok(),
        arch: Some(std::env::consts::ARCH.to_string()),
    }
}

pub fn compute_verdict_and_score(
    findings: &[ScannerFinding],
    mods: &[crate::models::ScannerModEntry],
    partial_scan: bool,
    has_tamper: bool,
) -> (Verdict, u32) {
    let mut has_cheat_or_critical = false;
    let mut has_forbidden_mod = false;
    let mut has_detected = false;
    let mut has_warnings = partial_scan || has_tamper;
    let mut score: u32 = if partial_scan { 8 } else { 0 };

    for f in findings {
        let weight = match f.severity {
            Severity::Critical => 40,
            Severity::High => {
                if f.category == "tamper" {
                    15
                } else {
                    20
                }
            }
            Severity::Medium => 10,
            Severity::Low => 4,
            Severity::Info => 0,
        };
        score = score.saturating_add(weight);
        match f.severity {
            Severity::Critical => {
                has_cheat_or_critical = true;
                has_detected = true;
            }
            Severity::High => {
                if f.category != "tamper" {
                    has_detected = true;
                } else {
                    has_warnings = true;
                }
            }
            Severity::Medium | Severity::Low => has_warnings = true,
            Severity::Info => {}
        }
    }

    for m in mods {
        match m.status.as_str() {
            "cheat" => {
                has_cheat_or_critical = true;
                has_detected = true;
                score = score.saturating_add(45);
            }
            "forbidden" => {
                has_forbidden_mod = true;
                has_detected = true;
                score = score.saturating_add(30);
            }
            "suspicious" => {
                has_warnings = true;
                score = score.saturating_add(15);
            }
            "conditional" => {
                has_warnings = true;
                score = score.saturating_add(8);
            }
            _ => {
                if m.obfuscated || !m.zip_anomalies.is_empty() {
                    has_warnings = true;
                    score = score.saturating_add(8);
                }
            }
        }
    }

    if has_cheat_or_critical {
        (Verdict::Detected, score.clamp(85, 100))
    } else if has_forbidden_mod {
        (Verdict::Detected, score.clamp(65, 78))
    } else if has_detected {
        (Verdict::Detected, score.clamp(65, 100))
    } else if has_warnings {
        (Verdict::Warnings, score.clamp(15, 64))
    } else {
        (Verdict::Clean, 0)
    }
}

pub fn run_full_scan<F>(
    session_code: Option<&str>,
    include_network: bool,
    is_admin: bool,
    elevation_note: Option<&str>,
    rules: &RuleEngine,
    mut emit_progress: F,
) -> ScannerReport
where
    F: FnMut(&str, &str, u8, &str, &ScannerStats),
{
    let scan_timer = Instant::now();
    let started_at = chrono::Utc::now().to_rfc3339();
    let mut stats = ScannerStats::default();
    let mut findings: Vec<ScannerFinding> = Vec::new();
    let mut timeline: Vec<ScannerTimelineEvent> = Vec::new();
    let mut forensics_out = forensics::ForensicsOutcome::default();

    emit_progress(
        "preparing",
        "Сбор сведений о системе и службах…",
        4,
        "Системное окружение",
        &stats,
    );
    let mut system_info: ScannerSystemInfo =
        forensics::collect_system_info(rules, &mut forensics_out, &mut stats, &started_at);

    emit_progress(
        "scanning_processes",
        "Проверка процессов javaw.exe, DLL и памяти…",
        12,
        "Процессы Windows",
        &stats,
    );
    let mut proc_out = processes::scan_processes(rules, &mut stats, |item, st| {
        emit_progress(
            "scanning_processes",
            "Проверка процессов javaw.exe, DLL и памяти…",
            22,
            item,
            st,
        );
    });
    processes::attach_network_summary(&mut proc_out.processes, include_network);
    findings.extend(proc_out.findings);
    timeline.extend(proc_out.timeline);

    emit_progress(
        "scanning_files",
        "Поиск сборок Minecraft, модов и файлов…",
        35,
        "Файловая система",
        &stats,
    );
    let fs_out = filesystem::discover_and_scan_filesystem(rules, &mut stats, |item, st| {
        emit_progress(
            "scanning_files",
            "Поиск сборок Minecraft, модов и файлов…",
            48,
            item,
            st,
        );
    });
    findings.extend(fs_out.findings);
    timeline.extend(fs_out.timeline);

    emit_progress(
        "analyzing_jars",
        "Анализ модов и JAR-архивов…",
        55,
        "JAR и классы",
        &stats,
    );
    let (mut mods, jar_findings, jar_timeline) =
        jar_analyzer::analyze_jars(&fs_out.jars, rules, &mut stats, |done, total, item, st| {
            let pct = 55 + ((done * 22) / total.max(1)).min(22) as u8;
            emit_progress(
                "analyzing_jars",
                "Анализ модов и JAR-архивов…",
                pct,
                item,
                st,
            );
        });
    findings.extend(jar_findings);
    timeline.extend(jar_timeline);

    emit_progress(
        "scanning_forensics",
        "Криминалистика Prefetch, Реестра и USN Journal…",
        80,
        "Windows Prefetch / Реестр / USN",
        &stats,
    );
    forensics::run_forensics(
        &mut mods,
        is_admin,
        elevation_note,
        rules,
        &mut forensics_out,
        &mut stats,
    );

    findings.extend(forensics_out.findings);
    timeline.extend(forensics_out.timeline);

    // Sort findings by severity descending, then title
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.title.cmp(&b.title))
    });

    // Sort timeline chronologically
    timeline.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
    if timeline.len() > 500 {
        let start = timeline.len() - 500;
        timeline = timeline.split_off(start);
    }

    let partial_scan = !is_admin || !forensics_out.skipped_modules.is_empty();
    let (verdict, risk_score) = compute_verdict_and_score(
        &findings,
        &mods,
        partial_scan,
        !forensics_out.tamper.is_empty(),
    );

    let completed_at = chrono::Utc::now().to_rfc3339();
    let duration_ms = scan_timer.elapsed().as_millis() as u64;
    system_info.scan_completed_at = Some(completed_at.clone());
    system_info.duration_ms = Some(duration_ms);

    ScannerReport {
        schema_version: 1,
        code: session_code.map(|s| s.to_string()),
        verdict,
        risk_score,
        is_admin,
        partial_scan,
        skipped_modules: forensics_out.skipped_modules,
        started_at,
        completed_at,
        duration_ms,
        system_info,
        stats,
        minecraft: fs_out.minecraft_installs,
        processes: proc_out.processes,
        mods,
        findings,
        timeline,
        prefetch: forensics_out.prefetch,
        registry: forensics_out.registry,
        usn_journal: forensics_out.usn_journal,
        tamper: forensics_out.tamper,
        configs: fs_out.configs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ScannerModEntry;

    #[test]
    fn clean_scan_produces_zero_score() {
        let (verdict, score) = compute_verdict_and_score(&[], &[], false, false);
        assert_eq!(verdict, Verdict::Clean);
        assert_eq!(score, 0);
    }

    #[test]
    fn high_tamper_produces_warnings_between_15_and_64_not_detected() {
        let findings = vec![ScannerFinding {
            id: "tamper-usn-disabled".to_string(),
            category: "tamper".to_string(),
            severity: Severity::High,
            title: "USN disabled".to_string(),
            ..Default::default()
        }];
        let (verdict, score) = compute_verdict_and_score(&findings, &[], true, true);
        assert_eq!(verdict, Verdict::Warnings);
        assert!((15..=64).contains(&score), "got score {score}");

        // Multiple warning-level signals stay capped at 64
        let many_warnings: Vec<ScannerFinding> = (0..10)
            .map(|i| ScannerFinding {
                id: format!("warn-{i}"),
                category: "tamper".to_string(),
                severity: Severity::Medium,
                title: "Warn".to_string(),
                ..Default::default()
            })
            .collect();
        let (v2, s2) = compute_verdict_and_score(&many_warnings, &[], false, true);
        assert_eq!(v2, Verdict::Warnings);
        assert_eq!(s2, 64);
    }

    #[test]
    fn forbidden_mod_produces_detected_between_65_and_78() {
        let mods = vec![ScannerModEntry {
            status: "forbidden".to_string(),
            ..Default::default()
        }];
        let (v1, s1) = compute_verdict_and_score(&[], &mods, false, false);
        assert_eq!(v1, Verdict::Detected);
        assert!((65..=78).contains(&s1), "got score {s1}");

        let many_forbidden = vec![
            ScannerModEntry {
                status: "forbidden".to_string(),
                ..Default::default()
            },
            ScannerModEntry {
                status: "forbidden".to_string(),
                ..Default::default()
            },
            ScannerModEntry {
                status: "forbidden".to_string(),
                ..Default::default()
            },
        ];
        let (v2, s2) = compute_verdict_and_score(&[], &many_forbidden, false, false);
        assert_eq!(v2, Verdict::Detected);
        assert_eq!(s2, 78);
    }

    #[test]
    fn critical_tamper_cheat_mod_and_high_non_tamper_produce_detected() {
        let crit_tamper = vec![ScannerFinding {
            id: "tamper-crit".to_string(),
            category: "tamper".to_string(),
            severity: Severity::Critical,
            title: "USBOblivion".to_string(),
            ..Default::default()
        }];
        let (v1, s1) = compute_verdict_and_score(&crit_tamper, &[], false, true);
        assert_eq!(v1, Verdict::Detected);
        assert!((85..=100).contains(&s1), "got score {s1}");

        let cheat_mods = vec![ScannerModEntry {
            status: "cheat".to_string(),
            ..Default::default()
        }];
        let (v_cheat, s_cheat) = compute_verdict_and_score(&[], &cheat_mods, false, false);
        assert_eq!(v_cheat, Verdict::Detected);
        assert!((85..=100).contains(&s_cheat), "got score {s_cheat}");

        let high_cheat = vec![ScannerFinding {
            id: "dll-high".to_string(),
            category: "dll".to_string(),
            severity: Severity::High,
            title: "Suspicious DLL".to_string(),
            ..Default::default()
        }];
        let (v2, s2) = compute_verdict_and_score(&high_cheat, &[], false, false);
        assert_eq!(v2, Verdict::Detected);
        assert!(s2 >= 65);
    }
}
