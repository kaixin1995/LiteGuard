use crate::detectors::{evidence, string_field, DetectContext, Detector};
use crate::rules::model::RuleMetadata;
use sentinel_core::{Category, Confidence, Finding, RawEvent, Severity};

pub struct RootkitDetector;

impl Detector for RootkitDetector {
    fn name(&self) -> &'static str {
        "rootkit_rules"
    }

    fn rules(&self) -> Vec<RuleMetadata> {
        vec![
            RuleMetadata::new(
                "ROOTKIT-001",
                "Hidden process detected (procfs mismatch)",
                Category::Rootkit,
                Severity::Critical,
                "One or more live PIDs are directly accessible in /proc/<pid>/status while hidden from readdir(/proc).",
            ),
            RuleMetadata::new(
                "ROOTKIT-002",
                "Hidden kernel module or runtime unsigned module taint",
                Category::Rootkit,
                Severity::Critical,
                "A live loadable kernel module in /sys/module is missing from /proc/modules, or runtime unsigned/out-of-tree kernel taint bits increased.",
            ),
            RuleMetadata::new(
                "ROOTKIT-003",
                "Suspicious ld preload",
                Category::Rootkit,
                Severity::High,
                "ld.so.preload contains active entries. This is a rootkit signal, not proof by itself.",
            ),
            RuleMetadata::new(
                "ROOTKIT-004",
                "Hidden orphan listening TCP socket",
                Category::Rootkit,
                Severity::Critical,
                "A persistent TCP LISTEN socket in /proc/net/tcp has no owning process among visible /proc/<pid>/fd entries.",
            ),
        ]
    }

    fn detect(&self, events: &[RawEvent], ctx: &DetectContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for event in events {
            match event.kind.as_str() {
                "ld_preload_present" => {
                    let entries = string_field(event, "entries");
                    if !entries.is_empty() {
                        findings.push(
                            Finding::new(
                                &ctx.host_id,
                                "Rootkit signal: ld.so.preload has active entries",
                                "ld.so.preload can be abused to inject shared libraries into processes. This finding is a rootkit signal, not a definitive conclusion.",
                                Severity::High,
                                Category::Rootkit,
                                "ROOTKIT-003",
                                string_field(event, "path"),
                            )
                            .with_evidence(vec![
                                evidence("path", string_field(event, "path")),
                                evidence("entries", entries),
                            ])
                            .with_recommendations(vec![
                                "Verify every library path listed in ld.so.preload.".to_string(),
                                "Compare affected binaries and package integrity from trusted media if compromise is suspected.".to_string(),
                            ]),
                        );
                    }
                }
                "hidden_pid_detected" => {
                    let pids = string_field(event, "pids");
                    if !pids.is_empty() {
                        findings.push(
                            Finding::new(
                                &ctx.host_id,
                                "Rootkit signal: hidden live process detected",
                                "One or more running PIDs are readable via /proc/<pid>/status yet invisible in /proc directory listings across repeated checks.",
                                Severity::Critical,
                                Category::Rootkit,
                                "ROOTKIT-001",
                                format!("hidden_pids:{pids}"),
                            )
                            .with_confidence(Confidence::High)
                            .with_evidence(vec![
                                evidence("pids", pids),
                                evidence("count", string_field(event, "count")),
                            ])
                            .with_impact(vec![
                                "Hiding live PIDs from getdents64(/proc) is a hallmark of userland LD_PRELOAD or kernel LKM rootkits (e.g. Diamorphine, Reptile, libprocesshider).".to_string(),
                            ])
                            .with_recommendations(vec![
                                "Isolate the host from sensitive networks and inspect /proc/<pid>/exe, /etc/ld.so.preload, and loaded kernel modules from a trusted recovery environment.".to_string(),
                            ]),
                        );
                    }
                }
                "hidden_lkm_module" => {
                    let modules = string_field(event, "modules");
                    if !modules.is_empty() {
                        findings.push(
                            Finding::new(
                                &ctx.host_id,
                                "Rootkit signal: hidden Linux kernel module detected",
                                "One or more live modules in /sys/module/*/initstate do not appear in /proc/modules.",
                                Severity::Critical,
                                Category::Rootkit,
                                "ROOTKIT-002",
                                format!("hidden_lkm:{modules}"),
                            )
                            .with_confidence(Confidence::High)
                            .with_evidence(vec![
                                evidence("modules", modules),
                                evidence("count", string_field(event, "count")),
                            ])
                            .with_impact(vec![
                                "Unlinking a loadable kernel module from /proc/modules while it remains live in sysfs is a strong indicator of a kernel-mode rootkit.".to_string(),
                            ])
                            .with_recommendations(vec![
                                "Treat the host kernel as potentially compromised; capture forensic evidence and rebuild from clean media after credential rotation.".to_string(),
                            ]),
                        );
                    }
                }
                "kernel_taint_drift" => {
                    let flags = string_field(event, "flags");
                    findings.push(
                        Finding::new(
                            &ctx.host_id,
                            "Rootkit signal: runtime unsigned/out-of-tree kernel module loaded",
                            "Kernel taint flags gained new unsigned, forced, or out-of-tree module bits after agent startup.",
                            Severity::High,
                            Category::Rootkit,
                            "ROOTKIT-002",
                            format!("kernel_taint:{flags}"),
                        )
                        .with_confidence(Confidence::Medium)
                        .with_evidence(vec![
                            evidence("initial_taint", string_field(event, "initial_taint")),
                            evidence("current_taint", string_field(event, "current_taint")),
                            evidence("flags", flags),
                        ])
                        .with_impact(vec![
                            "An unsigned or out-of-tree kernel module was loaded during runtime; verify whether this matches an authorized driver installation (e.g. DKMS/ZFS/WireGuard).".to_string(),
                        ])
                        .with_recommendations(vec![
                            "Inspect dmesg and /proc/modules to confirm the newly loaded module is authorized.".to_string(),
                        ]),
                    );
                }
                "orphan_listening_socket" => {
                    let sockets = string_field(event, "sockets");
                    if !sockets.is_empty() {
                        findings.push(
                            Finding::new(
                                &ctx.host_id,
                                "Rootkit signal: hidden orphan listening TCP socket",
                                "Persistent listening TCP socket(s) appear in /proc/net/tcp without any owning process visible in /proc/<pid>/fd.",
                                Severity::Critical,
                                Category::Rootkit,
                                "ROOTKIT-004",
                                sockets.clone(),
                            )
                            .with_confidence(Confidence::High)
                            .with_evidence(vec![
                                evidence("sockets", sockets),
                                evidence("count", string_field(event, "count")),
                            ])
                            .with_impact(vec![
                                "An unowned persistent TCP listener may belong to a rootkit-hidden backdoor process.".to_string(),
                            ])
                            .with_recommendations(vec![
                                "Cross-check listening ports from an external host, inspect network traffic, and verify kernel/procfs integrity.".to_string(),
                            ]),
                        );
                    }
                }
                _ => {}
            }
        }
        findings
    }
}
