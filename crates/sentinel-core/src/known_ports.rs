//! Universal well-known service port intelligence shared across LiteGuard Agent,
//! SCA baseline checks, Panel Live Inventory, and AI Butler guardrails.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortClass {
    /// Standard internet-facing business/infrastructure services (Web, Email, DNS, SSH, VPN).
    /// Recognized as legitimate services by default and protected from blind AI blocking.
    StandardPublicService,
    /// Common application / alternate web ports (labeled for clarity, not high-risk DBs).
    CommonApp,
    /// Sensitive internal database / cluster / remote-desktop / admin services that
    /// should typically stay bound to loopback or private mesh rather than 0.0.0.0.
    HighRiskInternal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownPortInfo {
    pub port: u16,
    pub service: &'static str,
    pub category: &'static str,
    pub label_zh: &'static str,
    pub label_en: &'static str,
    pub class: PortClass,
}

/// Look up well-known standard service metadata for a TCP/UDP port.
pub const fn lookup_known_port(port: u16) -> Option<KnownPortInfo> {
    match port {
        // --- Standard Email / Mail Server Suite (RFC standard ports) ---
        25 => Some(KnownPortInfo {
            port: 25,
            service: "SMTP",
            category: "mail",
            label_zh: "SMTP 邮件传输",
            label_en: "SMTP Mail Transfer",
            class: PortClass::StandardPublicService,
        }),
        110 => Some(KnownPortInfo {
            port: 110,
            service: "POP3",
            category: "mail",
            label_zh: "POP3 邮件接收",
            label_en: "POP3 Mail Retrieval",
            class: PortClass::StandardPublicService,
        }),
        143 => Some(KnownPortInfo {
            port: 143,
            service: "IMAP",
            category: "mail",
            label_zh: "IMAP 邮件同步",
            label_en: "IMAP Mail Access",
            class: PortClass::StandardPublicService,
        }),
        465 => Some(KnownPortInfo {
            port: 465,
            service: "SMTPS",
            category: "mail",
            label_zh: "SMTPS 加密发信",
            label_en: "SMTPS Implicit TLS",
            class: PortClass::StandardPublicService,
        }),
        587 => Some(KnownPortInfo {
            port: 587,
            service: "SMTP-Submission",
            category: "mail",
            label_zh: "SMTP 邮件提交",
            label_en: "SMTP Submission (STARTTLS)",
            class: PortClass::StandardPublicService,
        }),
        993 => Some(KnownPortInfo {
            port: 993,
            service: "IMAPS",
            category: "mail",
            label_zh: "IMAPS 加密同步",
            label_en: "IMAPS Secure Mail",
            class: PortClass::StandardPublicService,
        }),
        995 => Some(KnownPortInfo {
            port: 995,
            service: "POP3S",
            category: "mail",
            label_zh: "POP3S 加密收信",
            label_en: "POP3S Secure Mail",
            class: PortClass::StandardPublicService,
        }),
        4190 => Some(KnownPortInfo {
            port: 4190,
            service: "ManageSieve",
            category: "mail",
            label_zh: "ManageSieve 邮件过滤",
            label_en: "ManageSieve Mail Filtering",
            class: PortClass::StandardPublicService,
        }),

        // --- Standard Web / HTTP ---
        80 => Some(KnownPortInfo {
            port: 80,
            service: "HTTP",
            category: "web",
            label_zh: "HTTP 网站服务",
            label_en: "HTTP Web",
            class: PortClass::StandardPublicService,
        }),
        443 => Some(KnownPortInfo {
            port: 443,
            service: "HTTPS",
            category: "web",
            label_zh: "HTTPS 加密网站",
            label_en: "HTTPS Secure Web",
            class: PortClass::StandardPublicService,
        }),

        // --- Core Remote Access / DNS / Time / VPN ---
        22 => Some(KnownPortInfo {
            port: 22,
            service: "SSH",
            category: "remote",
            label_zh: "SSH 远程管理",
            label_en: "SSH Remote Admin",
            class: PortClass::StandardPublicService,
        }),
        53 => Some(KnownPortInfo {
            port: 53,
            service: "DNS",
            category: "infra",
            label_zh: "DNS 域名解析",
            label_en: "DNS Resolver",
            class: PortClass::StandardPublicService,
        }),
        123 => Some(KnownPortInfo {
            port: 123,
            service: "NTP",
            category: "infra",
            label_zh: "NTP 时间同步",
            label_en: "NTP Time Sync",
            class: PortClass::StandardPublicService,
        }),
        41641 => Some(KnownPortInfo {
            port: 41641,
            service: "Tailscale",
            category: "vpn",
            label_zh: "Tailscale 组网",
            label_en: "Tailscale Mesh VPN",
            class: PortClass::StandardPublicService,
        }),
        51820 => Some(KnownPortInfo {
            port: 51820,
            service: "WireGuard",
            category: "vpn",
            label_zh: "WireGuard VPN",
            label_en: "WireGuard VPN",
            class: PortClass::StandardPublicService,
        }),

        // --- Common App / Alt Web Ports ---
        8080 => Some(KnownPortInfo {
            port: 8080,
            service: "HTTP-Alt",
            category: "web",
            label_zh: "HTTP 备用/代理",
            label_en: "HTTP Alternate / Proxy",
            class: PortClass::CommonApp,
        }),
        8443 => Some(KnownPortInfo {
            port: 8443,
            service: "HTTPS-Alt",
            category: "web",
            label_zh: "HTTPS 备用端口",
            label_en: "HTTPS Alternate",
            class: PortClass::CommonApp,
        }),
        21 => Some(KnownPortInfo {
            port: 21,
            service: "FTP",
            category: "file",
            label_zh: "FTP 文件传输",
            label_en: "FTP File Transfer",
            class: PortClass::CommonApp,
        }),
        990 => Some(KnownPortInfo {
            port: 990,
            service: "FTPS",
            category: "file",
            label_zh: "FTPS 加密传输",
            label_en: "FTPS Implicit TLS",
            class: PortClass::CommonApp,
        }),

        // --- High-Risk Internal / Database / Admin Services ---
        11211 => Some(KnownPortInfo {
            port: 11211,
            service: "Memcached",
            category: "database",
            label_zh: "Memcached 缓存",
            label_en: "Memcached",
            class: PortClass::HighRiskInternal,
        }),
        2375 | 2376 => Some(KnownPortInfo {
            port,
            service: "Docker API",
            category: "container",
            label_zh: "Docker 守护进程 API",
            label_en: "Docker Daemon API",
            class: PortClass::HighRiskInternal,
        }),
        2379 | 2380 => Some(KnownPortInfo {
            port,
            service: "etcd",
            category: "cluster",
            label_zh: "etcd 集群存储",
            label_en: "etcd",
            class: PortClass::HighRiskInternal,
        }),
        3000 => Some(KnownPortInfo {
            port: 3000,
            service: "Dev Dashboard",
            category: "admin",
            label_zh: "开发/管理面板",
            label_en: "Development Dashboard",
            class: PortClass::HighRiskInternal,
        }),
        3306 => Some(KnownPortInfo {
            port: 3306,
            service: "MySQL/MariaDB",
            category: "database",
            label_zh: "MySQL / MariaDB 数据库",
            label_en: "MySQL or MariaDB",
            class: PortClass::HighRiskInternal,
        }),
        3389 => Some(KnownPortInfo {
            port: 3389,
            service: "RDP",
            category: "remote",
            label_zh: "RDP 远程桌面",
            label_en: "RDP",
            class: PortClass::HighRiskInternal,
        }),
        5432 => Some(KnownPortInfo {
            port: 5432,
            service: "PostgreSQL",
            category: "database",
            label_zh: "PostgreSQL 数据库",
            label_en: "PostgreSQL",
            class: PortClass::HighRiskInternal,
        }),
        5601 => Some(KnownPortInfo {
            port: 5601,
            service: "Kibana",
            category: "admin",
            label_zh: "Kibana 日志控制台",
            label_en: "Kibana",
            class: PortClass::HighRiskInternal,
        }),
        5672 | 15672 => Some(KnownPortInfo {
            port,
            service: "RabbitMQ",
            category: "database",
            label_zh: "RabbitMQ 消息队列",
            label_en: "RabbitMQ",
            class: PortClass::HighRiskInternal,
        }),
        5900 | 5901 => Some(KnownPortInfo {
            port,
            service: "VNC",
            category: "remote",
            label_zh: "VNC 远程桌面",
            label_en: "VNC",
            class: PortClass::HighRiskInternal,
        }),
        5984 => Some(KnownPortInfo {
            port: 5984,
            service: "CouchDB",
            category: "database",
            label_zh: "CouchDB 数据库",
            label_en: "CouchDB",
            class: PortClass::HighRiskInternal,
        }),
        5985 | 5986 => Some(KnownPortInfo {
            port,
            service: "WinRM",
            category: "remote",
            label_zh: "WinRM 远程管理",
            label_en: "WinRM",
            class: PortClass::HighRiskInternal,
        }),
        6379 => Some(KnownPortInfo {
            port: 6379,
            service: "Redis",
            category: "database",
            label_zh: "Redis 内存数据库",
            label_en: "Redis",
            class: PortClass::HighRiskInternal,
        }),
        6443 => Some(KnownPortInfo {
            port: 6443,
            service: "Kubernetes API",
            category: "cluster",
            label_zh: "Kubernetes API",
            label_en: "Kubernetes API",
            class: PortClass::HighRiskInternal,
        }),
        9090 => Some(KnownPortInfo {
            port: 9090,
            service: "Prometheus",
            category: "admin",
            label_zh: "Prometheus / 管理控制台",
            label_en: "Prometheus or admin dashboard",
            class: PortClass::HighRiskInternal,
        }),
        9200 | 9300 => Some(KnownPortInfo {
            port,
            service: "Elasticsearch",
            category: "database",
            label_zh: "Elasticsearch 搜索引擎",
            label_en: "Elasticsearch",
            class: PortClass::HighRiskInternal,
        }),
        10250 | 10255 => Some(KnownPortInfo {
            port,
            service: "Kubelet API",
            category: "cluster",
            label_zh: "Kubelet API",
            label_en: "Kubelet API",
            class: PortClass::HighRiskInternal,
        }),
        27017..=27019 => Some(KnownPortInfo {
            port,
            service: "MongoDB",
            category: "database",
            label_zh: "MongoDB 数据库",
            label_en: "MongoDB",
            class: PortClass::HighRiskInternal,
        }),
        _ => None,
    }
}

/// True if `port` is a standard RFC Email / Mail Server port
/// (SMTP 25, POP3 110, IMAP 143, SMTPS 465, Submission 587, IMAPS 993, POP3S 995, ManageSieve 4190).
pub const fn is_standard_mail_port(port: u16) -> bool {
    matches!(port, 25 | 110 | 143 | 465 | 587 | 993 | 995 | 4190)
}

/// True if `port` is a standard legitimate public internet service port
/// (Web 80/443, Mail 25/110/143/465/587/993/995/4190, SSH 22, DNS 53, NTP 123, Tailscale/WireGuard).
pub const fn is_standard_public_service_port(port: u16) -> bool {
    matches!(
        lookup_known_port(port),
        Some(KnownPortInfo {
            class: PortClass::StandardPublicService,
            ..
        })
    )
}

/// True if `port` is a sensitive internal database / admin / cluster port.
pub const fn is_high_risk_internal_port(port: u16) -> bool {
    matches!(
        lookup_known_port(port),
        Some(KnownPortInfo {
            class: PortClass::HighRiskInternal,
            ..
        })
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_all_standard_mail_ports_as_safe_public_services() {
        for p in [25_u16, 110, 143, 465, 587, 993, 995, 4190] {
            assert!(is_standard_mail_port(p), "mail port {p} must be recognized");
            assert!(
                is_standard_public_service_port(p),
                "mail port {p} must be standard public service"
            );
            assert!(
                !is_high_risk_internal_port(p),
                "mail port {p} must never be classified as high-risk internal"
            );
            let info = lookup_known_port(p).expect("info present");
            assert_eq!(info.category, "mail");
        }
    }

    #[test]
    fn keeps_internal_databases_classified_as_high_risk() {
        for p in [3306_u16, 5432, 6379, 27017, 2375, 11211, 9200] {
            assert!(is_high_risk_internal_port(p));
            assert!(!is_standard_public_service_port(p));
        }
    }
}
