export type KnownPortClass = "standard_public" | "common_app" | "high_risk_internal";

export interface KnownPortMeta {
  port: number;
  service: string;
  category: string;
  labelZh: string;
  labelEn: string;
  portClass: KnownPortClass;
}

const KNOWN_PORTS: Record<number, KnownPortMeta> = {
  // Standard Email / Mail Server Suite (RFC standard ports)
  25: { port: 25, service: "SMTP", category: "mail", labelZh: "SMTP 邮件传输", labelEn: "SMTP Mail Transfer", portClass: "standard_public" },
  110: { port: 110, service: "POP3", category: "mail", labelZh: "POP3 邮件接收", labelEn: "POP3 Mail Retrieval", portClass: "standard_public" },
  143: { port: 143, service: "IMAP", category: "mail", labelZh: "IMAP 邮件同步", labelEn: "IMAP Mail Access", portClass: "standard_public" },
  465: { port: 465, service: "SMTPS", category: "mail", labelZh: "SMTPS 加密发信", labelEn: "SMTPS Implicit TLS", portClass: "standard_public" },
  587: { port: 587, service: "SMTP-Submission", category: "mail", labelZh: "SMTP 邮件提交", labelEn: "SMTP Submission", portClass: "standard_public" },
  993: { port: 993, service: "IMAPS", category: "mail", labelZh: "IMAPS 加密同步", labelEn: "IMAPS Secure Mail", portClass: "standard_public" },
  995: { port: 995, service: "POP3S", category: "mail", labelZh: "POP3S 加密收信", labelEn: "POP3S Secure Mail", portClass: "standard_public" },
  4190: { port: 4190, service: "ManageSieve", category: "mail", labelZh: "ManageSieve 邮件过滤", labelEn: "ManageSieve Filtering", portClass: "standard_public" },

  // Standard Web / Core Infra / VPN
  80: { port: 80, service: "HTTP", category: "web", labelZh: "HTTP 网站服务", labelEn: "HTTP Web", portClass: "standard_public" },
  443: { port: 443, service: "HTTPS", category: "web", labelZh: "HTTPS 加密网站", labelEn: "HTTPS Secure Web", portClass: "standard_public" },
  22: { port: 22, service: "SSH", category: "remote", labelZh: "SSH 远程管理", labelEn: "SSH Remote Admin", portClass: "standard_public" },
  53: { port: 53, service: "DNS", category: "infra", labelZh: "DNS 域名解析", labelEn: "DNS Resolver", portClass: "standard_public" },
  123: { port: 123, service: "NTP", category: "infra", labelZh: "NTP 时间同步", labelEn: "NTP Time Sync", portClass: "standard_public" },
  41641: { port: 41641, service: "Tailscale", category: "vpn", labelZh: "Tailscale 组网", labelEn: "Tailscale Mesh VPN", portClass: "standard_public" },
  51820: { port: 51820, service: "WireGuard", category: "vpn", labelZh: "WireGuard VPN", labelEn: "WireGuard VPN", portClass: "standard_public" },

  // Common Application / Alternate Web
  21: { port: 21, service: "FTP", category: "file", labelZh: "FTP 文件传输", labelEn: "FTP File Transfer", portClass: "common_app" },
  990: { port: 990, service: "FTPS", category: "file", labelZh: "FTPS 加密传输", labelEn: "FTPS Implicit TLS", portClass: "common_app" },
  8080: { port: 8080, service: "HTTP-Alt", category: "web", labelZh: "HTTP 备用/代理", labelEn: "HTTP Alternate", portClass: "common_app" },
  8443: { port: 8443, service: "HTTPS-Alt", category: "web", labelZh: "HTTPS 备用端口", labelEn: "HTTPS Alternate", portClass: "common_app" },

  // High-Risk Internal DB / Cluster / Admin Services
  2375: { port: 2375, service: "Docker API", category: "container", labelZh: "Docker 守护进程 API", labelEn: "Docker Daemon API", portClass: "high_risk_internal" },
  2376: { port: 2376, service: "Docker API", category: "container", labelZh: "Docker TLS API", labelEn: "Docker TLS API", portClass: "high_risk_internal" },
  2379: { port: 2379, service: "etcd", category: "cluster", labelZh: "etcd 集群存储", labelEn: "etcd", portClass: "high_risk_internal" },
  2380: { port: 2380, service: "etcd", category: "cluster", labelZh: "etcd 节点通信", labelEn: "etcd Peer", portClass: "high_risk_internal" },
  3000: { port: 3000, service: "Dev Dashboard", category: "admin", labelZh: "开发/管理面板", labelEn: "Dev Dashboard", portClass: "high_risk_internal" },
  3306: { port: 3306, service: "MySQL/MariaDB", category: "database", labelZh: "MySQL / MariaDB 数据库", labelEn: "MySQL / MariaDB", portClass: "high_risk_internal" },
  3389: { port: 3389, service: "RDP", category: "remote", labelZh: "RDP 远程桌面", labelEn: "RDP", portClass: "high_risk_internal" },
  5432: { port: 5432, service: "PostgreSQL", category: "database", labelZh: "PostgreSQL 数据库", labelEn: "PostgreSQL", portClass: "high_risk_internal" },
  5601: { port: 5601, service: "Kibana", category: "admin", labelZh: "Kibana 日志控制台", labelEn: "Kibana", portClass: "high_risk_internal" },
  5672: { port: 5672, service: "RabbitMQ", category: "database", labelZh: "RabbitMQ 消息队列", labelEn: "RabbitMQ", portClass: "high_risk_internal" },
  5900: { port: 5900, service: "VNC", category: "remote", labelZh: "VNC 远程桌面", labelEn: "VNC", portClass: "high_risk_internal" },
  5901: { port: 5901, service: "VNC", category: "remote", labelZh: "VNC 远程桌面", labelEn: "VNC", portClass: "high_risk_internal" },
  5984: { port: 5984, service: "CouchDB", category: "database", labelZh: "CouchDB 数据库", labelEn: "CouchDB", portClass: "high_risk_internal" },
  5985: { port: 5985, service: "WinRM", category: "remote", labelZh: "WinRM 远程管理", labelEn: "WinRM", portClass: "high_risk_internal" },
  5986: { port: 5986, service: "WinRM", category: "remote", labelZh: "WinRM 远程管理", labelEn: "WinRM", portClass: "high_risk_internal" },
  6379: { port: 6379, service: "Redis", category: "database", labelZh: "Redis 内存数据库", labelEn: "Redis", portClass: "high_risk_internal" },
  6443: { port: 6443, service: "Kubernetes API", category: "cluster", labelZh: "Kubernetes API", labelEn: "Kubernetes API", portClass: "high_risk_internal" },
  9090: { port: 9090, service: "Prometheus", category: "admin", labelZh: "Prometheus / 管理控制台", labelEn: "Prometheus", portClass: "high_risk_internal" },
  9200: { port: 9200, service: "Elasticsearch", category: "database", labelZh: "Elasticsearch 搜索引擎", labelEn: "Elasticsearch", portClass: "high_risk_internal" },
  9300: { port: 9300, service: "Elasticsearch", category: "database", labelZh: "Elasticsearch 集群节点", labelEn: "Elasticsearch Node", portClass: "high_risk_internal" },
  10250: { port: 10250, service: "Kubelet API", category: "cluster", labelZh: "Kubelet API", labelEn: "Kubelet API", portClass: "high_risk_internal" },
  10255: { port: 10255, service: "Kubelet API", category: "cluster", labelZh: "Kubelet 只读 API", labelEn: "Kubelet RO API", portClass: "high_risk_internal" },
  11211: { port: 11211, service: "Memcached", category: "database", labelZh: "Memcached 缓存", labelEn: "Memcached", portClass: "high_risk_internal" },
  15672: { port: 15672, service: "RabbitMQ UI", category: "admin", labelZh: "RabbitMQ 管理面板", labelEn: "RabbitMQ UI", portClass: "high_risk_internal" },
  27017: { port: 27017, service: "MongoDB", category: "database", labelZh: "MongoDB 数据库", labelEn: "MongoDB", portClass: "high_risk_internal" },
  27018: { port: 27018, service: "MongoDB", category: "database", labelZh: "MongoDB 分片端口", labelEn: "MongoDB Shard", portClass: "high_risk_internal" },
  27019: { port: 27019, service: "MongoDB", category: "database", labelZh: "MongoDB 配置库", labelEn: "MongoDB Config", portClass: "high_risk_internal" },
};

export function lookupKnownPort(port: number | undefined | null): KnownPortMeta | null {
  if (!port || !Number.isInteger(port)) return null;
  return KNOWN_PORTS[port] ?? null;
}

export function isStandardPublicBusinessPort(port: number | undefined | null): boolean {
  return lookupKnownPort(port)?.portClass === "standard_public";
}
