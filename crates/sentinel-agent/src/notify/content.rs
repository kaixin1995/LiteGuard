use sentinel_core::{Finding, NotificationLanguage};

pub struct LocalizedFinding {
    pub title: String,
    pub description: String,
    pub impact: Vec<String>,
    pub recommendations: Vec<String>,
}

pub fn localized_finding(finding: &Finding, language: NotificationLanguage) -> LocalizedFinding {
    match language {
        NotificationLanguage::En => from_finding(finding),
        NotificationLanguage::ZhCn => zh_rule(finding).unwrap_or_else(|| zh_fallback(finding)),
    }
}

fn from_finding(finding: &Finding) -> LocalizedFinding {
    LocalizedFinding {
        title: finding.title.clone(),
        description: finding.description.clone(),
        impact: finding.impact.clone(),
        recommendations: finding.recommendations.clone(),
    }
}

fn zh_fallback(finding: &Finding) -> LocalizedFinding {
    let title = if finding.rule_id.trim().is_empty() {
        "检测到安全事件".to_string()
    } else {
        format!("检测到规则 {}", finding.rule_id)
    };
    LocalizedFinding {
        title,
        description: "该规则尚未配置中文消息模板，请结合证据、分类和处置建议确认风险。".to_string(),
        impact: if finding.impact.is_empty() {
            Vec::new()
        } else {
            vec!["原始规则提供了影响说明，但当前语言没有专用翻译，请结合证据确认。".to_string()]
        },
        recommendations: if finding.recommendations.is_empty() {
            vec![
                "查看证据字段和主机上下文。".to_string(),
                "确认是否为计划内运维操作。".to_string(),
            ]
        } else {
            vec![
                "查看证据字段和主机上下文。".to_string(),
                "按原始规则建议进行处置前，先确认该事件是否符合预期。".to_string(),
            ]
        },
    }
}

fn zh_rule(finding: &Finding) -> Option<LocalizedFinding> {
    if finding.rule_id == "SSH-001"
        && evidence_value(finding, "untrusted_key_fingerprint") == Some("true")
    {
        return Some(
            RuleMessage {
                title: "检测到非可信公钥指纹的 root SSH 登录",
                description: "root 账号使用不在 trusted_admin_key_fingerprints 白名单内的 SSH 公钥成功登录。",
                impact: &[
                    "攻击者可能已经窃取其他私钥或向 authorized_keys 植入了后门公钥。",
                ],
                recommendations: &[
                    "立即核对登录来源 IP 与公钥指纹，确认是否为本人密钥。",
                    "如非预期登录，立即移除未知公钥、阻断来源 IP 并检查主机持久化项与横向连接。",
                ],
            }
            .into_localized(),
        );
    }
    if finding.rule_id == "SSH-001" && evidence_value(finding, "method") == Some("password") {
        return Some(
            RuleMessage {
                title: "检测到 root SSH 密码登录",
                description: "root 账号刚刚通过 SSH 密码认证成功登录。",
                impact: &[
                    "直接使用 root 登录会降低操作可追溯性，并扩大误操作或入侵后的影响范围。",
                    "密码登录更容易受到撞库、弱口令和暴力破解影响。",
                ],
                recommendations: &[
                    "确认登录来源和时间是否符合预期。",
                    "如果不需要直接 root 登录，请关闭 PermitRootLogin。",
                    "条件允许时优先使用密钥登录，并关闭 SSH 密码登录。",
                    "如果该登录不符合预期，请轮换相关凭据。",
                ],
            }
            .into_localized(),
        );
    }
    let message = match finding.rule_id.as_str() {
        "SYSTEM-TEST" => RuleMessage {
            title: "VPS Sentinel 测试通知",
            description: "这是一条用于验证通知渠道是否可达的测试消息。",
            impact: &[],
            recommendations: &["如果你收到了这条消息，说明该通知渠道可以正常送达。"],
        },
        "REPORT-001" => RuleMessage {
            title: "VPS Sentinel 今日报告",
            description: "这是根据本机扫描历史、告警记录、主动响应结果和存储状态生成的安全摘要。",
            impact: &[],
            recommendations: &[
                "优先查看报告中的高危和严重事件。",
                "如报告包含封禁动作，请使用 vs blocks list --no-verify 查看封禁详情。",
                "确认合法变更后再刷新基线。",
            ],
        },
        "SSH-001" => RuleMessage {
            title: "检测到 root SSH 登录",
            description: "root 账号刚刚通过 SSH 成功认证。",
            impact: &["直接使用 root 登录会降低操作可追溯性，并扩大误操作或入侵后的影响范围。"],
            recommendations: &[
                "确认登录来源和时间是否符合预期。",
                "如果不需要直接 root 登录，请关闭 PermitRootLogin。",
                "如果该登录不符合预期，请轮换相关凭据。",
            ],
        },
        "SSH-002" => RuleMessage {
            title: "检测到 SSH 密码登录",
            description: "一次成功的 SSH 登录使用了密码认证。",
            impact: &["密码登录更容易受到撞库、弱口令和暴力破解影响。"],
            recommendations: &[
                "确认该登录是否符合预期。",
                "条件允许时优先使用密钥登录，并关闭 SSH 密码登录。",
            ],
        },
        "SSH-003" => RuleMessage {
            title: "检测到 SSH 暴力尝试",
            description: "同一个来源 IP 在扫描窗口内产生了大量 SSH 登录失败记录。",
            impact: &["连续失败可能表示正在进行 SSH 密码猜测。"],
            recommendations: &[
                "检查 SSH 暴露面、fail2ban 或防火墙限速策略。",
                "确认同一来源是否随后出现成功登录。",
            ],
        },
        "SSH-004" => RuleMessage {
            title: "检测到 SSH 登录",
            description: "一个用户刚刚通过 SSH 成功认证。",
            impact: &[],
            recommendations: &[
                "确认登录账号、来源和时间是否符合预期。",
                "如果该登录不符合预期，请检查近期命令和 SSH 密钥归属。",
            ],
        },
        "SSH-005" => RuleMessage {
            title: "SSH authorized_keys 发生变化",
            description: "authorized_keys 文件相对基线发生创建、修改或删除。",
            impact: &["未知 SSH 公钥可能提供持久远程访问能力。"],
            recommendations: &[
                "确认密钥所有者和指纹后再信任该变更。",
                "发现未知密钥时先保留证据，再移除并轮换凭据。",
            ],
        },
        "SSH-006" => RuleMessage {
            title: "SSH authorized_keys 状态不安全",
            description: "authorized_keys 文件权限过宽，或被软链到临时目录、空设备等高风险目标。",
            impact: &["本地其他用户或入侵者可能写入、替换或隐藏 SSH 公钥，从而获得持久远程访问能力。"],
            recommendations: &[
                "将 authorized_keys 权限恢复为严格状态，例如 0600，并确认属主正确。",
                "避免 authorized_keys 指向临时目录、可写目录或 /dev/null。",
                "核对最近 SSH 登录、sudo 操作和未知公钥指纹。",
            ],
        },
        "USER-001" => RuleMessage {
            title: "检测到新增本地用户",
            description: "本地用户账号相对基线新增。",
            impact: &[],
            recommendations: &[
                "确认该账号是否由管理员或自动化流程创建。",
                "检查该用户的 shell、home 目录和近期登录记录。",
            ],
        },
        "USER-002" => RuleMessage {
            title: "检测到 UID 0 用户",
            description: "非 root 账号拥有 UID 0，或账号被修改为 UID 0。",
            impact: &["UID 0 等同 root 权限，是常见的持久化和提权手法。"],
            recommendations: &[
                "从可信会话核对 /etc/passwd。",
                "保留证据后禁用未知 UID 0 账号。",
            ],
        },
        "USER-003" => RuleMessage {
            title: "本地用户账号发生变化",
            description: "本地用户账号相对基线发生了可能影响权限的变化。",
            impact: &[],
            recommendations: &["查看账号差异，并和计划内运维操作进行关联。"],
        },
        "PROC-001" => RuleMessage {
            title: "进程从可疑路径运行",
            description: "运行中的进程可执行文件位于可疑落地或运行时路径，并且同时具备足够的行为风险上下文。",
            impact: &[],
            recommendations: &[
                "检查可执行文件哈希、父进程、文件属主、软件包归属和网络连接。",
                "停止或删除进程前先保留证据。",
            ],
        },
        "PROC-002" => RuleMessage {
            title: "检测到高风险 deleted executable 进程",
            description: "进程的可执行文件已被删除，并且同时具备临时路径、匿名内存文件、网络执行桥或已知恶意工具等风险特征。",
            impact: &[],
            recommendations: &[
                "终止前先采集进程详情和网络连接。",
                "回溯该进程是如何启动的。",
            ],
        },
        "PROC-003" => RuleMessage {
            title: "检测到网络命令执行桥接",
            description: "进程命令行同时具备网络通道以及 shell、system 或文件描述符桥接执行特征。",
            impact: &["如果该进程不符合预期，这可能表示存在远程命令执行或交互式入侵活动。"],
            recommendations: &[
                "如果未经授权，请隔离网络访问。",
                "保留命令行、可执行文件和父进程证据。",
            ],
        },
        "PROC-004" => RuleMessage {
            title: "疑似挖矿或扫描进程",
            description: "进程身份匹配了配置中的挖矿或扫描器工具名。",
            impact: &["如果该进程不是你主动安装或执行的，可能表示资源滥用、侦察扫描或入侵后的工具投放。"],
            recommendations: &[
                "确认该二进制是否由管理员安装、计划任务或自动化流程启动。",
                "检查 CPU、网络连接、父进程、文件属主和软件包来源。",
                "确认入侵后轮换相关凭据。",
            ],
        },
        "PROC-005" => RuleMessage {
            title: "检测到可疑进程行为组合",
            description: "进程同时具备多个弱行为信号，例如伪装成内核线程、从 Web 路径运行、隐藏文件名或异常 socket 活动。",
            impact: &["改名后的恶意程序可能避开简单命令行签名，需要结合路径、身份和网络行为判断。"],
            recommendations: &[
                "核对可执行文件路径、属主、软件包来源和网络连接。",
                "如果该进程不符合预期，停止前先保留进程证据。",
            ],
        },
        "PROC-006" => RuleMessage {
            title: "检测到可疑 GPU 计算进程",
            description: "一个正在占用 GPU 的计算进程同时具备挖矿相关或高风险运行特征。",
            impact: &["非预期的 GPU 计算活动可能表示加密货币挖矿、GPU 资源滥用或入侵后的算力劫持。"],
            recommendations: &[
                "确认该 GPU 任务是否由授权用户、调度器或业务程序启动。",
                "检查可执行文件来源、父进程、GPU 显存占用和出站连接目标。",
                "如果确认未授权，请先保留进程和网络证据，再终止相关任务。",
            ],
        },
        "PROC-007" => RuleMessage {
            title: "Web 或数据库服务派生了异常子进程",
            description: "Web 服务器、PHP Worker 或数据库进程派生了 Shell、脚本解释器、SSH/隧道工具或临时目录程序。",
            impact: &["Web 或数据库进程直接执行 Shell、Python/Bash 脚本或 SSH 隧道是典型的 WebShell/RCE 入侵实锤信号。"],
            recommendations: &[
                "立即核查对应网站目录的新增脚本与 Web 访问日志，排查 WebShell。",
                "保留进程与网络连接证据，遏制出站 C2 或内网横向连接，并轮换相关凭据。",
            ],
        },
        "PROC-008" => RuleMessage {
            title: "检测到无文件内存执行（memfd_create）",
            description: "发现进程直接从匿名内核内存描述符（memfd）启动运行，这是 0-Day 漏洞利用与免杀木马绕过磁盘查杀的典型手法。",
            impact: &["无文件木马不会在磁盘留下可执行文件，可直接驻留内存窃取凭据、植入后门或横向扩散。"],
            recommendations: &[
                "立即核查该 PID 的父进程、命令行与外连 IP，并保留 /proc/<pid>/exe 内存镜像证据。",
                "如非受信任容器运行时自克隆行为，立即终止该进程并全面排查入侵入口与持久化项。",
            ],
        },
        "PROC-009" => RuleMessage {
            title: "用户态程序伪装 Linux 内核线程名",
            description: "一个拥有真实磁盘路径的用户态进程将自身进程名伪装成 [kworker/...] 等内核线程格式。",
            impact: &["真正的内核线程不存在用户态可执行文件路径；此类伪装几乎只见于高隐蔽性恶意后门或挖矿木马。"],
            recommendations: &[
                "立即核查该进程真实可执行文件路径（exe_path）、父进程和网络连接。",
                "隔离可疑二进制文件并终止恶意进程，同时排查计划任务与 systemd 持久化入口。",
            ],
        },
        "PROC-010" => RuleMessage {
            title: "进程携带异常 LD_PRELOAD 共享库注入",
            description: "运行中的进程环境变量包含指向非常规路径（如 /tmp、/dev/shm 或非系统库目录）的 LD_PRELOAD 动态库。",
            impact: &["攻击者可通过 LD_PRELOAD 劫持系统调用以隐藏进程/连接、窃取密码或植入用户态 Rootkit。"],
            recommendations: &[
                "核查该进程的 LD_PRELOAD 路径与对应 .so 文件来源和哈希。",
                "如非受控调试环境，立即隔离相关 .so 文件并检查 /etc/ld.so.preload 与 Shell 启动脚本。",
            ],
        },
        "SERVICE-001" => RuleMessage {
            title: "发现新的监听服务画像",
            description: "当前监听服务相对上一轮服务画像出现新增项。系统会结合协议、端口、公网暴露和进程身份判断是否需要关注。",
            impact: &[
                "新的公网监听面可能扩大主机暴露范围；如果只是同一服务的 UDP 动态端口迁移，通常属于低风险运行态变化。",
            ],
            recommendations: &[
                "核对进程名、可执行文件、软件包归属和防火墙暴露情况。",
                "如果确认是计划内服务或合法动态端口变化，再刷新服务画像基线。",
                "如果服务身份未知、路径异常或伴随其他进程/文件风险信号，请先调查再处理。",
            ],
        },
        "SERVICE-002" => RuleMessage {
            title: "监听服务进程身份发生变化",
            description: "一个已知监听服务现在由不同的进程名或可执行文件持有。",
            impact: &[
                "服务 owner 变化可能来自正常升级，也可能表示端口被劫持、服务替换或后门伪装。",
            ],
            recommendations: &[
                "对比当前可执行文件、上一轮可执行文件、软件包归属和 systemd ExecStart。",
                "如果变化来自计划内升级，确认后刷新服务画像基线。",
                "如果路径、属主或启动链不符合预期，请保留进程和 socket 证据后再处置。",
            ],
        },
        "NET-001" => RuleMessage {
            title: "检测到新增公网监听端口",
            description: "一个公网监听端口相对已保存基线新增。",
            impact: &[],
            recommendations: &[
                "确认该服务是否应当暴露到公网。",
                "计划内变更确认后刷新基线。",
                "不需要公网访问时使用防火墙或绑定本地/VPN 地址。",
            ],
        },
        "NET-002" => RuleMessage {
            title: "公网监听端口的进程发生变化",
            description: "端口仍在监听，但背后的进程与基线记录不一致。",
            impact: &[],
            recommendations: &[
                "确认服务替换是否为计划内变更。",
                "检查当前可执行文件路径和 systemd unit。",
                "计划内变更确认后刷新基线。",
            ],
        },
        "NET-003" => RuleMessage {
            title: "公网监听端口背后存在可疑进程",
            description: "一个公网监听端口由具备可疑执行特征的进程持有。",
            impact: &["攻击者经常把后门或 WebShell 启动器伪装到看起来正常的公网端口后面。"],
            recommendations: &[
                "核对可执行文件路径、软件包归属和服务单元。",
                "停止服务前先保留进程和 socket 证据。",
            ],
        },
        "NET-004" => RuleMessage {
            title: "本机进程直连威胁情报黑名单 C2/恶意 IP",
            description: "检测到主机进程与已配置威胁情报 IOC 黑名单中的远端 IP/网段建立了网络连接。",
            impact: &["直连已知恶意 C2 或攻击者基础设施高度疑似主机已植入远控、反弹隧道或正在外传数据。"],
            recommendations: &[
                "在 L3/L4 下自动双向阻断该远端 IP，并核查发起连接的进程路径、父进程树与持久化项。",
                "确认该 IP 非共享 CDN/代理节点后可保留长期封禁。",
            ],
        },
        "CONFIG-001" => RuleMessage {
            title: "SSH 密码认证已启用",
            description: "有效 sshd 配置中启用了 PasswordAuthentication yes。",
            impact: &[],
            recommendations: &[
                "条件允许时优先使用密钥认证并关闭密码登录。",
                "如果必须保留密码登录，请确认已启用 fail2ban 或等效限速。",
            ],
        },
        "CONFIG-003" => RuleMessage {
            title: "高风险服务端口公网暴露",
            description: "数据库、管理面、容器、监控或仪表盘服务正在公网监听。",
            impact: &["管理或数据库服务公网暴露后，一旦认证或补丁不足可能直接导致入侵。"],
            recommendations: &[
                "除非确有需要，请绑定到 localhost 或 VPN-only 地址。",
                "核对认证、TLS 和防火墙策略。",
            ],
        },
        "CONFIG-004" => RuleMessage {
            title: "允许直接 root SSH 登录",
            description: "有效 sshd 配置允许直接 root 登录。",
            impact: &[],
            recommendations: &[
                "除非有明确运维需求，请关闭 PermitRootLogin。",
                "使用具名 sudo 账号提升可审计性。",
            ],
        },
        "MESH-001" => RuleMessage {
            title: "疑似 Tailscale/内网横向探测或 NAS 扫描",
            description: "本机进程正在向 Tailscale 组网节点或内网 NAS/Docker 管理端口发起密集试探。",
            impact: &[
                "若 VPS 已被入侵，攻击者可能沿着 Tailscale 组网通道连锁渗透家庭 NAS、路由器或其它内网服务器。",
            ],
            recommendations: &[
                "立即在 Tailscale ACL 中限制 tag:vps 访问 tag:nas 与内网网段，先切断横向通路。",
                "核查发起连接的进程路径与命令行参数，切勿在未止血前信任同网段节点。",
            ],
        },
        "MESH-002" => RuleMessage {
            title: "内网 NAS / 数据库 / Docker 端口向 Tailscale 组网暴露",
            description: "检测到高危内部端口（SMB/NFS/Synology/Docker/数据库等）直接监听在组网地址或通配地址上。",
            impact: &[
                "同一 Tailscale 组网内的任意被控节点都可直接连接这些内部服务，扩大连锁失陷半径。",
            ],
            recommendations: &[
                "将仅限本机访问的数据库或 Docker 接口改为绑定 127.0.0.1。",
                "对必须组网访问的 NAS/服务启用 Tailscale ACL 端口白名单隔离。",
            ],
        },
        "MESH-003" => RuleMessage {
            title: "发现来自 Tailscale 组网节点的 SSH 暴力爆破",
            description: "来自私有组网网段内的对端节点正在频繁尝试 SSH 错误登录，说明对端可能已沦陷。",
            impact: &[
                "攻击者正在通过已失陷的 Tailscale 节点向其他受管主机横向扩散。",
            ],
            recommendations: &[
                "立即排查该组网来源节点并在 Tailscale 控制台吊销或隔离其节点密钥。",
                "收敛组网 ACL，禁止普通业务节点互相直接发起 SSH 管理。",
            ],
        },
        "FILE-001" => RuleMessage {
            title: "关键系统文件发生变化",
            description: "受监控的关键系统文件相对基线发生变化。",
            impact: &["身份、sudo、SSH、cron 或 systemd 文件变化可能影响持久化或权限。"],
            recommendations: &[
                "从可信 shell 会话查看文件差异。",
                "关联软件包升级或管理员操作。",
            ],
        },
        "FILE-002" => RuleMessage {
            title: "检测到疑似 WebShell 文件",
            description: "受监控文件包含常见 WebShell 或脚本落地特征。",
            impact: &["如果该文件可被 Web 服务访问，可能导致远程命令执行。"],
            recommendations: &[
                "先确认不是合法业务代码，再隔离处理。",
                "检查 Web 访问日志和部署历史。",
            ],
        },
        "FILE-003" => RuleMessage {
            title: "Web 目录中存在可执行文件",
            description: "受监控 Web 路径包含可执行或脚本类文件。",
            impact: &[],
            recommendations: &[
                "确认 Web 服务是否能执行该文件。",
                "尽量将上传目录放在不可执行路径。",
            ],
        },
        "FILE-004" => RuleMessage {
            title: "检测到敏感文件活动",
            description: "短生命周期采集器观察到敏感路径上的写入、删除、重命名、权限或属主变更活动。",
            impact: &["敏感文件活动可能表示持久化、凭据变更、权限变更或 Web payload 落地。"],
            recommendations: &[
                "结合软件包更新、部署记录、SSH 会话和进程父链确认来源。",
                "如果不是授权操作，先保留文件、进程和 audit/eBPF 证据再清理。",
            ],
        },
        "PERSIST-001" => RuleMessage {
            title: "持久化相关文件发生变化",
            description: "cron、systemd 或 shell 启动文件相对基线发生变化。",
            impact: &[],
            recommendations: &[
                "确认启动项是否由管理员或软件包更新添加。",
                "检查引用的可执行文件是否位于临时目录或 Web 可写路径。",
            ],
        },
        "PERSIST-002" => RuleMessage {
            title: "检测到可疑启动命令",
            description: "启动相关文件中存在达到可疑风险评分阈值的命令。",
            impact: &["主机可能在重启或登录后自动运行攻击者控制的代码。"],
            recommendations: &["检查命令目标和网络目的地。", "移除未知启动项前先保留文件。"],
        },
        "PERSIST-003" => RuleMessage {
            title: "ld.so.preload 发生变化",
            description: "动态链接器 preload 配置相对基线变化或存在条目。",
            impact: &[],
            recommendations: &[
                "核对 preload 中的每一个库路径。",
                "未知条目应视为 rootkit 信号，但不是单独定罪证据。",
            ],
        },
        "PERSIST-004" => RuleMessage {
            title: "PAM 认证配置发生变化",
            description: "系统 /etc/pam.d 认证模块配置相对基线发生变更，可能存在免密后门或凭据窃取模块注入风险。",
            impact: &["被篡改的 PAM 配置可绕过正常密码/密钥验证或窃取登录口令。"],
            recommendations: &[
                "核对 /etc/pam.d 变更差异与近期软件包升级记录。",
                "检查新增或修改的 .so 模块路径与软件包归属。",
            ],
        },
        "CHAIN-001" => RuleMessage {
            title: "检测到主机多阶段入侵攻击链",
            description: "同一主机在短时间窗口内跨多个攻击阶段连续触发高危安全信号，高度疑似正在遭遇真实入侵。",
            impact: &["多阶段攻击链关联表明威胁已不再是孤立扫描，可能正在进行权限提升、隧道建立、数据窃取或内网横向扩散。"],
            recommendations: &[
                "立即查看本地生成的只读取证快照与关联时间线，先留存证据再清理。",
                "尽快隔离 Tailscale/内网高危端口并遏制关联 C2/攻击源 IP。",
                "确认根因后全面轮换 SSH 密钥、数据库口令与管理面板凭据。",
            ],
        },
        "WEB-001" => RuleMessage {
            title: "检测到 Web 漏洞探测",
            description: "Web 请求路径匹配常见自动化漏洞扫描模式。",
            impact: &[],
            recommendations: &[
                "检查探测路径是否返回成功响应。",
                "关联同一时间附近的文件变化和进程异常。",
            ],
        },
        "WEB-002" => RuleMessage {
            title: "单一来源产生大量 Web 错误",
            description: "同一来源 IP 在扫描窗口内产生大量 403/404 响应。",
            impact: &[],
            recommendations: &["除非和成功请求或主机变化相关联，否则将其作为上下文信息处理。"],
        },
        "WEB-003" => RuleMessage {
            title: "外部 WAF 拦截到高危 Web 攻击",
            description: "Coraza / ModSecurity / Cloudflare WAF 拦截到了来自该 IP 的注入或漏洞利用请求。",
            impact: &["攻击者正在尝试利用 Web 漏洞；在主机防火墙联动封禁可阻止其继续试探 SSH 等其他端口。"],
            recommendations: &[
                "核对 WAF 拦截规则与请求路径，确认无绕过落地 WebShell。",
                "如启用 L2+ 主动防御，LiteGuard 将在主机防火墙联动封禁该来源 IP。",
            ],
        },
        "WEB-004" => RuleMessage {
            title: "检测到针对 Web 登录或 API 认证的高频爆破",
            description: "同一公网 IP 在短时间内对登录或鉴权接口发起大量失败请求（401/403/429）。",
            impact: &["攻击者正在对后台或 API 执行弱口令撞库，一旦命中将直接获得应用层管理权限。"],
            recommendations: &[
                "确认主动防御已临时封禁该来源 IP，并核查同一时间窗口是否出现过 200 成功登录。",
                "为管理后台启用强口令、多因素认证或限制仅内网/ZeroGate 访问。",
            ],
        },
        "WEB-005" => RuleMessage {
            title: "WAF 识别到恶意扫描器或 WebShell 控制端特征",
            description: "Web 访问日志捕获到 sqlmap、nuclei、蚁剑、冰蝎、哥斯拉等已知渗透扫描或 WebShell 控制端 User-Agent。",
            impact: &["攻击者正在对网站执行自动化漏洞利用或直接连接已植入的 WebShell。"],
            recommendations: &[
                "核查该来源 IP 访问的完整 URI 列表，确认是否出现 200 响应的可疑脚本文件。",
                "如已启用主动防御，LiteGuard 将在 3 秒内本地联动防火墙封禁该攻击源 IP。",
            ],
        },
        "WEB-006" => RuleMessage {
            title: "API 或导出接口出现异常大流量响应（疑似拖库）",
            description: "同一公网 IP 在短时间内频繁请求 API/导出接口并拉取了异常大规模响应数据。",
            impact: &["若非预期批量同步或下载，可能存在接口越权、未授权导出或批量数据抓取拖库风险。"],
            recommendations: &[
                "核对被拉取的接口路径、调用者身份及响应状态码，确认是否为授权业务拉取。",
                "如确认异常，立即封禁该 IP 并修复对应接口鉴权、分页上限与频率限制。",
            ],
        },
        "ACTIVE-001" => RuleMessage {
            title: "主动响应已封禁大量 IP",
            description: "本轮扫描中主动响应封禁了多个来源 IP；明细请在服务器上查看。",
            impact: &["这通常表示当前扫描窗口内存在高频爆破、漏洞探测或攻击流量。"],
            recommendations: &[
                "在服务器上执行 `vs blocks list --no-verify` 查看被封禁 IP 和原因。",
                "关联同一时间窗口的 Web、SSH 和系统日志，确认是否需要延长封禁或调整防火墙策略。",
            ],
        },
        "DOCKER-001" => RuleMessage {
            title: "检测到 Docker socket",
            description: "发现 Docker socket；当前版本将其作为攻击面上下文提示。",
            impact: &[],
            recommendations: &["检查容器是否使用 privileged、host network 或挂载 docker.sock。"],
        },
        "DOCKER-002" => RuleMessage {
            title: "Docker 容器启用了特权模式或高危宿主机挂载",
            description: "运行中的容器使用 --privileged、高危内核能力或读写挂载了宿主机敏感系统目录。",
            impact: &["若容器被入侵，攻击者极易借助特权能力或宿主机挂载直接逃逸至宿主机 root。"],
            recommendations: &[
                "移除不必要的 --privileged 与 SYS_ADMIN/SYS_PTRACE 等内核能力。",
                "将宿主机挂载收敛到应用专属数据子目录，避免读写挂载 /etc、/root 或根目录。",
            ],
        },
        "DOCKER-003" => RuleMessage {
            title: "Docker 容器挂载了宿主机 docker.sock 控制套接字",
            description: "运行中的容器挂载了 /var/run/docker.sock，容器内进程等效拥有宿主机最高 Docker 控制权。",
            impact: &["一旦该容器存在未授权访问或漏洞，攻击者可通过 docker.sock 瞬间创建特权容器接管整台服务器。"],
            recommendations: &[
                "切勿将该容器的管理界面或端口直接暴露到公网（应限制本机、反代鉴权或内网访问）。",
                "仅对确实需要的容器使用只读 docker-socket-proxy 代理。",
            ],
        },
        "DOCKER-004" => RuleMessage {
            title: "Docker 容器共享了宿主机网络或 PID 命名空间",
            description: "运行中的容器配置了 network_mode=host 或 pid_mode=host，削弱了网络与进程隔离。",
            impact: &["容器内进程可直接监听宿主机全部网卡（包含 Tailscale/内网口）或窥探宿主机进程空间。"],
            recommendations: &["除非确有性能或底层网络需求，优先改用 bridge 网络与显式端口映射。"],
        },
        "KEY-001" => RuleMessage {
            title: "私钥权限过宽或 Web 目录存在敏感凭据暴露",
            description: "巡检发现 SSH 私钥/配置文件权限定位过于宽松（非仅所有者可读），或 Web 根目录暴露了 .env/.pem/.key/.git 等凭据路径（仅元数据巡检，不读取密钥内容）。",
            impact: &["同机其他低权限账号或外部 HTTP 请求可能直接下载或窃取私钥、数据库密码与 API 密钥。"],
            recommendations: &[
                "对 ~/.ssh/id_* 私钥执行权限收紧 (0600) 与 .ssh 目录权限收紧 (0700)，或使用 LiteGuard 一键修复。",
                "立即将 .env、.pem、.key、.git 从 Web 根目录移出或配置 Web 服务器严禁访问，并在疑似泄露时轮换凭据。",
            ],
        },
        "TAMPER-001" => RuleMessage {
            title: "敏感日志被重定向到高风险目标",
            description: "认证或登录相关日志文件被软链到 /dev/null、临时目录或运行时目录。",
            impact: &["攻击者可能正在隐藏登录、爆破或提权证据，普通日志查看命令可能看不到真实记录。"],
            recommendations: &[
                "将日志路径恢复为常规文件，并确认属主与权限符合系统默认策略。",
                "从可信会话检查近期 SSH 登录、sudo、持久化项和异常进程。",
            ],
        },
        "TAMPER-002" => RuleMessage {
            title: "敏感日志出现异常截断",
            description: "敏感日志文件相比上一轮扫描突然大幅变小，且未观察到近期正常轮转上下文。",
            impact: &["异常截断可能表示入侵后的清痕或反取证行为。"],
            recommendations: &[
                "检查同一时间窗口的 rotated logs、journal、SSH 登录和 shell 历史。",
                "如果怀疑入侵，优先保留磁盘和日志目录证据，再进行清理。",
            ],
        },
        "TAMPER-003" => RuleMessage {
            title: "敏感日志文件消失",
            description: "上一轮扫描仍存在的敏感认证或登录日志文件，现在已经缺失。",
            impact: &["缺失的认证日志可能隐藏登录、爆破或提权证据。"],
            recommendations: &[
                "先确认 logrotate 或日志配置是否有意移动了该文件。",
                "如果没有维护行为可以解释，请检查 journal、轮转日志、SSH 会话和持久化位置。",
            ],
        },
        "AUDIT-003" => RuleMessage {
            title: "审计日志捕获到临时目录脚本执行或批量拖库/打包凭据",
            description: "auditd 记录到短生命周期进程在临时目录运行脚本/二进制，或执行批量数据库导出、打包敏感密钥目录。",
            impact: &["攻击者常利用短命脚本在轮询间隔内完成扫描、私钥撞库、拖库与数据打包外传。"],
            recommendations: &[
                "结合同一会话（ses/auid）的审计记录与 SSH 登录日志确认操作者身份。",
                "如非授权运维操作，立即保留 /tmp 与审计日志证据并开展横向排查。",
            ],
        },
        "ROOTKIT-001" => RuleMessage {
            title: "Rootkit 信号：发现被隐藏的存活进程（PID 交叉验证异常）",
            description: "内核事件捕获到的存活 PID 在直接访问 /proc/<pid> 时存在，但在枚举 /proc 目录时不可见。",
            impact: &["该特征强烈指向内核级或 ld.so.preload 级 Rootkit 正在劫持目录遍历以隐藏恶意进程。"],
            recommendations: &[
                "切勿仅依赖本机常规 ps/top 判断；请通过带外快照或可信只读环境取证核查异常 PID。",
                "尽快排查 /etc/ld.so.preload、内核模块与近期登录记录，必要时从干净镜像重建主机。",
            ],
        },
        "ROOTKIT-002" => RuleMessage {
            title: "Rootkit 信号：发现隐藏内核模块或运行期内核污染漂移",
            description: "/sys/module 存在处于 live 状态但未出现在 /proc/modules 的内核模块，或运行期新加载了未签名/树外内核模块。",
            impact: &["内核级 Rootkit 常通过摘除模块链表来躲避 lsmod 检查，一旦植入将获得最高内核控制权。"],
            recommendations: &[
                "核对近期是否执行过驱动/内核更新或安全模块加载；若无合法运维变更则按高危入侵响应。",
                "立即留存 dmesg 与取证快照，隔离主机网络并从可信基线重装系统。",
            ],
        },
        "ROOTKIT-003" => RuleMessage {
            title: "Rootkit 信号：ld.so.preload 存在活动条目",
            description:
                "ld.so.preload 可被滥用来向进程注入共享库；这是 rootkit 信号，不是单独结论。",
            impact: &[],
            recommendations: &[
                "验证 ld.so.preload 中列出的每个库路径。",
                "如怀疑入侵，请从可信介质比对受影响二进制和软件包完整性。",
            ],
        },
        "ROOTKIT-004" => RuleMessage {
            title: "Rootkit 信号：发现无宿主进程的孤儿监听 TCP 端口",
            description: "/proc/net/tcp 存在正在监听的端口，但枚举所有可见进程的 /proc/<pid>/fd 均未找到对应 socket 句柄。",
            impact: &["被隐藏的后门进程常留下无可见属主的监听端口，用于在常规监控之外保持远控通道。"],
            recommendations: &[
                "立即核对该监听端口与本机已知服务清单，通过上游防火墙或安全组阻断该端口入站。",
                "结合 ROOTKIT-001/002 与内核日志深度排查是否存在隐藏进程或内核级后门。",
            ],
        },
        _ => return None,
    };
    Some(message.into_localized())
}

fn evidence_value<'a>(finding: &'a Finding, key: &str) -> Option<&'a str> {
    finding
        .evidence
        .iter()
        .find(|item| item.key == key)
        .map(|item| item.value.as_str())
}

struct RuleMessage {
    title: &'static str,
    description: &'static str,
    impact: &'static [&'static str],
    recommendations: &'static [&'static str],
}

impl RuleMessage {
    fn into_localized(self) -> LocalizedFinding {
        LocalizedFinding {
            title: self.title.to_string(),
            description: self.description.to_string(),
            impact: self
                .impact
                .iter()
                .map(|value| (*value).to_string())
                .collect(),
            recommendations: self
                .recommendations
                .iter()
                .map(|value| (*value).to_string())
                .collect(),
        }
    }
}
