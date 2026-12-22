import type { Language } from "@/types";

const TARGET_TYPE_LABELS: Record<string, { zh: string; en: string }> = {
  finding: { zh: "安全告警", en: "Finding" },
  incident: { zh: "关联事件", en: "Incident" },
  baseline_drift: { zh: "基线漂移", en: "Baseline Drift" },
};

const CONFIDENCE_LABELS_ZH: Record<string, string> = {
  high: "高",
  medium: "中",
  low: "低",
  routine: "常规变更",
  review: "待复核",
  suspicious: "可疑",
  critical: "严重",
};

const CONFIDENCE_LABELS_EN: Record<string, string> = {
  high: "High",
  medium: "Medium",
  low: "Low",
  routine: "Routine",
  review: "Needs Review",
  suspicious: "Suspicious",
  critical: "Critical",
};

const SEVERITY_WORDS_ZH: Record<string, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "信息",
};

const CATEGORY_WORDS_ZH: Record<string, string> = {
  ssh: "SSH",
  user: "用户账号",
  privilege: "权限变更",
  persistence: "持久化驻留",
  process: "异常进程",
  network: "网络连接",
  file_integrity: "文件完整性",
  web: "Web 安全",
  docker: "Docker 容器",
  rootkit: "Rootkit",
  config_risk: "配置风险",
  system: "系统运行",
  incident: "关联事件",
  "config risk": "配置风险",
  "file integrity": "文件完整性",
};

export const EVIDENCE_KEY_LABELS: Record<string, { zh: string; en: string }> = {
  account_subjects: { zh: "受影响账号", en: "Account Subjects" },
  active_response_backend: { zh: "联动防御后端", en: "Firewall Backend" },
  active_response_block_count: { zh: "本轮封禁总数", en: "Block Count" },
  active_response_command: { zh: "复核命令", en: "Review Command" },
  active_response_detail: { zh: "主动防御详情", en: "Response Detail" },
  active_response_detail_limit: { zh: "明细记录上限", en: "Detail Limit" },
  active_response_expires_at: { zh: "封禁过期时间", en: "Ban Expires At" },
  active_response_failed_count: { zh: "封禁失败次数", en: "Failed Blocks" },
  active_response_ip: { zh: "被封禁 IP", en: "Blocked IP" },
  active_response_permanent_count: { zh: "永久封禁数", en: "Permanent Blocks" },
  active_response_reason: { zh: "封禁触发原因", en: "Block Reason" },
  active_response_reason_summary: { zh: "封禁原因汇总", en: "Block Reasons Summary" },
  active_response_status: { zh: "主动防御状态", en: "Active Response" },
  active_response_window: { zh: "防御生效窗口", en: "Response Window" },
  actor_key: { zh: "操作者标识", en: "Actor Key" },
  argv: { zh: "命令参数数组", en: "Argv" },
  argv_json: { zh: "命令行参数 (JSON)", en: "Argv JSON" },
  attack_fingerprint_action_hint: { zh: "指纹处置建议", en: "Fingerprint Action Hint" },
  attack_fingerprint_id: { zh: "攻击指纹 ID", en: "Fingerprint ID" },
  attack_fingerprint_kind: { zh: "攻击指纹类型", en: "Fingerprint Kind" },
  attack_fingerprint_score: { zh: "攻击指纹评分", en: "Fingerprint Score" },
  attack_fingerprint_seen_count: { zh: "指纹累计命中次数", en: "Fingerprint Hits" },
  attack_fingerprint_source_ip_count: { zh: "指纹关联来源 IP 数", en: "Fingerprint Source IPs" },
  attack_fingerprint_verdict: { zh: "指纹研判结论", en: "Fingerprint Verdict" },
  auth_time: { zh: "认证时间", en: "Auth Time" },
  baseline_drift_downgrades: { zh: "基线降噪因子", en: "Drift Downgrades" },
  baseline_drift_reasons: { zh: "基线漂移原因", en: "Drift Reasons" },
  baseline_drift_score: { zh: "基线漂移评分", en: "Drift Score" },
  baseline_drift_tier: { zh: "基线漂移分级", en: "Drift Tier" },
  baseline_review_action: { zh: "建议复核动作", en: "Review Action" },
  behavior_profile_current_public_outbound: { zh: "当前公网出站数", en: "Current Public Outbound" },
  behavior_profile_drift: { zh: "本地行为基线漂移", en: "Behavior Profile Drift" },
  behavior_profile_first_seen: { zh: "首次出现在行为画像", en: "First Seen in Profile" },
  behavior_profile_new_remote_ports: { zh: "新增异常远端端口", en: "New Remote Ports" },
  behavior_profile_observations: { zh: "画像累计观察次数", en: "Profile Observations" },
  behavior_profile_previous_public_outbound_max: { zh: "历史公网出站峰值", en: "Previous Public Outbound Max" },
  behavior_profile_public_fanout_drift: { zh: "公网出站扩散漂移", en: "Public Fanout Drift" },
  behavior_score: { zh: "行为异常评分", en: "Behavior Score" },
  change: { zh: "变更类型", en: "Change" },
  cmdline: { zh: "完整命令行", en: "Command Line" },
  collector: { zh: "采集器模块", en: "Collector" },
  command: { zh: "执行命令", en: "Command" },
  command_features: { zh: "命令行为特征", en: "Command Features" },
  command_line: { zh: "命令行内容", en: "Command Line" },
  container: { zh: "容器名称", en: "Container" },
  container_cgroup: { zh: "容器 Cgroup 路径", en: "Container Cgroup" },
  container_context: { zh: "容器上下文", en: "Container Context" },
  container_id: { zh: "容器 ID", en: "Container ID" },
  content_markers: { zh: "可疑内容特征", en: "Content Markers" },
  cpu_percent: { zh: "CPU 占用 (%)", en: "CPU %" },
  cpu_total_seconds: { zh: "累计 CPU 耗时 (秒)", en: "CPU Seconds" },
  current_hash: { zh: "当前文件哈希", en: "Current Hash" },
  current_process_start_ticks: { zh: "当前启动时钟计数", en: "Current Start Ticks" },
  current_semantic_features: { zh: "当前语义特征", en: "Current Semantic Traits" },
  current_semantic_summary: { zh: "当前语义摘要", en: "Current Semantic Summary" },
  current_size: { zh: "当前文件大小 (字节)", en: "Current Size" },
  cwd: { zh: "工作目录", en: "Working Directory" },
  dangerous_caps: { zh: "高危内核权限 (CapAdd)", en: "Dangerous Capabilities" },
  drop_percent: { zh: "文件体积骤降比例 (%)", en: "Drop Percentage" },
  dropped_bytes: { zh: "丢失/截断字节数", en: "Dropped Bytes" },
  dropped_raw_events: { zh: "限流丢弃的原始事件数", en: "Dropped Raw Events" },
  dynamic_udp_listener: { zh: "动态 UDP 监听", en: "Dynamic UDP Listener" },
  dynamic_udp_reason: { zh: "动态 UDP 判定原因", en: "Dynamic UDP Reason" },
  entries: { zh: "配置条目", en: "Entries" },
  ephemeral_event: { zh: "短生命周期瞬时事件", en: "Ephemeral Event" },
  error: { zh: "错误信息", en: "Error" },
  error_count: { zh: "错误响应次数", en: "Error Count" },
  euid: { zh: "有效用户 ID (EUID)", en: "Effective UID" },
  event_id: { zh: "事件 ID", en: "Event ID" },
  event_kind: { zh: "原始事件类型", en: "Event Kind" },
  event_source: { zh: "事件采集来源", en: "Event Source" },
  event_source_detail: { zh: "事件来源详情", en: "Event Source Detail" },
  evidence_downgrades: { zh: "降噪/降权因子", en: "Evidence Downgrades" },
  evidence_score: { zh: "证据权重评分", en: "Evidence Score" },
  evidence_strengths: { zh: "强证据支撑因子", en: "Evidence Strengths" },
  exe_gid: { zh: "可执行文件属组 GID", en: "Executable GID" },
  exe_hash_blake3: { zh: "文件指纹 (BLAKE3)", en: "Executable Hash" },
  exe_path: { zh: "可执行文件路径", en: "Executable Path" },
  exe_size: { zh: "可执行文件大小 (字节)", en: "Executable Size" },
  exe_uid: { zh: "可执行文件属主 UID", en: "Executable UID" },
  executable: { zh: "可执行程序路径", en: "Executable" },
  executable_changed: { zh: "可执行文件是否变更", en: "Executable Changed" },
  exists: { zh: "文件是否存在", en: "Exists" },
  exposure_kind: { zh: "暴露面类型", en: "Exposure Kind" },
  socket_state: { zh: "网络连接状态", en: "Socket State" },
  local_brain_verdict: { zh: "本地引擎研判结论", en: "Local Engine Verdict" },
  local_brain_confidence: { zh: "本地引擎置信度 (%)", en: "Local Engine Confidence (%)" },
  local_brain_rule_id: { zh: "命中知识库规则", en: "Matched KB Rule" },
  local_brain_reason: { zh: "本地引擎判定说明", en: "Local Engine Rationale" },
  local_brain_action: { zh: "本地引擎执行动作", en: "Local Engine Action" },
  script_dna_sha256: { zh: "脚本文件 SHA-256", en: "Script SHA-256" },
  script_dna_simhash: { zh: "脚本结构 SimHash", en: "Script DNA SimHash" },
  script_dna_entropy: { zh: "脚本信息熵值", en: "Script Entropy" },
  script_dna_score: { zh: "脚本 DNA 恶意评分", en: "Script DNA Risk Score" },
  script_dna_markers: { zh: "命中脚本 DNA 特征", en: "Script DNA Markers" },
  quarantine_entry_id: { zh: "安全隔离区编号", en: "Quarantine Entry ID" },
  quarantine_original_path: { zh: "隔离前原始路径", en: "Quarantine Original Path" },
  quarantine_sha256: { zh: "隔离文件 SHA-256", en: "Quarantine SHA-256" },
  quarantine_skip_reason: { zh: "跳过自动隔离原因", en: "Quarantine Skip Reason" },
  extension: { zh: "文件扩展名", en: "Extension" },
  external_rule_id: { zh: "外部规则 ID", en: "External Rule ID" },
  failed_users: { zh: "尝试失败的用户名", en: "Failed Users" },
  failure_count: { zh: "累计失败次数", en: "Failure Count" },
  file_type: { zh: "文件类型", en: "File Type" },
  firewall_sources: { zh: "防火墙策略来源", en: "Firewall Sources" },
  firewall_status: { zh: "防火墙运行状态", en: "Firewall Status" },
  geo_asn: { zh: "IP 归属运营商 / ASN", en: "IP ASN / Org" },
  geo_city: { zh: "IP 归属城市", en: "IP City" },
  geo_country: { zh: "IP 归属国家/地区", en: "IP Country" },
  gid: { zh: "属组 ID (GID)", en: "GID" },
  gpu_memory_mb: { zh: "显存占用 (MB)", en: "GPU Memory (MB)" },
  gpu_power_watts: { zh: "GPU 功耗 (W)", en: "GPU Power (W)" },
  gpu_process: { zh: "是否 GPU 计算进程", en: "GPU Process" },
  gpu_process_names: { zh: "GPU 进程名列表", en: "GPU Process Names" },
  gpu_utilization_percent: { zh: "GPU 利用率 (%)", en: "GPU Utilization (%)" },
  gpu_uuids: { zh: "GPU 设备 UUID", en: "GPU UUIDs" },
  gpu_vendors: { zh: "GPU 厂商", en: "GPU Vendors" },
  hidden: { zh: "是否隐藏文件", en: "Hidden" },
  home: { zh: "用户主目录 (Home)", en: "Home Directory" },
  identity_files: { zh: "涉及身份配置路径", en: "Identity Files" },
  image: { zh: "容器镜像", en: "Image" },
  ip: { zh: "来源 IP", en: "IP Address" },
  is_web_path: { zh: "是否位于 Web 目录", en: "In Web Path" },
  key: { zh: "键", en: "Key" },
  local_addr: { zh: "本地监听地址", en: "Local Address" },
  local_port: { zh: "本地监听端口", en: "Local Port" },
  log_file_missing: { zh: "日志文件是否缺失", en: "Log File Missing" },
  log_size_drop: { zh: "日志体积异常锐减", en: "Log Size Drop" },
  log_source: { zh: "日志来源", en: "Log Source" },
  log_sources: { zh: "日志来源列表", en: "Log Sources" },
  managed_service_listener: { zh: "系统托管服务监听", en: "Managed Service Listener" },
  match_source: { zh: "特征命中位置", en: "Match Source" },
  matched_tool: { zh: "命中的高危工具", en: "Matched Tool" },
  matched_value: { zh: "命中的规则特征值", en: "Matched Value" },
  mesh_exposed: { zh: "组网内网暴露", en: "Mesh Exposed" },
  mesh_lateral_movement: { zh: "组网横向探测", en: "Mesh Lateral Movement" },
  mesh_target_count: { zh: "探测组网节点数", en: "Mesh Target Count" },
  mesh_targets: { zh: "被探测的组网目标", en: "Mesh Targets" },
  method: { zh: "认证/请求方式", en: "Method" },
  methods: { zh: "HTTP 请求方法", en: "HTTP Methods" },
  mining_pool_remote_ports: { zh: "矿池特征远端端口", en: "Mining Pool Ports" },
  mode_octal: { zh: "文件权限位 (八进制)", en: "File Mode" },
  modified_unix: { zh: "最后修改时间戳", en: "Modified Timestamp" },
  mounts_docker_sock: { zh: "是否挂载 docker.sock", en: "Mounts docker.sock" },
  name: { zh: "进程 / 账号名称", en: "Name" },
  nas_ports_probed: { zh: "被探测的 NAS / 服务端口", en: "Probed Service Ports" },
  network_mode: { zh: "容器网络模式", en: "Network Mode" },
  notification_grouped_findings: { zh: "合并告警条数", en: "Grouped Findings" },
  notification_grouped_probe_families: { zh: "合并探测类型", en: "Grouped Probe Families" },
  notification_grouped_rule_ids: { zh: "合并规则列表", en: "Grouped Rule IDs" },
  operation: { zh: "操作动作", en: "Operation" },
  outbound_connection_count: { zh: "出站连接总数", en: "Outbound Connections" },
  outbound_remote_addr_sample_truncated: { zh: "远端地址采样是否截断", en: "Remote Sample Truncated" },
  outbound_remote_ports: { zh: "出站目标端口", en: "Outbound Ports" },
  outcome: { zh: "执行结果", en: "Outcome" },
  package_activity_recent: { zh: "近期是否有包管理器更新", en: "Recent Package Activity" },
  package_activity_sources: { zh: "包管理器日志来源", en: "Package Logs" },
  package_managed_system_user: { zh: "是否为软件包创建的系统用户", en: "Package-Managed System User" },
  package_owner: { zh: "所属软件包", en: "Package Owner" },
  package_owner_state: { zh: "软件包归属状态", en: "Package Owner State" },
  path: { zh: "涉及文件 / URL 路径", en: "Path" },
  pid: { zh: "进程 ID (PID)", en: "PID" },
  pid_mode: { zh: "容器 PID 命名空间模式", en: "PID Mode" },
  port: { zh: "涉及端口", en: "Port" },
  ppid: { zh: "父进程 ID (PPID)", en: "Parent PID" },
  previous_executable: { zh: "变更前可执行文件", en: "Previous Executable" },
  previous_file_type: { zh: "变更前文件类型", en: "Previous File Type" },
  previous_hash: { zh: "变更前文件哈希", en: "Previous Hash" },
  previous_modified_unix: { zh: "变更前修改时间", en: "Previous Modified Time" },
  previous_process_name: { zh: "变更前进程名", en: "Previous Process" },
  previous_process_start_ticks: { zh: "变更前启动计数", en: "Previous Start Ticks" },
  previous_semantic_summary: { zh: "变更前语义摘要", en: "Previous Semantic Summary" },
  previous_service_profile_identity: { zh: "变更前服务身份", en: "Previous Service Identity" },
  previous_service_profile_integrity_identity: { zh: "变更前服务完整性指纹", en: "Previous Integrity Identity" },
  previous_size: { zh: "变更前文件大小 (字节)", en: "Previous Size" },
  previous_symlink_target: { zh: "变更前软链指向", en: "Previous Symlink Target" },
  previous_uid: { zh: "变更前 UID", en: "Previous UID" },
  privilege_tool: { zh: "使用的提权工具", en: "Privilege Tool" },
  privileged: { zh: "是否特权模式 (privileged)", en: "Privileged Mode" },
  probe_families: { zh: "漏洞探测类型列表", en: "Probe Families" },
  probe_family: { zh: "漏洞探测类型", en: "Probe Family" },
  process_age_seconds: { zh: "进程已运行时长 (秒)", en: "Process Age (s)" },
  process_ancestry: { zh: "进程父子调用链", en: "Process Ancestry" },
  process_name: { zh: "进程名称", en: "Process Name" },
  process_start_changed: { zh: "进程启动时间是否变化", en: "Start Time Changed" },
  process_start_drift: { zh: "进程重启/启动偏移", en: "Start Drift" },
  protocol: { zh: "网络协议", en: "Protocol" },
  proxy_ips: { zh: "经由反向代理 IP", en: "Proxy IPs" },
  proxy_source_unresolved: { zh: "反代真实源 IP 未能解析", en: "Proxy Source Unresolved" },
  public_exposure: { zh: "是否公网暴露", en: "Public Exposure" },
  public_outbound_count: { zh: "公网出站连接数", en: "Public Outbound Count" },
  public_outbound_remote_addrs: { zh: "公网出站远端地址", en: "Public Outbound Addresses" },
  raw: { zh: "原始日志片段", en: "Raw" },
  related_finding_count: { zh: "关联告警数", en: "Related Findings" },
  remote_addr: { zh: "对端远端地址", en: "Remote Address" },
  remote_port: { zh: "对端远端端口", en: "Remote Port" },
  remote_public: { zh: "远端是否为公网地址", en: "Remote Is Public" },
  report_active_response: { zh: "主动防御汇总", en: "Active Response Summary" },
  report_category_summary: { zh: "风险分类汇总", en: "Category Summary" },
  report_database_size: { zh: "本地数据库占用", en: "Database Size" },
  report_end: { zh: "统计结束时间", en: "Report End" },
  report_failed_scan_runs: { zh: "失败扫描次数", en: "Failed Scans" },
  report_findings_total: { zh: "告警总数量", en: "Total Findings" },
  report_important_events: { zh: "重要事件摘要", en: "Important Events" },
  report_last_scan_at: { zh: "最近扫描时间", en: "Last Scan At" },
  report_notification_attempts: { zh: "通知发送次数", en: "Notification Attempts" },
  report_period: { zh: "报告统计周期", en: "Report Period" },
  report_scan_runs: { zh: "累计扫描次数", en: "Scan Runs" },
  report_severity_summary: { zh: "风险等级汇总", en: "Severity Summary" },
  report_start: { zh: "统计开始时间", en: "Report Start" },
  report_top_rules: { zh: "高频触发规则", en: "Top Rules" },
  request_count: { zh: "累计请求次数", en: "Request Count" },
  response_profile: { zh: "HTTP 响应结果画像", en: "Response Profile" },
  response_profiles: { zh: "HTTP 响应画像分布", en: "Response Profiles" },
  risk_features: { zh: "检测器风险特征", en: "Risk Features" },
  risk_reason: { zh: "风险判定理由", en: "Risk Reason" },
  risk_reasons: { zh: "风险判定理由列表", en: "Risk Reasons" },
  risk_score: { zh: "检测器风险评分", en: "Risk Score" },
  rotated_sibling: { zh: "是否存在近期轮转日志", en: "Rotated Sibling" },
  sample_paths: { zh: "请求样例路径", en: "Sample Paths" },
  semantic_delta: { zh: "配置/文件语义变化", en: "Semantic Delta" },
  semantic_features: { zh: "语义特征项", en: "Semantic Features" },
  semantic_kind: { zh: "语义类别", en: "Semantic Kind" },
  semantic_summary: { zh: "语义摘要", en: "Semantic Summary" },
  sensitive_mounts: { zh: "挂载的敏感宿主机目录", en: "Sensitive Mounts" },
  service_name: { zh: "暴露服务名称", en: "Service Name" },
  service_profile: { zh: "服务画像类型", en: "Service Profile" },
  service_profile_dynamic_family: { zh: "动态端口服务族", en: "Dynamic Service Family" },
  service_profile_identity: { zh: "服务身份标识", en: "Service Identity" },
  service_profile_integrity_identity: { zh: "服务完整性指纹", en: "Service Integrity Identity" },
  service_profile_observations: { zh: "服务画像观察次数", en: "Service Observations" },
  service_profile_observed_ports: { zh: "服务已观察端口", en: "Observed Ports" },
  shell: { zh: "登录 Shell", en: "Login Shell" },
  signals: { zh: "关联风险信号", en: "Signals" },
  size: { zh: "文件大小 (字节)", en: "Size (Bytes)" },
  socket_fd_count: { zh: "持有 Socket 句柄数", en: "Socket FD Count" },
  source_ip: { zh: "来源 IP", en: "Source IP" },
  source_is_trusted_proxy: { zh: "来源是否为可信代理", en: "Trusted Proxy Source" },
  source_mesh: { zh: "是否来自组网同伴节点", en: "From Mesh Peer" },
  status: { zh: "状态码", en: "Status" },
  statuses: { zh: "HTTP 状态码分布", en: "HTTP Statuses" },
  success_users: { zh: "成功登录的用户名", en: "Succeeded Users" },
  suspicious_lines: { zh: "命中的可疑代码行", en: "Suspicious Lines" },
  symlink_target: { zh: "软链接指向目标", en: "Symlink Target" },
  syn_sent_count: { zh: "SYN 探测连接数", en: "SYN Sent Count" },
  systemd_execstart: { zh: "systemd 启动命令 (ExecStart)", en: "systemd ExecStart" },
  systemd_unit: { zh: "systemd 服务单元", en: "systemd Unit" },
  target_ports: { zh: "探测目标端口", en: "Target Ports" },
  threat_intel_match: { zh: "威胁情报命中", en: "Threat Intel Match" },
  threat_intel_matches: { zh: "情报匹配条数", en: "Intel Matches" },
  threat_intel_provider: { zh: "威胁情报来源", en: "Intel Provider" },
  threat_intel_scenario: { zh: "情报威胁场景", en: "Intel Scenario" },
  threat_intel_summary: { zh: "威胁情报摘要", en: "Intel Summary" },
  timeline_chain: { zh: "关联攻击链阶段", en: "Timeline Chain" },
  timeline_key: { zh: "关联聚合键", en: "Timeline Key" },
  timeline_phases: { zh: "涉及攻击阶段", en: "Timeline Phases" },
  timeline_rules: { zh: "链内触发规则", en: "Timeline Rules" },
  timeline_score: { zh: "攻击链关联评分", en: "Timeline Score" },
  timeline_subject: { zh: "关联主体对象", en: "Timeline Subject" },
  type: { zh: "条目类型", en: "Type" },
  uid: { zh: "用户 ID (UID)", en: "UID" },
  unified_risk_features: { zh: "风险评估特征项", en: "Unified Risk Features" },
  unified_risk_level: { zh: "综合风险等级", en: "Unified Risk Level" },
  unified_risk_score: { zh: "综合风险评分", en: "Unified Risk Score" },
  unique_users: { zh: "尝试用户名去重数", en: "Unique Users" },
  user: { zh: "用户名", en: "User" },
  users: { zh: "涉及用户列表", en: "Users" },
  value: { zh: "配置/特征值", en: "Value" },
  yara_rule: { zh: "命中的 YARA 规则", en: "YARA Rule" },
  yara_rule_path: { zh: "YARA 规则文件路径", en: "YARA Rule Path" },
  yara_scan_root: { zh: "YARA 扫描根目录", en: "YARA Scan Root" },
  // V4.0 kill-chain, SSH key fingerprint, WAF, and temp script execution
  finding_count: { zh: "关联告警条数", en: "Correlated Findings" },
  parent_name: { zh: "父进程名称", en: "Parent Process" },
  killchain_stages: { zh: "命中的攻击链阶段", en: "Kill-Chain Stages" },
  stage_count: { zh: "跨越攻击阶段数", en: "Distinct Stages" },
  correlated_rules: { zh: "关联命中的规则", en: "Correlated Rules" },
  correlated_subjects: { zh: "关联风险主体", en: "Correlated Subjects" },
  associated_ips: { zh: "关联外部/远端 IP", en: "Associated IPs" },
  host_killchain: { zh: "主机级多阶段攻击链", en: "Host Kill-Chain" },
  key_fingerprint: { zh: "SSH 公钥指纹", en: "SSH Key Fingerprint" },
  key_type: { zh: "SSH 密钥类型", en: "SSH Key Type" },
  untrusted_key_fingerprint: { zh: "非白名单可信公钥", en: "Untrusted Key Fingerprint" },
  untrusted_admin_login: { zh: "非可信管理员登录", en: "Untrusted Admin Login" },
  script_path: { zh: "执行脚本路径", en: "Script Path" },
  waf_engine: { zh: "外部 WAF 引擎", en: "WAF Engine" },
  waf_action: { zh: "WAF 处置动作", en: "WAF Action" },
  waf_rule_ids: { zh: "WAF 命中规则 ID", en: "WAF Rule IDs" },
  waf_messages: { zh: "WAF 攻击描述", en: "WAF Messages" },
};

const BOOLEAN_ZH_KEYS = new Set([
  "behavior_profile_drift",
  "behavior_profile_first_seen",
  "behavior_profile_public_fanout_drift",
  "dynamic_udp_listener",
  "ephemeral_event",
  "executable",
  "executable_changed",
  "exists",
  "gpu_process",
  "hidden",
  "is_web_path",
  "log_file_missing",
  "log_size_drop",
  "managed_service_listener",
  "mesh_exposed",
  "mesh_lateral_movement",
  "mounts_docker_sock",
  "outbound_remote_addr_sample_truncated",
  "package_activity_recent",
  "package_managed_system_user",
  "privileged",
  "process_start_changed",
  "proxy_source_unresolved",
  "public_exposure",
  "remote_public",
  "rotated_sibling",
  "host_killchain",
  "untrusted_key_fingerprint",
  "untrusted_admin_login",
  "source_is_trusted_proxy",
  "source_mesh",
  "threat_intel_match",
]);

const VALUE_BY_KEY_ZH: Record<string, Record<string, string>> = {
  active_response_status: {
    already_blocked: "此前已封禁",
    already_permanently_blocked: "此前已永久封禁",
    blocked: "已触发临时封禁",
    permanently_blocked: "已触发永久封禁",
    blocked_many: "已批量封禁多个来源 IP",
    failed: "封禁执行失败",
    skipped_limit: "已达到单轮封禁上限并跳过",
  },
  attack_fingerprint_action_hint: {
    block: "建议立即封禁该攻击来源",
  },
  attack_fingerprint_kind: {
    web_probe: "Web 漏洞探测模式",
    ssh_bruteforce: "SSH 暴力破解模式",
    host_process: "主机可疑进程行为",
    host_persistence: "主机持久化驻留行为",
  },
  attack_fingerprint_verdict: {
    unknown: "尚未人工确认",
    benign: "已人工标记为误报/正常",
    malicious: "已人工确认为恶意攻击",
  },
  baseline_drift_tier: {
    routine: "常规变更（低风险）",
    review: "需要人工复核",
    suspicious: "可疑变更（建议重点排查）",
    critical: "高危关键漂移",
  },
  baseline_review_action: {
    confirm_context_then_refresh: "先确认变更上下文，再刷新基线",
    review_change_before_refresh: "先复核变更原因，再决定是否刷新基线",
    investigate_before_refresh: "务必排查清楚后，再刷新基线",
    treat_as_incident_before_refresh: "先按潜在入侵事件取证排查，确认安全前勿刷新基线",
  },
  change: {
    file_created: "新增文件",
    file_modified: "文件内容/权限被修改",
    file_deleted: "文件被删除",
    persistence_created: "新增开机自启/定时任务项",
    persistence_modified: "自启/定时任务配置被修改",
    user_created: "新增系统用户",
    user_modified: "用户账号属性被修改",
    user_uid_changed_to_zero: "用户 UID 被提升为 0 (Root 等效权限)",
    listening_socket: "新增网络监听端口",
    listening_socket_owner_changed: "监听端口所属进程发生更换",
  },
  dynamic_udp_reason: {
    new_dynamic_service_identity: "出现新的动态 UDP 服务身份",
  },
  exposure_kind: {
    ssh_private_key_over_permissive: "SSH 私钥文件权限过宽（其他本地用户可读）",
    webroot_sensitive_credential: "Web 公开目录下存在敏感凭据文件 (.env/.pem/.key/.git/.svn)",
    ssh_private_key_unencrypted: "存在未设置保护口令的 SSH / PuTTY 明文私钥",
  },
  firewall_status: {
    active: "已启用",
    inactive: "未启用",
    unknown: "未知",
  },
  log_source: {
    "journalctl:ssh": "journalctl:ssh（systemd SSH 服务日志）",
    auth_log: "系统认证日志 (auth.log)",
    secure_log: "系统安全日志 (secure)",
    syslog: "系统日志 (syslog)",
  },
  match_source: {
    argv_json: "进程启动参数 (argv)",
    cmdline: "命令行内容",
    exe_path: "可执行文件路径",
    name: "进程名称",
  },
  method: {
    password: "密码认证（Password）",
    publickey: "SSH 公钥认证（PublicKey）",
    keyboard_interactive: "交互式认证",
  },
  network_mode: {
    host: "host（直接共享宿主机网络，隔离较弱）",
    bridge: "bridge（默认容器桥接网络）",
    none: "none（禁用网络）",
  },
  outcome: {
    success: "成功",
    failure: "失败",
  },
  pid_mode: {
    host: "host（共享宿主机进程命名空间，可见宿主机全部进程）",
  },
  process_start_drift: {
    changed: "较上次扫描发生重启或启动时间戳变化",
  },
  report_period: {
    today: "今日",
    last24h: "过去 24 小时",
  },
  service_profile: {
    "configured high-risk service": "策略定义的高危暴露服务",
  },
  type: {
    cron: "Cron 定时任务",
    systemd: "systemd 服务/定时器",
    shell_profile: "Shell 登录启动脚本",
    ld_preload: "动态链接器 preload 劫持文件",
    ipv4: "IPv4",
    ipv6: "IPv6",
    file: "普通文件",
    dir: "目录",
    symlink: "符号链接 (Symlink)",
  },
  unified_risk_level: {
    critical: "严重 (Critical)",
    high: "高危 (High)",
    medium: "中危 (Medium)",
    low: "低危 (Low)",
    info: "信息提示 (Info)",
  },
};

const LIST_KEYS = new Set([
  "baseline_drift_downgrades",
  "baseline_drift_reasons",
  "behavior_profile_new_remote_ports",
  "command_features",
  "content_markers",
  "evidence_downgrades",
  "evidence_strengths",
  "probe_families",
  "probe_family",
  "response_profile",
  "response_profiles",
  "risk_features",
  "risk_reasons",
  "signals",
  "timeline_phases",
  "unified_risk_features",
]);

const LIST_TOKEN_ZH: Record<string, string> = {
  // evidence_strengths / evidence_downgrades tokens
  source_ip: "可溯源来源 IP",
  failure_count: "连续失败计数",
  request_count: "请求频次计数",
  error_count: "异常响应计数",
  detector_score: "检测器高风险评分",
  threat_intel: "命中外部威胁情报",
  attack_fingerprint: "命中攻击指纹",
  fingerprint_response_hint: "指纹策略建议拦截",
  active_response: "触发主动防御加权",
  process_identity: "进程身份与包归属依据",
  network_behavior: "异常网络出站行为",
  gpu_context: "GPU 计算进程上下文",
  anti_forensics: "疑似日志销毁/反取证",
  risky_log_target: "日志被重定向至高危路径",
  command_execution_intent: "命令含高危执行意图",
  package_activity_context: "近期存在软件包安装/更新（降噪）",
  unresolved_trusted_proxy: "未解析出受信任反向代理真实源（降权）",
  log_rotation_context: "存在正常的日志轮转归档文件（降噪）",
  // unified_risk_features tokens
  "severity:critical": "事件等级:严重",
  "severity:high": "事件等级:高危",
  "severity:medium": "事件等级:中危",
  "severity:low": "事件等级:低危",
  "severity:info": "事件等级:信息",
  "confidence:high": "置信度:高",
  "confidence:medium": "置信度:中",
  "confidence:low": "置信度:低",
  evidence_score: "证据权重评分加权",
  behavior_score: "本地行为基线评分加权",
  baseline_drift_score: "基线漂移评分加权",
  threat_intel_match: "命中威胁情报加权",
  attack_chain_stage_count: "多阶段攻击链关联加权",
  state_drift: "常规状态漂移自动降权",
  rootkit_context: "涉及 Rootkit 高危上下文",
  // web probe_families
  env_file: ".env 敏感配置暴露探测",
  git_exposure: ".git 源码仓库泄露探测",
  phpunit_eval_stdin: "PHPUnit eval-stdin 远程代码执行探测",
  cgi_shell_traversal: "CGI Shell 路径穿越尝试",
  command_injection: "命令注入攻击载荷",
  php_config_injection: "PHP 配置注入攻击载荷",
  lfi_file_read: "本地文件包含 (LFI) 读取探测",
  php_stream_wrapper: "PHP 伪协议流执行探测",
  java_jndi_injection: "Java JNDI 注入探测",
  ssrf_metadata: "云主机元数据 SSRF 探测",
  template_injection: "服务端模板注入 (SSTI) 探测",
  deserialization_probe: "反序列化漏洞探测",
  sql_injection: "SQL 注入探测",
  path_traversal: "目录路径穿越探测",
  phpmyadmin: "phpMyAdmin 管理后台探测",
  wordpress_admin: "WordPress 后台/漏洞探测",
  boaform: "Boa 嵌入式设备管理表单探测",
  actuator: "Spring Boot Actuator 端点探测",
  server_status: "Web 服务器状态页探测",
  generic_cgi: "通用 CGI 脚本探测",
  // response_profile
  successful_response: "返回成功响应 (2xx)",
  protected_response: "返回受保护响应 (401/403)",
  redirected_response: "返回重定向响应 (3xx)",
  missing_or_rejected: "返回不存在或拒绝 (404)",
  server_error: "返回服务端异常 (5xx)",
  unknown_response: "未知响应特征",
  // content markers
  assert_call: "assert 动态调用",
  base64_decode: "base64_decode 解码",
  cmd_exe: "cmd.exe 调用",
  dev_tcp: "/dev/tcp 网络重定向",
  eval_call: "eval 代码执行",
  long_base64: "超长 Base64 编码串",
  passthru: "passthru 命令执行",
  shell_exec: "shell_exec 命令执行",
  system_call: "system 系统命令调用",
  // notify/i18n.rs technical tokens
  "account file drift": "系统账号文件发生漂移",
  "baseline change detected": "检测到基线内容变更",
  "baseline drift finding": "基线漂移告警",
  "dynamic linker preload changed": "动态链接器 preload 配置变更",
  "dynamic UDP listener": "动态 UDP 监听端口",
  "executable state changed": "可执行文件状态变更",
  "large file size delta": "文件体积发生大幅变动",
  "listener owner changed": "监听端口所属进程发生更换",
  "local firewall context is present": "存在本机防火墙上下文",
  "managed service listener": "受系统管理的服务监听",
  "not publicly exposed": "未向公网暴露",
  "privileged account state changed": "特权账号状态变更",
  "public listener exposure": "存在公网监听暴露",
  "recent package manager activity": "近期存在软件包管理活动",
  "risk evidence attached": "已附加多维风险证据",
  "risk-scored suspicious traits present": "具备达到高危评分阈值的可疑特征",
  "security-sensitive drift": "安全敏感配置发生漂移",
  "service owner changed": "服务对应进程身份变更",
  anonymous_deleted_executable: "匿名或 memfd 内存态已删除可执行程序",
  command_execution_marker: "包含命令执行特征",
  "configured miner/scanner identity matched": "命中预置挖矿/扫描器特征",
  "deleted executable has a hidden basename outside standard runtime paths": "非常规目录中隐藏名称的已删除运行程序",
  "deleted executable is backed by memfd or an anonymous file": "运行中的已删除程序底层源自 memfd 或匿名文件",
  "deleted executable is running from a suspicious temporary directory": "从可疑临时目录运行且磁盘文件已被删除",
  "deleted executable process name is a shell": "已删除运行程序的进程名为 Shell",
  download_to_shell: "远程下载并直接送入 Shell 执行",
  "downloaded payload piped to shell": "下载的载荷通过管道交由 Shell 执行",
  dynamic_code_marker: "包含动态代码执行特征",
  encoded_command_execution: "编码混淆结合系统命令执行",
  encoded_dynamic_execution: "编码混淆结合动态代码执行",
  encoded_payload_marker: "包含编码混淆载荷特征",
  encoded_shell_payload: "包含经过编码混淆的 Shell 载荷",
  exec_bridge: "exec 进程替换桥接",
  "local user account": "本地系统用户账号",
  "privilege account change": "特权账号权限变更",
  "executable appears deleted while still running": "磁盘程序文件已被删除但进程仍在内存中运行",
  "executable is under a suspicious temporary directory": "可执行文件位于可疑临时目录",
  fd_bridge: "文件描述符 (FD) 重定向桥接",
  fd_duplication: "文件描述符重定向",
  "file integrity": "文件完整性",
  "file contains command-execution style markers": "文件包含命令执行特征函数",
  "file contains dynamic code execution markers": "文件包含动态代码执行特征",
  "file contains encoded-payload markers": "文件包含编码混淆特征",
  hidden_executable_name: "点开头隐藏命名可执行文件",
  hidden_nonstandard_executable: "非常规路径隐藏可执行文件",
  hidden_suspicious_script: "隐藏可疑脚本文件",
  "inline script uses socket APIs, fd duplication, and a shell target": "单行内联脚本组合使用 Socket、FD 重定向与交互式 Shell（典型反弹 Shell）",
  inline_interpreter: "内联解释器调用",
  interactive_shell: "交互式 Shell 会话",
  kernel_thread_masquerade: "进程名伪装成内核线程",
  known_bad_tool: "命中已知高危攻击/挖矿工具",
  local_behavior_first_seen: "本地进程行为画像首次出现",
  local_behavior_new_remote_ports: "本地行为画像出现新增异常远端端口",
  local_behavior_public_fanout_drift: "本地行为画像公网外联扩散数漂移",
  "local behavior profile observed remote ports not seen in the matured process profile": "该进程访问了成熟行为基线中从未出现过的远端端口",
  "local behavior profile observed a public outbound fanout above the matured process profile": "该进程的公网外联目标数显著超出成熟基线",
  "process identity has not yet appeared in the local behavior profile": "该进程身份尚未出现在本地安全行为画像中",
  large_encoded_web_script: "Web 脚本包含大段编码混淆内容",
  "listener owner changed from baseline": "监听端口归属进程偏离基线",
  many_socket_fds: "持有大量 Socket 文件描述符",
  "marker appears in a script-like file under a web path": "可疑代码特征出现在网站目录脚本文件中",
  "miner or scanner indicator": "挖矿或端口扫描器特征",
  "network channel is bridged directly into a shell execution target": "网络通信通道被直接桥接到 Shell 执行",
  "network channel is bridged into a system command runner": "网络通信通道被桥接到系统命令执行器",
  "network command allocates a TTY for an interactive shell": "网络命令分配伪终端 (TTY) 以维持交互式 Shell",
  "network execution bridge": "网络命令执行桥接",
  network_execution_bridge: "网络命令执行桥接",
  "network shell bridge": "网络 Shell 桥接",
  network_channel: "建立网络通信通道",
  persistence: "持久化机制",
  "plain shell wrapper": "普通 Shell 包装脚本",
  privileged_suspicious_process: "高权限可疑进程",
  "process current working directory is under a suspicious temporary path": "进程当前工作目录位于可疑临时路径",
  "process executable has a hidden basename": "进程可执行文件采用隐藏文件名",
  "process executable is under a configured web root": "进程直接从网站根目录启动",
  "process has established outbound connections to public addresses": "进程已建立对公网 IP 的出站连接",
  "process identity matches a configured miner or scanner tool": "进程特征命中挖矿或扫描工具清单",
  "process owns many socket file descriptors": "进程持有异常多数量的 Socket 句柄",
  "process owns socket file descriptors": "进程持有活跃 Socket 句柄",
  process_start_drift: "进程启动时间戳偏移",
  public_outbound_connections: "存在公网出站连接",
  shell_process: "Shell 进程",
  shell_target: "指向 Shell 执行目标",
  shell_wrapper: "Shell 包装器",
  socket_activity: "活跃 Socket 网络活动",
  socket_api: "调用底层 Socket API",
  "startup command decodes payload data before shell execution": "自启项在执行 Shell 前进行编码载荷解码",
  "startup command downloads data and pipes it to a shell": "自启项远程下载文件并管道交由 Shell 执行",
  "startup command references a temporary executable path": "自启项引用临时目录下的程序文件",
  "suspicious markers appear in a hidden file": "隐藏文件中包含可疑恶意代码特征",
  suspicious_cwd: "可疑工作目录",
  "suspicious executable path": "可疑可执行文件路径",
  sustained_high_cpu: "CPU 占用持续处于高位",
  system_bridge: "系统命令执行桥接",
  "systemd ExecStart does not appear to match the listener executable": "systemd ExecStart 与实际监听进程路径不一致",
  systemd_execstart_mismatch: "systemd ExecStart 与监听进程不匹配",
  "temporary executable path": "位于临时目录的可执行文件",
  "temporary path": "位于临时路径",
  temporary_path: "位于临时路径",
  temporary_deleted_executable: "位于临时目录且已删除的可执行文件",
  runtime_executable_path: "运行自运行时状态路径 (/run 等)",
  temporary_executable_path: "运行自临时路径 (/tmp 等)",
  configured_suspicious_executable_path: "位于策略指定的可疑路径",
  deleted_runtime_executable_path: "位于运行时路径但磁盘文件已删除",
  deleted_temporary_executable_path: "位于临时路径但磁盘文件已删除",
  deleted_configured_suspicious_executable_path: "位于可疑路径且磁盘文件已删除",
  privileged_runtime_process: "以 Root 特权运行于运行时状态路径",
  "executable is under a runtime state path": "可执行文件位于系统运行时目录",
  "executable is under a common temporary staging directory": "可执行文件位于常见临时落地目录 (/tmp 等)",
  "executable is under a configured suspicious directory": "可执行文件位于配置监控的高风险目录",
  "deleted executable is under a runtime state path": "已删除的可执行文件源自系统运行时目录",
  "deleted executable is under a common temporary staging directory": "已删除的可执行文件源自常见临时落地目录",
  "deleted executable is under a configured suspicious directory": "已删除的可执行文件源自高风险监控目录",
  "runtime path process is running with effective root privileges": "运行时目录下的进程正以 Root 权限执行",
  tty_allocation: "分配交互式伪终端 (TTY)",
  "userland process name resembles a kernel thread": "用户态进程名伪装成内核线程",
  web_command_execution: "Web 服务发起系统命令执行",
  web_path_executable: "网站目录下的可执行文件",
  web_script_context: "Web 脚本运行上下文",
  "/dev/tcp is combined with an interactive shell and fd redirection": "/dev/tcp 与交互式 Shell 及文件描述符重定向组合（典型 Bash 反弹 Shell）",
  "authorized_keys is writable by group or other users": "authorized_keys 对同组或其他本地用户可写",
  "authorized_keys symlink points to a risky target": "authorized_keys 软链接指向了高风险目标",
  risky_authorized_keys_symlink: "authorized_keys 为高风险软链接",
  unsafe_authorized_keys_permissions: "authorized_keys 文件权限过于宽松",
  // GPU tokens
  gpu_compute_process: "GPU 计算进程",
  gpu_deleted_executable: "磁盘已删除的 GPU 计算程序",
  gpu_anonymous_executable: "匿名 GPU 可执行文件",
  gpu_temporary_executable: "位于临时路径的 GPU 计算程序",
  gpu_runtime_executable_path: "位于运行时路径的 GPU 计算程序",
  gpu_temporary_executable_path: "位于临时路径的 GPU 计算程序",
  gpu_configured_suspicious_executable_path: "位于可疑目录的 GPU 计算程序",
  "GPU compute executable is under a runtime state path": "GPU 计算程序位于系统运行时目录",
  "GPU compute executable is under a common temporary staging directory": "GPU 计算程序位于临时落地目录",
  "GPU compute executable is under a configured suspicious directory": "GPU 计算程序位于高风险监控目录",
  known_gpu_miner_identity: "已知 GPU 挖矿工具特征",
  mining_pool_remote_port: "连接已知矿池服务端口",
  gpu_network_execution_bridge: "GPU 进程伴随网络命令执行桥接",
  gpu_hidden_executable_name: "隐藏文件名的 GPU 计算程序",
  gpu_public_outbound_connections: "GPU 进程发起公网出站连接",
  gpu_sustained_high_cpu: "GPU 进程伴随持续高 CPU 占用",
  gpu_high_utilization: "GPU 利用率异常偏高",
  gpu_high_power_draw: "GPU 功耗持续处于高负载",
  gpu_high_utilization_mining_port_cluster: "GPU 高利用率且直连矿池端口",
  gpu_high_utilization_suspicious_identity_cluster: "GPU 高利用率且进程身份可疑",
  hidden_gpu_process_with_public_outbound: "隐藏 GPU 进程伴随公网外联",
  "gpu mining indicator": "GPU 算力挖矿风险指标",
  // timeline phases
  recon: "信息探测/踩点",
  initial_access: "初始访问尝试",
  execution: "可疑命令/载荷执行",
  privilege_escalation: "权限提升",
  credential_access: "凭据访问",
  lateral_movement: "内网横向移动",
  network_exposure: "端口/服务暴露",
  defense_evasion: "防御规避/清痕",
  command_and_control: "命令控制/反弹隧道",
  impact: "数据窃取/清痕破坏",
  discovery: "内网/资产发现",
  exfiltration: "数据外传",
  // V4.1 Linux deep-defense features
  privilege_noninteractive_shell: "非交互式提权执行 Shell 命令",
  sudo_stdin_password: "sudo 通过标准输入 (-S) 注入密码提权",
  pve_guest_exec: "PVE 宿主机调用 qm guest exec 向虚拟机执行命令",
  vm_disk_snapshot_exfil: "创建/挂载虚拟机 LVM 磁盘快照（疑似离线窃盘）",
  offline_credential_read: "直接提取数据库文件/shadow/私钥凭据",
  audit_credential_archive: "打包敏感密钥、凭据库或战利品归档",
  audit_bulk_db_dump: "批量导出数据库表结构或内容",
  cron_log_truncation: "计划任务定期清空/截断日志（反侦察清痕）",
  raw_ip_forged_host_download: "裸 IP 直连并伪造 Host 头远程下载执行",
  svn_exposure: "SVN 源码元数据 (.svn/wc.db) 泄露探测",
};

const ADVICE_ZH: Record<string, string> = {
  // Impacts (all extracted from detectors & v2)
  "A chain of related signals is more suspicious than each signal in isolation.":
    "多个风险信号在相近时间窗口内形成因果关联链，其恶意概率显著高于孤立的单一告警。",
  "A high-volume attack or scan burst was blocked by the local firewall.":
    "短时间内的大量高危扫描或爆破攻击已被本机防火墙主动拦截。",
  "A missing authentication log can hide login, brute-force, or privilege-escalation evidence.":
    "系统认证日志缺失可能掩盖非法登录、密码爆破或提权留下的审计痕迹。",
  "A new listening service can increase the host exposure surface.":
    "主机新增网络监听端口会扩大攻击暴露面；若未设防或存在漏洞，可能被外部扫描利用。",
  "A password guess, credential stuffing attempt, or reused credential may have succeeded.":
    "同一来源 IP 在短时间多次尝试密码爆破后成功登录，攻击者可能已猜中密码或命中撞库凭据。",
  "A service owner change can be normal after upgrades, but it can also indicate service hijacking.":
    "服务端口背后的进程变化可能是正常软件升级，但也可能意味着原服务进程被恶意替换或劫持。",
  "Abrupt log truncation can indicate post-intrusion cleanup or anti-forensics.":
    "关键安全日志体积突然大幅缩水，往往意味着入侵者在清理痕迹（Anti-Forensics）以隐藏入侵行为。",
  "Attackers often bind backdoors or webshell launchers to normal-looking public ports.":
    "攻击者常将后门或命令控制程序伪装并绑定在看似正常的公网监听端口上以绕过检查。",
  "Authentication or login evidence may be hidden from normal log review.":
    "日志被重定向到黑洞设备（如 /dev/null）或临时路径后，正常日志审计将无法记录认证或异常行为。",
  "Changes to identity, sudo, SSH, cron, or systemd files may affect persistence or privilege.":
    "系统账号、sudo 提权配置、SSH 公钥、定时任务或 systemd 服务的变更会直接影响持久化后门与系统最高权限。",
  "Non-interactive privileged commands are common in automation but can also indicate post-login execution.":
    "非交互式提权执行常见于运维自动化脚本，但也常被入侵者在突破外围后用于免交互自动提权。",
  "Non-interactive privileged commands are common in automation but can also indicate post-login execution or scripted password-reuse privilege escalation.":
    "非交互式提权执行常见于自动化运维，但也可能是攻击者通过脚本或密码复用发起的免交互提权。",
  "Over-permissive private keys or exposed webroot credential files can leak SSH access, database passwords, or API tokens without reading exploit payloads.":
    "私钥权限过宽或网站根目录残留 .env/.pem/.git 等凭据文件，会让未授权访问者无需任何漏洞利用即可直接获取 SSH 密钥、数据库密码或 API 密钥。",
  "Password SSH login is more exposed to credential stuffing and brute force.":
    "允许 SSH 密码登录会持续暴露在全网自动化暴力破解与撞库扫描风险之下。",
  "Public exposure of admin or database services can lead to compromise if authentication or patching is weak.":
    "数据库、容器或后台管理端口直接暴露在公网，若认证强度不足或存在未修复漏洞，极易被扫描接管。",
  "Renamed or lightly disguised malware may avoid simple command-line signatures.":
    "攻击者常通过重命名二进制或轻度混淆方式运行挖矿或木马程序，以躲避简单的特征码查杀。",
  "Repeated failures may indicate active SSH password guessing.":
    "短时间内出现大量登录失败，说明有自动化扫描器或攻击者正在对当前主机发起 SSH 密码暴力猜测。",
  "Root SSH access bypasses per-user accountability and increases blast radius.":
    "允许 Root 直接通过 SSH 登录会绕过普通账号的分级操作审计；一旦凭据或密钥泄露，攻击者可直接获得宿主机完全控制权。",
  "Sensitive file activity can indicate persistence, credential changes, privilege changes, or web payload deployment.":
    "短生命周期的敏感文件写入或权限变更，可能用于植入持久化后门、窃取修改凭据、提权或投递 WebShell。",
  "Short-lived network execution commands may finish before procfs polling can observe them.":
    "短命网络执行命令往往在常规轮询采集前即已完成退出，容易规避普通进程快照检查（本次由审计/行为捕获）。",
  "The file may allow remote command execution if reachable by a web server.":
    "一旦该脚本或可执行文件能被 Web 服务器解析或访问，外部攻击者即可直接触发远程代码执行 (RCE)。",
  "The host may run attacker-controlled code automatically after reboot or login.":
    "系统开机启动项、定时任务或初始化配置已被修改，重启或用户登录时可能自动触发未知或恶意代码。",
  "This may indicate active remote command execution when the process is not expected.":
    "若该行为不在预期业务或运维范围内，则高度疑似正在发生反弹 Shell 或远程命令执行入侵。",
  "UID 0 grants root-equivalent privileges and is a common persistence technique.":
    "UID 0 代表与 Root 完全等效的系统最高权限；为其他账号赋予 UID 0 是极隐蔽的常见持久化提权后门手段。",
  "Unexpected GPU compute activity can indicate cryptomining or GPU resource abuse.":
    "预期外的 GPU 算力高负载进程通常意味着主机正被植入 GPU 挖矿木马或遭到算力劫持滥用。",
  "Unexpected SSH keys can grant persistent remote access.":
    "非管理员授权添加的 SSH 公钥可让攻击者长期、静默且免密地随时远程登录这台主机。",
  "Unexpected miner or scanner processes can indicate resource abuse, reconnaissance, or post-compromise tooling.":
    "非预期的挖矿程序或扫描工具常表明主机已被用于算力盗用，或被当作跳板机向周边网络开展横向探测。",
  "Unsafe SSH key file state can let another local user plant or replace SSH keys.":
    "SSH 授权密钥文件权限过宽或指向不安全软链，允许同主机其他低权限用户恶意篡改或植入其公钥，进而造成提权横向。",

  // Recommendations (all extracted from detectors, drift.rs, advice.rs, scanner.rs, report.rs, service_profile.rs)
  "Audit recent SSH logins and remove unknown keys if the state was not intentional.":
    "立即审计近期 SSH 登录记录，若非预期变更，请移除 authorized_keys 中来历不明的公钥条目。",
  "Avoid authorized_keys symlinks to temporary, world-writable, or null-device paths.":
    "禁止将 authorized_keys 设置为指向临时目录、全局可写目录或 /dev/null 等高风险目标的软链接。",
  "Bind the service to localhost or VPN-only interfaces unless public access is required.":
    "除非确需公网访问，否则请将该服务仅绑定在 127.0.0.1（本机回环）或受信任的内网组网网卡上。",
  "Capture process details and network connections before termination.":
    "在终止可疑进程前，请先留存完整的进程命令行、PID、父子关系与当前网络连接列表，便于事后溯源。",
  "Capture process metadata before killing it: pid, parent, executable hash, cwd, sockets, and cgroup.":
    "在查杀进程前，请先记录其关键取证元数据：PID、父进程、文件哈希、工作目录、活跃连接和容器 cgroup。",
  "Check authentication history around the event window.":
    "回溯检查告警发生前后时间窗口内的系统认证与 SSH 登录记录。",
  "Check executable package ownership and recent deployment or package-manager logs.":
    "检查可执行文件的系统软件包归属情况，并对照近期的代码发布或包管理（apt/yum）更新日志。",
  "Check for any successful login from the same source.":
    "核查同一来源 IP 在近期是否出现过任意一次成功登录记录（防止已发生爆破撞库突破）。",
  "Check rotated logs, journal entries, shell history, and remote login records for the same time window.":
    "交叉检查同一时间段的轮转归档日志、systemd journal 日志、命令历史以及远程登录审计记录。",
  "Check service logs because one or more scans failed.":
    "检查防护代理自身服务日志，排查部分轮次安全扫描失败的具体原因。",
  "Check the sibling Tailscale node immediately for compromise and revoke its key in the Tailscale Admin Console.":
    "请立即核查发起尝试的同组网关联节点是否已被攻陷，必要时在组网控制台吊销该节点密钥或调整 ACL。",
  "Check whether SSH failures were followed by a successful login.":
    "重点确认在同一来源 IP 的大量失败尝试之后，是否伴随出现过一次成功登录。",
  "Check whether the referenced executable lives in temporary or web-writable paths.":
    "核查被引用的可执行程序是否存放于 /tmp、/dev/shm 或 Web 可写目录等异常落地路径。",
  "Check whether the source IP later had a successful login.":
    "核查该来源 IP 在攻击尝试之后是否成功登录过目标主机。",
  "Check whether the web server can execute this file.":
    "检查 Web 服务配置，确认 Nginx/Apache/PHP 等组件是否具备执行或解析该文件的权限。",
  "Compare affected binaries and package integrity from trusted media if compromise is suspected.":
    "若怀疑系统文件已被替换，请对照官方软件包校验值（dpkg -V / rpm -V）或可信离线介质核对二进制完整性。",
  "Compare the change with package logs or planned maintenance notes before refreshing the baseline.":
    "对照系统软件包更新记录或计划内运维变更单，确认无误后再刷新基线。",
  "Compare the changed file with package-manager logs and administrator activity.":
    "对比包管理器安装日志与近期管理员操作记录，确认文件变更为预期维护动作。",
  "Compare the executable with package ownership and service manager metadata before refreshing the profile.":
    "在刷新服务画像基线前，先通过 dpkg/rpm 与 systemd 服务元数据核实当前程序是否属于官方合法变更。",
  "Confirm the account was created intentionally.":
    "请管理员核实该系统账号是否确为业务部署或运维管理有意创建。",
  "Confirm the file was deployed intentionally.":
    "核对发布或配置记录，确认该文件是否由合法业务部署主动写入。",
  "Confirm the login source and time with the expected administrator.":
    "向相关管理员核实本次登录的来源 IP、地区与登录时间是否与本人操作一致。",
  "Confirm the login source, account, and time are expected.":
    "核对本次登录的源地址、目标账号及发生时间是否均处于预期管理员运维活动范围内。",
  "Confirm the owning process, service manager unit, and firewall exposure for the listener.":
    "确认该监听端口所属的真实进程、对应的 systemd 服务单元以及对外防火墙放行策略。",
  "Confirm the service is intended to be internet-facing.":
    "核实该端口所承载的服务是否确实需要直接面向公网开放。",
  "Confirm the service owner, executable path, and firewall exposure before refreshing the service profile baseline.":
    "确认监听服务的所属进程、可执行文件路径以及防火墙隔离策略符合安全预期后，再更新服务画像基线。",
  "Confirm the service replacement was planned.":
    "核实该监听端口背后的进程更替是否源自计划内的软件升级或配置重载。",
  "Confirm the session, parent process, and operator identity around this audit record.":
    "核查本条审计记录对应的登录会话、父进程调用链及发起操作的操作员身份。",
  "Confirm whether logrotate or logging configuration intentionally moved this file.":
    "核查是否因系统 logrotate 日志轮转策略或日志配置调整导致该文件被移动或重置。",
  "Confirm whether the binary was intentionally installed and scheduled by an administrator.":
    "核实该定时或自启调用的二进制程序是否确由管理员有意安装并配置启动。",
  "Confirm whether this GPU workload was started by an authorized user or scheduler.":
    "核对调度平台与操作日志，确认该 GPU 计算任务是否由授权用户或正常算力作业启动。",
  "Correlate this activity with package updates, deployment actions, SSH sessions, and process ancestry.":
    "将本次变更与同时间段的包更新、部署发布、SSH 会话及进程父链进行关联排查。",
  "Correlate this change with package updates or administrative activity.":
    "对照近期的系统包更新记录与管理员运维记录，判断本次变更是否属于正常维护。",
  "Correlate with file changes and process anomalies around the same time.":
    "关联排查同时间窗口内的文件改动记录与可疑进程活动。",
  "Disable PermitRootLogin unless a documented operational need exists.":
    "建议在 /etc/ssh/sshd_config 中设置 PermitRootLogin no（或至少 prohibit-password）以禁止 Root 直接远程密码登录。",
  "Disable direct root SSH login if it is not required.":
    "若非强业务需求，请尽快禁用 Root 账号直接 SSH 远程登录，改用普通账号登录后再 sudo 提权。",
  "Disable unknown UID 0 accounts after preserving evidence.":
    "在留存 /etc/passwd 及关联审计证据后，立即锁定或删除未知的 UID 0 特权账号。",
  "Do not refresh the baseline until the changed resource, owner, and related process/network evidence are understood.":
    "在彻底查清资源变更原因、归属权以及关联进程和网络活动前，切勿盲目刷新基线。",
  "Drop --privileged and high-risk CapAdd flags; mount only least-privilege application subdirectories.":
    "立即移除不必要的 --privileged 特权模式及高危内核能力（CapAdd），仅按最小权限挂载应用所需的具体子目录。",
  "Enforce Tailscale ACL port restrictions so compromised siblings cannot reach this port.":
    "在 Tailscale 管理面板配置精细化 ACL 访问策略，阻断已被入侵或未授权的同伴节点访问当前高危端口。",
  "Ensure containers do not run privileged or mount docker.sock unnecessarily.":
    "检查所有容器编排配置，确保普通业务容器不开启 --privileged，也不随意挂载宿主机的 /var/run/docker.sock。",
  "Ensure fail2ban or equivalent throttling is active if password login remains enabled.":
    "如确需临时保留 SSH 密码登录，务必确保 Fail2ban 或 LiteGuard 主动防御/登录限流策略已开启生效。",
  "If malicious, isolate the host from outbound traffic before removing persistence.":
    "若确认为恶意入侵，请在清理持久化后门前先切断主机异常外联出站流量，防止攻击者感知并破坏。",
  "If no maintenance explains it, inspect journal logs, rotated files, SSH sessions, and persistence locations.":
    "若无计划内运维操作能够解释该变更，请排查 journal 系统日志、轮转日志、SSH 登录会话及自启持久化位置。",
  "If this was not an administrative action, preserve audit logs before cleanup.":
    "若本次操作并非预期管理员行为，请在开展清理前完整导出并保留系统审计日志。",
  "If unauthorized access is confirmed, rotate SSH credentials and review authorized_keys.":
    "一旦确认存在未授权登录，立即轮换相关 SSH 密码与密钥，并逐条审查所有用户的 authorized_keys。",
  "If unauthorized, preserve process and network evidence before terminating the workload.":
    "若确认为未授权算力占用，在强行终止任务前请先保存进程参数、镜像路径及矿池连接等证据。",
  "If unauthorized, preserve the file, process, and audit/eBPF evidence before cleanup.":
    "若非授权操作，在删除文件前先提取样本哈希、关联进程详情与系统审计/eBPF 记录用于溯源。",
  "Immediately confirm whether the successful login was expected.":
    "请立即核实该次高危后的成功登录是否属于合法管理员操作（最高优先级）。",
  "Inspect log burst source and ensure high-severity alerts remain prioritized.":
    "排查日志突增来源，确保高危告警不受限流影响仍能被优先捕获与上报。",
  "Inspect preload entries and verify every referenced library.":
    "逐行检查 /etc/ld.so.preload 列表内容，核实其中引用的每一个共享动态库 (.so) 是否可信。",
  "Inspect the executable hash, parent process, and file owner.":
    "核对目标可执行文件的哈希指纹、父进程来源及文件属主属组权限。",
  "Inspect the key owner and fingerprint before trusting the change.":
    "在采信该公钥变更前，务必向对应人员核对 SSH 公钥指纹与归属身份。",
  "Inspect the matched file and verify whether the YARA rule is appropriate for this host.":
    "打开并审查命中告警的文件内容，判断对应的 YARA 检测规则是否适配本机业务（排除业务脚本误报）。",
  "Inspect the originating process binary and cmdline before restarting services.":
    "在尝试重启相关服务之前，先查清原发起进程的程序实体位置与完整命令行参数。",
  "Inspect the startup entry and verify it was added by an administrator or package update.":
    "逐项审查变更的启动/计划任务内容，核对是否由管理员手工添加或随软件包自动配置。",
  "Isolate network access if the process is unauthorized.":
    "若确认进程未经过授权，立即通过防火墙阻断其出站及入站网络访问，隔离控制通道。",
  "Isolate servers via Tailscale ACLs so nodes cannot freely SSH into each other or your home NAS.":
    "通过 Tailscale ACL 隔离服务器访问权限，避免单台 VPS 失陷后被攻击者直接 SSH 横向渗透其他服务器或内网 NAS。",
  "Isolate this node immediately in Tailscale ACLs (restrict tag:vps access to tag:nas / home subnets).":
    "请立即在 Tailscale ACL 中收敛本节点的访问范围，严格限制公网节点对内网节点或关键子网的互访权限。",
  "Keep baselines current only after confirming reported drift is legitimate.":
    "仅在确认已上报的全部基线漂移均属于合法运维操作后，再执行基线刷新动作。",
  "Move .env/.pem/.key/.git files outside the public web root or block access in your reverse proxy, then rotate any exposed credentials.":
    "立即将 .env、.pem、.key、.git 等凭据目录移出 Web 公开根目录（或在反代配置中禁止访问），并立刻轮换所有已暴露的凭据密钥。",
  "Move uploads outside executable paths where possible.":
    "尽量将用户上传目录独立配置在禁止脚本/二进制执行的静态路径中，阻断传马运行。",
  "Never ignore unreadable logs; verify journald/auth.log access for the service user.":
    "切勿忽视日志无权读取的报错，请核查防护代理服务账号对 journald 及 auth.log 的读取权限。",
  "Patch or disable the targeted web component if the probe matched a real route.":
    "若探测请求命中了真实存在的站点路由或组件，请尽快为对应 Web 应用打上安全补丁或下线暴露接口。",
  "Prefer bridge networking with explicit port mapping and isolated PID namespace unless host mode is strictly required.":
    "除非有强性能/网络要求，否则应使用桥接网络（配合显式端口映射）及独立 PID 命名空间，保持容器安全隔离。",
  "Prefer key-based SSH authentication and disable password login when practical.":
    "强烈建议全面启用 SSH 密钥认证，并在确认密钥登录正常后关闭 PasswordAuthentication。",
  "Prefer key-based authentication and disable password login when operationally feasible.":
    "在业务与运维条件允许的情况下，优先启用公钥认证并关闭 SSH 密码登录。",
  "Preserve command line, executable, and parent process evidence.":
    "处置前先记录完整命令行、可执行文件路径和父进程树，避免关键溯源信息丢失。",
  "Preserve evidence before stopping or removing the process.":
    "终止或清除可疑进程之前，务必优先保留其二进制样本及网络/命令行取证信息。",
  "Preserve file and surrounding timestamps before reverting suspicious changes.":
    "回滚可疑文件篡改前，请备份该文件并记录其完整的 MACB 时间戳以供审计。",
  "Preserve logs and process metadata if the chain includes execution, persistence, or anti-forensics.":
    "若该攻击链已涉及命令执行、持久化植入或清理日志操作，请在处置前全面保存系统日志与进程取证元数据。",
  "Preserve process and network evidence before terminating suspicious workloads.":
    "终止可疑任务或进程之前，请先行采集并导出进程参数及网络连接证据。",
  "Preserve process and socket evidence before stopping the service.":
    "在停止异常网络服务前，请先保留对应的监听进程身份与 Socket 连接快照。",
  "Preserve process evidence before stopping it if it is unexpected.":
    "如确认该进程非业务预期运行，请先抓取其进程画像证据再行强杀停止。",
  "Preserve the disk image or log directory before further cleanup if compromise is suspected.":
    "一旦高度怀疑系统已被攻陷，在做大规模系统清理之前建议先行留存磁盘快照或完整 /var/log 目录。",
  "Preserve the file and surrounding timestamps before reverting suspicious changes.":
    "在还原或覆盖可疑文件改动之前，先备份原始样本并留存其精确文件时间戳。",
  "Preserve the file before removing unknown startup entries.":
    "删除来历不明的开机自启项前，先对其引用的文件及脚本内容进行归档留证。",
  "Quarantine only after confirming it is not legitimate application code.":
    "请先排查排除正常业务框架或合法脚本可能，确认非正常代码后再执行隔离或清除。",
  "Refresh the baseline after approved service changes.":
    "在经过审核批准的正常服务升级或端口调整后，请及时刷新对应的服务与端口基线。",
  "Refresh the service profile only after confirming the change is expected.":
    "只有在彻底确认监听端口与进程变更符合业务升级预期时，才刷新服务画像基线。",
  "Remove unknown keys and rotate credentials if unauthorized access is suspected.":
    "清理 authorized_keys 中的未知公钥；如怀疑已被非授权访问，请立即更换密码与关联凭据。",
  "Restore the log path to a regular file owned by the expected system account.":
    "将异常日志路径恢复为归属于对应系统日志账户（如 root/syslog）的常规文件，并重启日志守护进程。",
  "Restrict access with firewall rules when public exposure is not required.":
    "如该服务仅限内网或指定客户端使用，请立即通过防火墙（如 UFW/iptables/安全组）封堵公网访问。",
  "Restrict this container UI/API carefully or move it behind a read-only docker-socket-proxy; avoid exposing its port directly to the public Internet.":
    "严格保护该挂载 docker.sock 的管理容器访问权限，避免直接向公网裸奔暴露其面板/API 端口；推荐前置带认证的反向代理或使用只读的 docker-socket-proxy。",
  "Review CPU usage, outbound connections, parent process, file owner, and package provenance.":
    "全面复核进程的 CPU 负载、外联 IP/端口、父进程树、文件属主以及所属软件包来源。",
  "Review SSH exposure, fail2ban or firewall rules, and account lockout policy.":
    "审视 SSH 暴露面（是否改用非标准端口/内网访问）、防火墙/Fail2ban 限流规则以及账号锁定阈值策略。",
  "Review commands, SSH keys, sudo activity, and file changes after the login.":
    "重点追踪该次高危登录发生后同一时间段内的命令执行记录、authorized_keys 变动、sudo 提权日志和敏感文件变更。",
  "Review executable provenance, parent process, GPU memory use, and outbound destinations.":
    "核查该程序文件的编译/安装包出处、父进程链路、显存占用明细以及所有公网外联目标地址（核实是否直连矿池）。",
  "Review firewall actions with `vs blocks list --no-verify` and unblock trusted IPs if needed.":
    "可在节点执行 `vs blocks list --no-verify` 查看近期主动封禁明细；如有误封可信 IP，可及时解封并加入白名单。",
  "Review how the process was launched.":
    "追踪分析该进程最初是如何、由哪个上游父进程或服务启动拉起的。",
  "Review login.":
    "复核本次登录记录的来源、账号与操作行为。",
  "Review recent SSH logins, sudo activity, and persistence locations from a trusted session.":
    "通过可信管理员会话全面排查近期的 SSH 登录流水、sudo 操作日志以及系统自启/定时任务持久化目录。",
  "Review recent commands and SSH key ownership if the login is unexpected.":
    "若该登录不在预期之内，请排查近期执行的 Shell 命令并核对 ~/.ssh 目录下的全部授权公钥归属。",
  "Review related findings and incidents before taking destructive action.":
    "在执行停服、删文件等不可逆处置动作前，先综合查看当前节点其余关联告警与攻击链事件。",
  "Review surrounding audit records with the same msg/session id and inspect persistence locations.":
    "结合同一审计消息 ID / 会话 ID 检索上下游关联记录，并同步检查系统持久化位置防止驻留。",
  "Review the account diff and correlate it with administrative activity.":
    "核对系统账号配置的前后变更差异，并与运维后台及管理员操作活动进行比对。",
  "Review the changed resource and approve the baseline only after confirming ownership and intent.":
    "审阅变更资源的详细证据，确保已核实其归属方与变更意图之后，再批准刷新基线。",
  "Review the command target and network destination.":
    "重点检查该命令所要操作的具体目标及对应的远端网络地址/端口。",
  "Review the current executable path and service unit.":
    "核对当前正在监听服务的实际程序路径及其对应的 systemd 服务单元定义。",
  "Review the file diff from a trusted shell session.":
    "通过安全可信的终端会话核对文件内容的前后详细差异 (diff)。",
  "Review the login source.":
    "核对本次登录的来源 IP 及地理位置归属是否可信。",
  "Review the related source, process, file, and persistence evidence before approving baseline changes.":
    "在确认批准基线变更之前，先串联检查关联的源 IP、进程链、文件变更及持久化迹象。",
  "Review web and SSH logs around the same scan window before widening allowlists.":
    "如需将某 IP 加入放行白名单，请先全面复查其在相近时间窗口内的 Web 与 SSH 日志，确保并非漏网扫描源。",
  "Review web logs and deployment history for the file.":
    "检索网站访问日志以及近期业务版本发布/CI-CD 记录，确认该文件的写入与访问来源。",
  "Review web access and error logs for the same source IP and URI family.":
    "排查同一来源 IP 在同一时间段内发起的所有 Web 正常访问日志与错误响应轨迹。",
  "Review whether any probe path returned a successful or protected response.":
    "重点检查本轮漏洞探测中是否有任何敏感路径返回了 200 (成功) 或 401/403 (存在接口) 状态码。",
  "Rotate credentials if compromise is confirmed.":
    "一旦确认为账号或主机已被突破，请立即轮换相关密码、SSH 密钥及机器上保存的所有业务/数据库密钥。",
  "Rotate credentials if the login is unexpected.":
    "若无法确认该次登录属于合法管理员行为，请立即重置或轮换相关账号密码及 SSH 密钥。",
  "Rotate the affected account credentials if the login is not expected.":
    "如确认本次密码登录非预期操作，请立刻修改或轮换受影响用户的认证凭据。",
  "Run `vps-sentinel doctor` to verify log paths and read permissions.":
    "在受控主机上运行诊断命令检查系统日志路径与代理服务读取权限是否正常。",
  "Run `vs blocks list --no-verify` on the server to review blocked IPs and reasons.":
    "可在节点服务端执行 `vs blocks list --no-verify` 查看被封禁 IP 列表与具体触发封禁原因。",
  "Search web access logs for requests to this path.":
    "在 Web 服务器访问日志中检索针对该可疑文件或敏感路径的请求记录，确认是否已有攻击触发。",
  "Set authorized_keys ownership and permissions back to a strict state such as 0600.":
    "立即将 authorized_keys 的属主恢复为对应用户本人，并将文件权限收紧至 0600（其 .ssh 父目录应为 0700）。",
  "Start with the earliest event and verify whether later events share the same IP, process, or path.":
    "建议按时间线从最早发生的告警开始排查，确认后续动作是否来自同一来源 IP、同一进程链或同一文件路径。",
  "Tighten SSH private key permissions to 0600 (.ssh dir 0700) using `vps-sentinel remediate fix_ssh_key_permissions`.":
    "请使用修复工具或手工将私钥权限收紧至 0600（.ssh 目录收紧为 0700），防止本机其他用户读取。",
  "Treat rootkit signals as high risk; collect volatile evidence and consider rebuilding the host.":
    "Rootkit 风险信号属于极严重威胁；请在留存内存及日志证据后，谨慎评估是否需要直接重装重建主机以彻底清除隐蔽后门。",
  "Treat the matched indicator as supporting evidence and validate freshness before widening blocks.":
    "可将命中的威胁情报作为辅助研判依据，并在扩大封禁范围前确认该情报记录的时效性与误报可能。",
  "Treat this as context unless it correlates with successful requests or host changes.":
    "大量 403/404 探测多为公网日常扫描噪音，若未关联发现 200 成功访问或主机异常变更，可主要作风险上下文参考。",
  "Treat this drift as a possible compromise signal; preserve evidence before cleanup or baseline refresh.":
    "该基线漂移已触发高风险特征，请按潜在入侵信号优先留存证据后再处置，切勿在查明前刷新基线。",
  "Treat unknown entries as a possible rootkit signal, not a confirmed rootkit by itself.":
    "存在未知预加载库条目属于高危 Rootkit 风险信号，但需结合动态库内容验证（注意排查看似正常的兼容库或云监控组件），不可单一凭据下最终定论。",
  "Use active response blocks only when repeated or exploit-grade evidence is present.":
    "建议仅在确认存在持续重复攻击或明确漏洞利用载荷证据时启用主动防火墙封禁，减少业务误封。",
  "Use finding-specific advice for the highest-severity finding in the incident.":
    "建议优先按照本次关联事件中风险等级最高的那条具体告警的处置指引开展排查与止损。",
  "Use a named sudo-capable account for auditability.":
    "建议使用具名普通账号搭配 sudo 提权完成运维操作，以便留存精确的操作人员审计流水。",
  "Validate the account in /etc/passwd from a trusted session.":
    "在可信的终端会话中直接检查 /etc/passwd 及 /etc/shadow，核实该用户账号定义与 Shell 状态。",
  "Verify authentication, TLS, and firewall policy.":
    "重点检查并加固该暴露服务的身份鉴权机制、TLS 传输加密配置及入站防火墙访问限制。",
  "Verify every library path listed in ld.so.preload.":
    "逐一核查 /etc/ld.so.preload 中列出的每个共享库路径是否出自受信任的标准软件包。",
  "Verify the executable path, owner, package provenance, and network connections.":
    "逐项核实监听进程的程序路径、文件属主、软件包安装来源及所有对外网络会话。",
  "Verify the executable path, package ownership, and service unit.":
    "核实可执行程序的实际磁盘路径、软件包归属及对应的 systemd 服务定义是否完全匹配。",
  "Verify the login was expected.":
    "请核对确认本次远程登录确属预期管理员行为。",
  // V4.0 concise generic Chinese translations
  "Multiple independent attack stages fired on this host in the same time window, strongly indicating an active compromise rather than isolated background noise.":
    "短时间内命中 2 类以上高危规则，需核对是否为正常运维叠加或真实入侵。",
  "Preserve the generated forensic evidence snapshot and review every correlated rule/IP before cleanup.":
    "先核对关联规则、主体与来源 IP：若为正常运维则加白关闭，异常来源则留存快照后排查。",
  "Isolate Tailscale/Mesh lateral ports (`vps-sentinel remediate isolate_mesh_ports`) and contain associated C2/attacker IPs.":
    "确认异常后立即封禁外部可疑 IP，必要时隔离组网敏感端口（不影响 SSH 与面板）。",
  "Rotate SSH keys, database passwords, and panel credentials after confirming root cause.":
    "仅在确认入侵时轮换 SSH 密钥、数据库与面板凭据。",
  "Web servers or database engines spawning shells, scripts, or SSH/network tools strongly indicate webshell or RCE exploitation.":
    "Web 或数据库进程派生了 Shell/脚本子进程，可能是组件自带脚本或 Webshell 执行。",
  "Inspect the parent web worker, web root scripts, and recent HTTP requests immediately.":
    "核对完整命令行与脚本路径：正常组件脚本可加白名单，陌生脚本立即停用排查。",
  "Contain outbound C2 or lateral connections and rotate credentials exposed to the web user.":
    "若为异常脚本，封禁可疑外连 IP 并轮换对应业务凭据。",
  "Over-permissive, unencrypted private keys or exposed webroot credential files can leak SSH access, database passwords, or API tokens and enable immediate lateral movement.":
    "存在未加密私钥或权限过宽的凭据文件，主机失陷时可能引发横向登录。",
  "Protect SSH private keys with a strong passphrase (`ssh-keygen -p -f <key>`) and avoid storing lateral SSH private keys on internet-facing servers.":
    "无需跳板登录可备份后删除；需保留则执行 `ssh-keygen -p -f 私钥路径` 添加口令。",
  "Tampered PAM modules can bypass password/key authentication or harvest plaintext credentials.":
    "系统认证配置 (/etc/pam.d) 发生变更，需核对是否为系统更新或异常篡改。",
  "Diff the modified /etc/pam.d file against package defaults and inspect any custom .so paths.":
    "对照近期软件包更新记录，并检查是否包含陌生 .so 模块路径。",
  "Verify whether a recent package upgrade explains the change before refreshing the baseline.":
    "确认属于正常升级或首次建基线后，刷新本地基线即可。",
  "Short-lived staging scripts, bulk database exports, or credential archiving often indicate active post-compromise reconnaissance or data theft.":
    "审计日志捕获到临时脚本、批量导出或凭据归档行为，需核对是否为授权维护。",
  "Short-lived staging scripts, virtualization guest execution, disk snapshot mounting, bulk database exports, or credential archiving strongly indicate active post-compromise theft.":
    "审计日志捕获到临时脚本、宿主机虚拟化执行、磁盘快照挂载、数据库批量导出或敏感凭据归档，需立即核对是否为授权运维。",
  "Inspect surrounding audit records for the same session/uid and verify whether the command was authorized maintenance.":
    "按时间和用户核对是否对应授权备份或维护操作。",
  "Preserve audit logs and inspect /tmp, /var/tmp, and outbound network history if unauthorized.":
    "若非授权操作，保留审计日志并排查 /tmp、/var/tmp 与外连记录。",
  "Preserve audit logs and inspect /tmp, /var/tmp, PVE snapshots, and outbound network history if unauthorized.":
    "若非授权操作，请保留审计日志并排查 /tmp、/var/tmp、虚拟机快照及外连记录。",
  "Direct communication with a known malicious C2 or attacker IP strongly indicates an active backdoor, beacon, or exfiltration channel.":
    "本机进程正在主动连接威胁情报库标记的恶意 C2 或攻击者 IP，极可能存在木马回连或数据外泄通道。",
  "Contain the remote IOC IP bidirectionally and inspect the owning process, parent tree, and persistence entries.":
    "建议对目标恶意 IP 执行双向包围阻断，并立即排查发起连接的进程、父进程树与持久化启动项。",
  "Verify the IOC entry is not a shared CDN/proxy address before applying permanent blocks.":
    "在执行永久封禁前，请先核实该 IP 不属于共享 CDN 或合法代理出口。",
  "Inspect the executable/script hash, parent process, and file owner.":
    "核对程序路径、文件属主与父进程来源。",
  "Isolate network access or contain the remote C2 IP if the process is unauthorized.":
    "如为异常进程，终止运行并封禁关联远端 IP。",
  "Confirm the login source, key fingerprint, and time with the expected administrator.":
    "核对登录时间、来源 IP 与公钥指纹是否为本人操作。",
  "Rotate credentials and remove unauthorized SSH keys if the login is unexpected.":
    "如非本人登录，立即从 authorized_keys 移除陌生公钥并轮换凭据。",
  "Confirmed exploit or injection payloads were intercepted by the WAF; host-level IP blocking prevents follow-up probing on other services.":
    "外部 WAF 已拦截明确漏洞载荷，建议同步在主机防火墙封禁来源 IP。",
  "Verify WAF rule matches and allow LiteGuard active response to enforce host-level firewall blocking.":
    "核对拦截命中记录后由主动防御封禁该 IP。",
  "Check web roots and PHP/app logs to confirm no payload bypassed the WAF.":
    "抽查网站日志与目录，确认无绕过请求。",
};

export interface PlainRuleQuickSummary {
  what: string;
  nextStep: string;
}

export function getPlainRuleQuickSummary(
  ruleId: string | undefined | null,
  language: Language,
): PlainRuleQuickSummary | null {
  if (language !== "zh") return null;
  const id = (ruleId || "").trim().toUpperCase();
  const map: Record<string, PlainRuleQuickSummary> = {
    "CHAIN-001": {
      what: "短时间内命中 2 类以上高危规则，系统已自动串联汇总。",
      nextStep: "核对关联规则与来源：正常运维叠加可加白关闭，陌生来源立即封禁。",
    },
    "KEY-001": {
      what: "主机存在未设口令的 SSH 私钥或敏感凭据文件。",
      nextStep: "无需跨机免密则备份后删除；需保留则用 ssh-keygen -p 添加口令。",
    },
    "MESH-002": {
      what: "敏感内部服务端口绑定在全网卡或组网地址，同网段节点可直接访问。",
      nextStep: "仅本机使用可改绑 127.0.0.1，或在「安全 SSH 与防火墙」限制公网访问 / 配置组网 ACL。",
    },
    "MESH-001": {
      what: "本机进程正在向内网或组网同伴发起敏感端口访问。",
      nextStep: "确认是否为自主配置的内网挂载、同步或扫描任务：是则接受，否则排查进程。",
    },
    "CONFIG-004": {
      what: "SSH 配置允许 root 直接登录。",
      nextStep: "若已关闭密码认证（仅密钥模式）可保留现状；具备普通 sudo 公钥用户时再考虑禁用。",
    },
    "DOCKER-003": {
      what: "容器挂载了宿主机 docker.sock，可管理宿主机容器。",
      nextStep: "确认属于自主部署的可信管理类容器即可接受，陌生容器立即停用。",
    },
    "DOCKER-004": {
      what: "容器使用宿主机网络模式（host network）。",
      nextStep: "确认属于自主部署的代理/组网/服务容器即可接受。",
    },
    "PROC-007": {
      what: "Web 或数据库进程派生了 Shell/脚本子进程。",
      nextStep: "核对命令行：组件官方脚本可加入白名单，陌生脚本立即停用排查。",
    },
    "PROC-005": {
      what: "常驻进程命中多项网络或运行行为特征。",
      nextStep: "核对可执行文件路径与资源占用：正常业务服务可接受，异常进程立即终止。",
    },
    "SSH-001": {
      what: "root 账号通过 SSH 登录成功。",
      nextStep: "核对时间与公钥指纹：本人密钥可加入 trusted_admin_key_fingerprints 降噪，陌生公钥立即移除。",
    },
    "NET-003": {
      what: "监听进程仍运行着软件包更新前已替换的旧二进制文件。",
      nextStep: "重启对应系统服务即可恢复。",
    },
    "NET-004": {
      what: "本机进程主动连接了威胁情报黑名单中的恶意 IP。",
      nextStep: "立即排查发起连接的进程与父进程，确认非共享 CDN/代理后执行双向包围阻断。",
    },
    "FILE-003": {
      what: "网站目录存在过宽权限（如 777）或多余可执行/备份文件。",
      nextStep: "收敛文件权限（如 640）并将备份文件移出网站目录。",
    },
  };
  return map[id] || null;
}

export function localizeTargetType(
  targetType: string | undefined | null,
  language: Language,
): string {
  const key = (targetType || "").trim();
  if (!key) return "-";
  const item = TARGET_TYPE_LABELS[key];
  if (item) return language === "zh" ? item.zh : item.en;
  return key;
}

export function localizeConfidence(
  confidence: string | undefined | null,
  language: Language,
): string {
  const raw = (confidence || "").trim();
  if (!raw) return "-";
  const scoreMatch = raw.match(/^score:(\d+)$/i);
  if (scoreMatch) {
    return language === "zh"
      ? `综合关联评分 ${scoreMatch[1]}`
      : `Score ${scoreMatch[1]}`;
  }
  const lowered = raw.toLowerCase();
  if (language === "zh") {
    return CONFIDENCE_LABELS_ZH[lowered] || raw;
  }
  return CONFIDENCE_LABELS_EN[lowered] || raw;
}

export function localizeDisclaimer(
  disclaimer: string | undefined | null,
  language: Language,
): string {
  const raw = (disclaimer || "").trim();
  if (!raw) return "";
  if (
    language === "en" &&
    raw.startsWith("安全事件属于风险信号与证据聚合")
  ) {
    return "Security events aggregate risk signals and supporting evidence and do not confirm host compromise; changing review status does not disable detection rules.";
  }
  return raw;
}

export function localizeEvidenceKey(key: string, language: Language): string {
  const meta = EVIDENCE_KEY_LABELS[key];
  if (meta) return language === "zh" ? meta.zh : meta.en;
  if (language === "en") {
    return key.replace(/_/g, " ");
  }
  return key;
}

function translateListToken(token: string): string {
  const trimmed = token.trim();
  if (!trimmed) return "";
  if (LIST_TOKEN_ZH[trimmed]) return LIST_TOKEN_ZH[trimmed];
  const lowered = trimmed.toLowerCase();
  if (LIST_TOKEN_ZH[lowered]) return LIST_TOKEN_ZH[lowered];
  if (trimmed.startsWith("rule_id:")) {
    return `命中规则:${trimmed.slice("rule_id:".length)}`;
  }
  if (trimmed.startsWith("severity:")) {
    const s = trimmed.slice("severity:".length).toLowerCase();
    return `级别:${SEVERITY_WORDS_ZH[s] || s}`;
  }
  if (trimmed.startsWith("confidence:")) {
    const c = trimmed.slice("confidence:".length).toLowerCase();
    return `置信度:${CONFIDENCE_LABELS_ZH[c] || c}`;
  }
  return trimmed;
}

function localizeActiveResponseReason(value: string): string | null {
  const kv: Record<string, string> = {};
  for (const part of value.split(/\s+/)) {
    const eq = part.indexOf("=");
    if (eq > 0) kv[part.slice(0, eq)] = part.slice(eq + 1);
  }
  if (value.startsWith("web probe ")) {
    const fam = kv.family ? translateListToken(kv.family) : "未知";
    const resp = kv.response ? translateListToken(kv.response) : "未知";
    const reqs = kv.request_count || "0";
    return `Web 探测封禁：类型=${fam}，响应=${resp}，请求数=${reqs}`;
  }
  if (value.startsWith("web error burst ")) {
    return `Web 错误爆发封禁：累计异常响应 ${kv.error_count || "0"} 次`;
  }
  if (value.startsWith("ssh brute force ")) {
    return `SSH 暴力破解封禁：累计失败 ${kv.failure_count || "0"} 次`;
  }
  if (value.startsWith("threat intel IOC match ")) {
    return `威胁情报黑名单命中封禁：来源=${kv.provider || "威胁情报库"}`;
  }
  const escalated = value.match(/trigger_count=(\d+).*window_seconds=(\d+)/);
  if (escalated) {
    return `${escalated[2]} 秒窗口内第 ${escalated[1]} 次达到封禁阈值，已升级处置`;
  }
  return null;
}

export function localizeEvidenceValue(
  key: string,
  value: string,
  language: Language,
): string {
  const trimmed = value.trim();
  if (!trimmed || language !== "zh") return value;

  if (BOOLEAN_ZH_KEYS.has(key)) {
    if (trimmed === "true") return "是";
    if (trimmed === "false") return "否";
  }

  const byKey = VALUE_BY_KEY_ZH[key];
  if (byKey) {
    const direct = byKey[trimmed] || byKey[trimmed.toLowerCase()];
    if (direct) return direct;
  }

  if (key === "active_response_reason") {
    const localized = localizeActiveResponseReason(trimmed);
    if (localized) return localized;
  }

  if (key === "active_response_reason_summary") {
    const parts = trimmed.split(",").map((p) => {
      const [r, c] = p.trim().split("=");
      if (!c) return p.trim();
      const map: Record<string, string> = {
        web_probe: "Web 探测",
        web_error_burst: "Web 错误爆发",
        ssh_brute_force: "SSH 爆破",
        web_aggregate_probe: "Web 协同聚合探测",
        other: "其他原因",
      };
      return `${map[r] || r}=${c}`;
    });
    return parts.join("，");
  }

  if (LIST_KEYS.has(key)) {
    const parts = trimmed
      .split(",")
      .map((part) => translateListToken(part))
      .filter(Boolean);
    if (parts.length > 0) return parts.join("，");
  }

  if (key === "timeline_chain" || key === "killchain_stages") {
    const parts = trimmed
      .split("->")
      .map((part) => translateListToken(part))
      .filter(Boolean);
    if (parts.length > 0) return parts.join(" -> ");
  }

  const lowered = trimmed.toLowerCase();
  if (
    lowered.startsWith("process identity ") &&
    lowered.includes(" matches configured tool ")
  ) {
    return "进程特征命中策略预置的高风险工具名单";
  }

  return value;
}

export function localizeSecurityAdvice(
  rawText: string,
  language: Language,
): string {
  const text = (rawText || "").trim();
  if (!text || language !== "zh") return rawText;

  if (ADVICE_ZH[text]) return ADVICE_ZH[text];

  const bindMatch = text.match(
    /^Bind (.+?) to 127\.0\.0\.1 instead of wildcard or tailscale0 unless peer access is strictly required\.$/,
  );
  if (bindMatch) {
    return `除非确需组网内节点互访，否则请将 ${bindMatch[1]} 服务仅绑定到 127.0.0.1（不要监听通配符 0.0.0.0 或 tailscale0）。`;
  }

  const driftActionMatch = text.match(/^Baseline review action: (.+?)\.?$/);
  if (driftActionMatch) {
    const norm = driftActionMatch[1].trim().replace(/\s+/g, "_");
    const mapped = VALUE_BY_KEY_ZH.baseline_review_action[norm];
    if (mapped) return `基线复核动作建议：${mapped}。`;
  }

  const vsShowMatch = text.match(/^Review the finding details: (vs findings show .+)$/);
  if (vsShowMatch) {
    return `如需在终端核查完整告警详情，可执行：\`${vsShowMatch[1]}\``;
  }

  const vsIncidentMatch = text.match(
    /^Review the incident timeline: (vs incidents timeline .+)$/,
  );
  if (vsIncidentMatch) {
    return `如需在终端查看完整攻击时间线，可执行：\`${vsIncidentMatch[1]}\``;
  }

  return text;
}

export function localizeEventSubject(
  rawSubject: string | undefined | null,
  language: Language,
): string {
  const s = (rawSubject || "").trim();
  if (!s) return "-";
  if (language !== "zh") return s;

  if (s === "Correlated intrusion timeline detected") {
    return "检测到多阶段关联入侵行为链";
  }
  const summaryMatch = s.match(
    /^(\d+)\s+related finding\(s\)\s+correlated\s+across\s+(\d+)\s+stage\(s\)\s+within\s+(\d+)\s+seconds\s+on\s+(.+?)\.?$/i,
  );
  if (summaryMatch) {
    return `主机 ${summaryMatch[4]} 在 ${summaryMatch[3]} 秒窗口内关联了 ${summaryMatch[1]} 条告警，涉及 ${summaryMatch[2]} 个阶段。`;
  }
  const incMatch = s.match(
    /^(info|low|medium|high|critical)\s+correlated\s+(.+?)\s+activity\s+on\s+(.+)$/i,
  );
  if (incMatch) {
    const sev = SEVERITY_WORDS_ZH[incMatch[1].toLowerCase()] || incMatch[1];
    const cat =
      CATEGORY_WORDS_ZH[incMatch[2].toLowerCase()] || incMatch[2];
    return `${incMatch[3]} 存在${sev}等级的 ${cat} 关联风险活动`;
  }
  return s;
}
