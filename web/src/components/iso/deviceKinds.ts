import type { ExposedService, GraphNode, MapNode, SurfacePeer } from '../../api'

// 等轴设备分类目录：所有拓扑实体与服务角色统一映射为 88 种可绘制 3D 等轴图标之一；
// 信息不足或无法确证的地址一律回退到 generic 通用设备，不借用有误导性的图标。
export const deviceGroups = [
  'defense',
  'access',
  'network',
  'app',
  'data',
  'external',
  'ops',
  'stack',
  'other',
] as const

export type DeviceGroup = (typeof deviceGroups)[number]

export const deviceGroupLabels: Record<DeviceGroup, { zh: string; en: string }> = {
  defense: { zh: '安全与防护', en: 'Security & Defense' },
  access: { zh: '接入与网关', en: 'Access & Gateway' },
  network: { zh: '网络基础', en: 'Networking' },
  app: { zh: '应用与计算', en: 'Applications & Compute' },
  data: { zh: '数据与存储', en: 'Data & Storage' },
  external: { zh: '外部与终端', en: 'External & Endpoints' },
  ops: { zh: '运维与治理', en: 'Operations' },
  stack: { zh: '技术栈', en: 'Tech Stack' },
  other: { zh: '其他', en: 'Other' },
}

export interface DeviceMeta {
  label: string
  labelEn: string
  meaning: string
  meaningEn: string
  group: DeviceGroup
  height: number
}

export const deviceCatalog = {
  // 安全与防护
  core: { label: 'OpenXDR Server', labelEn: 'OpenXDR Server', meaning: '检测、关联与 AI 研判控制中心', meaningEn: 'Detection, correlation & AI triage center', group: 'defense', height: 35 },
  edge: { label: 'OpenXDR Sensor', labelEn: 'OpenXDR Sensor', meaning: '全流量会话元数据旁路采集探针', meaningEn: 'Full-traffic session metadata sensor', group: 'defense', height: 14 },
  edr: { label: '终端防护 Agent', labelEn: 'Endpoint Agent (EDR)', meaning: '主机端点遥测采集与响应代理', meaningEn: 'Host telemetry & response agent', group: 'defense', height: 22 },
  firewall: { label: '防火墙', labelEn: 'Firewall', meaning: '网络边界流量访问控制设备', meaningEn: 'Network perimeter access control', group: 'defense', height: 26 },
  waf: { label: 'WAF', labelEn: 'WAF', meaning: '面向 Web 请求的应用层防护', meaningEn: 'Web application firewall', group: 'defense', height: 22 },
  ids: { label: 'IDS / IPS', labelEn: 'IDS / IPS', meaning: '入侵检测与流量威胁识别设备', meaningEn: 'Intrusion detection & prevention', group: 'defense', height: 18 },
  honeypot: { label: '欺骗诱饵 / 蜜罐', labelEn: 'Decoy / Honeypot', meaning: '诱捕攻击者的仿真欺骗服务', meaningEn: 'Deception service trapping attackers', group: 'defense', height: 22 },
  sandbox: { label: '隔离沙箱', labelEn: 'Sandbox', meaning: '受控隔离的样本或代理执行环境', meaningEn: 'Isolated execution sandbox', group: 'defense', height: 20 },
  bastion: { label: '堡垒机', labelEn: 'Bastion Host', meaning: '运维远程登录的统一入口与审计', meaningEn: 'Privileged access & jump host', group: 'defense', height: 34 },
  scanner: { label: '漏洞扫描', labelEn: 'Vulnerability Scanner', meaning: '主动探测资产暴露与漏洞', meaningEn: 'Active asset & vulnerability scanner', group: 'defense', height: 14 },
  iam: { label: '身份认证 IAM', labelEn: 'IAM / SSO', meaning: '账号、目录身份与访问权限管理', meaningEn: 'Identity & access management', group: 'defense', height: 28 },
  keyvault: { label: '密钥管理 KMS', labelEn: 'Key Vault / KMS', meaning: '密钥与凭据的集中托管服务', meaningEn: 'Centralized secrets & key vault', group: 'defense', height: 22 },
  pki: { label: '证书机构 CA', labelEn: 'PKI / CA', meaning: '数字证书签发与吊销服务', meaningEn: 'Certificate authority & PKI', group: 'defense', height: 26 },
  intel: { label: '威胁情报源', labelEn: 'Threat Intel Feed', meaning: 'IP、域名与文件哈希 IOC 情报源', meaningEn: 'IOC IP, domain & hash threat feed', group: 'defense', height: 22 },

  // 接入与网关
  tap: { label: 'SPAN / TAP', labelEn: 'SPAN / TAP', meaning: '复制业务流量供探针旁路观察', meaningEn: 'Traffic mirror & optical TAP', group: 'access', height: 7 },
  gateway: { label: '反向代理', labelEn: 'Reverse Proxy', meaning: '接入与转发外部服务请求', meaningEn: 'Reverse proxy & traffic forwarder', group: 'access', height: 22 },
  nginx: { label: 'Nginx', labelEn: 'Nginx', meaning: 'Nginx / OpenResty 接入网关', meaningEn: 'Nginx / OpenResty ingress proxy', group: 'access', height: 22 },
  apache: { label: 'Apache', labelEn: 'Apache', meaning: 'Apache HTTP Server 接入服务', meaningEn: 'Apache HTTP Server gateway', group: 'access', height: 22 },
  apigateway: { label: 'API 网关', labelEn: 'API Gateway', meaning: '统一收敛与治理 API 流量', meaningEn: 'Centralized API routing & governance', group: 'access', height: 24 },
  loadbalancer: { label: '负载均衡', labelEn: 'Load Balancer', meaning: '将流量分发到多个后端实例', meaningEn: 'Distributes traffic across upstreams', group: 'access', height: 14 },
  ingress: { label: 'Ingress 控制器', labelEn: 'Ingress Controller', meaning: '集群入口路由控制器', meaningEn: 'Cluster ingress traffic controller', group: 'access', height: 12 },
  cdn: { label: 'CDN 边缘', labelEn: 'CDN Edge', meaning: '分发内容的边缘加速节点', meaningEn: 'Content delivery edge node', group: 'access', height: 34 },
  vpn: { label: 'VPN 网关', labelEn: 'VPN Gateway', meaning: '加密隧道远程接入网关', meaningEn: 'Encrypted tunnel access gateway', group: 'access', height: 20 },
  nat: { label: 'NAT 网关', labelEn: 'NAT Gateway', meaning: '网络地址转换与出站网关', meaningEn: 'Network address translation gateway', group: 'access', height: 16 },

  // 网络基础
  router: { label: '路由器', labelEn: 'Router', meaning: '跨网段路由转发设备', meaningEn: 'Inter-network packet router', group: 'network', height: 16 },
  switch: { label: '交换机', labelEn: 'Switch', meaning: '二三层局域网交换设备', meaningEn: 'LAN network switch', group: 'network', height: 10 },
  dns: { label: 'DNS 服务', labelEn: 'DNS Server', meaning: '域名解析与内部名字服务', meaningEn: 'Domain name resolution server', group: 'network', height: 30 },
  wifi: { label: '无线 AP', labelEn: 'Wireless AP', meaning: '无线网络接入点', meaningEn: 'Wireless network access point', group: 'network', height: 22 },

  // 应用与计算
  web: { label: 'Web 应用', labelEn: 'Web Service', meaning: '对外或对内提供 Web 站点', meaningEn: 'Web site or HTTP application', group: 'app', height: 30 },
  api: { label: 'API 服务', labelEn: 'API Service', meaning: '提供 HTTP / gRPC 接口的服务', meaningEn: 'HTTP / gRPC interface service', group: 'app', height: 30 },
  app: { label: '应用服务器', labelEn: 'App Server', meaning: '承载核心业务逻辑的主机', meaningEn: 'General business application host', group: 'app', height: 34 },
  container: { label: '容器环境', labelEn: 'Container Host', meaning: 'Docker / containerd 容器运行环境', meaningEn: 'Docker / containerd runtime host', group: 'app', height: 24 },
  kubernetes: { label: 'Kubernetes', labelEn: 'Kubernetes', meaning: '容器编排控制面或工作节点', meaningEn: 'Kubernetes control plane or node', group: 'app', height: 18 },
  vm: { label: '云主机 / 虚拟机', labelEn: 'Cloud VM', meaning: '云端实例或虚拟化宿主机实例', meaningEn: 'Cloud or virtual machine instance', group: 'app', height: 26 },
  baremetal: { label: '物理服务器', labelEn: 'Bare Metal', meaning: '直接承载业务的物理主机', meaningEn: 'Dedicated bare-metal server', group: 'app', height: 20 },
  serverless: { label: '函数计算', labelEn: 'Serverless', meaning: '按事件触发的无服务器计算', meaningEn: 'Event-driven serverless function', group: 'app', height: 24 },
  microservice: { label: '微服务集群', labelEn: 'Microservices', meaning: '互相调用的服务网格或微服务组', meaningEn: 'Interconnected microservice mesh', group: 'app', height: 20 },
  worker: { label: '进程 / 后台作业', labelEn: 'Process / Worker', meaning: '进程实体、后台任务与定时作业', meaningEn: 'Process runtime or background worker', group: 'app', height: 24 },
  static: { label: '静态站点', labelEn: 'Static Site', meaning: '静态资源或文档门户站点', meaningEn: 'Static assets or documentation site', group: 'app', height: 24 },
  mail: { label: '邮件服务', labelEn: 'Mail Server', meaning: 'SMTP / IMAP 邮件收发服务器', meaningEn: 'SMTP / IMAP mail server', group: 'app', height: 20 },
  git: { label: '代码仓库', labelEn: 'Git Repository', meaning: 'GitLab / Gitea 等源码托管平台', meaningEn: 'Source code hosting service', group: 'app', height: 24 },
  ci: { label: 'CI / CD', labelEn: 'CI / CD', meaning: '持续集成与构建发布流水线', meaningEn: 'Build & deployment pipeline', group: 'app', height: 18 },
  registry: { label: '镜像制品库', labelEn: 'Artifact Registry', meaning: 'Harbor 等容器镜像与制品仓库', meaningEn: 'Container image & package registry', group: 'app', height: 26 },

  // 数据与存储
  database: { label: '数据库', labelEn: 'Database', meaning: '保存业务数据的关系型或文档库', meaningEn: 'Relational or document database', group: 'data', height: 30 },
  cache: { label: '缓存服务', labelEn: 'Cache', meaning: 'Memcached 等高速内存缓存', meaningEn: 'In-memory caching service', group: 'data', height: 18 },
  queue: { label: '消息队列', labelEn: 'Message Queue', meaning: 'NATS / Pulsar 等异步消息总线', meaningEn: 'Asynchronous message broker', group: 'data', height: 18 },
  storage: { label: '对象与文件存储', labelEn: 'File / Object Storage', meaning: '文件实体或 MinIO / S3 对象存储', meaningEn: 'File artifact or S3 object storage', group: 'data', height: 25 },
  search: { label: '检索引擎', labelEn: 'Search Engine', meaning: '全文检索与日志索引服务', meaningEn: 'Full-text search & indexing cluster', group: 'data', height: 26 },
  timeseries: { label: '时序数据库', labelEn: 'Time-Series DB', meaning: 'ClickHouse / InfluxDB 时序存储', meaningEn: 'Metrics & time-series database', group: 'data', height: 26 },
  warehouse: { label: '数据仓库', labelEn: 'Data Warehouse', meaning: '离线分析与 OLAP 数据仓库', meaningEn: 'Analytical data warehouse', group: 'data', height: 22 },
  stream: { label: '流式计算', labelEn: 'Stream Processor', meaning: 'Flink 等实时流处理引擎', meaningEn: 'Real-time stream processing engine', group: 'data', height: 16 },
  backup: { label: '备份归档', labelEn: 'Backup & Archive', meaning: '冷归档与容灾备份存储', meaningEn: 'Disaster recovery & archive storage', group: 'data', height: 20 },
  nas: { label: '共享存储 NAS', labelEn: 'NAS / File Share', meaning: 'NFS / SMB 网络共享文件服务', meaningEn: 'NFS / SMB shared file server', group: 'data', height: 26 },
  evidence: { label: '流量证据', labelEn: 'Traffic Evidence', meaning: '会话取证与数据包审计留存', meaningEn: 'Packet & forensic evidence store', group: 'data', height: 16 },

  // 外部与终端
  internet: { label: '互联网', labelEn: 'Internet', meaning: '公网访问来源或外部目标地址', meaningEn: 'Public internet peers & destinations', group: 'external', height: 25 },
  cloud: { label: '外部云服务', labelEn: 'Cloud Service', meaning: '公有云基础设施或托管云服务', meaningEn: 'External cloud platform or SaaS', group: 'external', height: 16 },
  client: { label: '办公终端', labelEn: 'Workstation', meaning: '桌面电脑或研发办公终端', meaningEn: 'Desktop or workstation endpoint', group: 'external', height: 18 },
  mobile: { label: '移动终端', labelEn: 'Mobile Device', meaning: '手机或平板等移动访问端', meaningEn: 'Mobile phone or tablet client', group: 'external', height: 26 },
  attacker: { label: '告警 / 威胁源', labelEn: 'Alert / Threat Actor', meaning: '触发安全告警的威胁实体或攻击源', meaningEn: 'Security alert or malicious source', group: 'external', height: 16 },
  bot: { label: '自动化 / 爬虫', labelEn: 'Automation / Bot', meaning: '运维自动化脚本或外部爬虫程序', meaningEn: 'Automated script, bot, or crawler', group: 'external', height: 24 },
  iot: { label: '物联网设备', labelEn: 'IoT Device', meaning: '传感器、摄像头或工业终端', meaningEn: 'IoT sensor or embedded terminal', group: 'external', height: 22 },
  partner: { label: '第三方系统', labelEn: 'Third-Party System', meaning: 'Webhook、工单或外部合作方系统', meaningEn: 'External partner or webhook integration', group: 'external', height: 24 },

  // 运维与治理
  monitor: { label: '监控 / SIEM', labelEn: 'Monitoring / SIEM', meaning: '指标监控、告警或安全分析平台', meaningEn: 'Observability or SIEM platform', group: 'ops', height: 22 },
  logserver: { label: '日志服务器', labelEn: 'Log Server', meaning: 'Loki / Logstash 集中日志归集节点', meaningEn: 'Centralized log storage & collector', group: 'ops', height: 26 },
  syslog: { label: 'Syslog 接入源', labelEn: 'Syslog Source', meaning: 'RFC3164 / 5424 网络设备与系统日志源', meaningEn: 'RFC3164 / 5424 syslog forwarder', group: 'ops', height: 20 },
  configcenter: { label: '配置中心', labelEn: 'Config Center', meaning: '集中配置下发与特性管理', meaningEn: 'Centralized configuration service', group: 'ops', height: 22 },
  discovery: { label: '注册发现中心', labelEn: 'Service Discovery', meaning: 'etcd / Consul 服务注册与协调', meaningEn: 'etcd / Consul service registry', group: 'ops', height: 18 },

  // 技术栈（机箱 + Simple Icons 官方品牌贴图）
  node: { label: 'Node.js', labelEn: 'Node.js', meaning: 'Node.js 运行时与应用服务', meaningEn: 'Node.js application runtime', group: 'stack', height: 22 },
  golang: { label: 'Go', labelEn: 'Go', meaning: 'Go 语言编译型后端服务', meaningEn: 'Go backend service', group: 'stack', height: 22 },
  python: { label: 'Python', labelEn: 'Python', meaning: 'Python 应用或推理脚本服务', meaningEn: 'Python service or ML runtime', group: 'stack', height: 22 },
  java: { label: 'Java / OpenJDK', labelEn: 'Java / OpenJDK', meaning: 'Java / JVM 企业级应用服务', meaningEn: 'Java / JVM application server', group: 'stack', height: 22 },
  php: { label: 'PHP', labelEn: 'PHP', meaning: 'PHP / PHP-FPM Web 服务', meaningEn: 'PHP / PHP-FPM web service', group: 'stack', height: 22 },
  ruby: { label: 'Ruby', labelEn: 'Ruby', meaning: 'Ruby / Rails 应用服务', meaningEn: 'Ruby / Rails application', group: 'stack', height: 22 },
  rust: { label: 'Rust', labelEn: 'Rust', meaning: 'Rust 系统级高性能服务', meaningEn: 'Rust high-performance service', group: 'stack', height: 22 },
  dotnet: { label: '.NET', labelEn: '.NET', meaning: '.NET / ASP.NET 应用服务', meaningEn: '.NET / ASP.NET service', group: 'stack', height: 22 },
  typescript: { label: 'TypeScript', labelEn: 'TypeScript', meaning: 'TypeScript 全栈或接口服务', meaningEn: 'TypeScript application service', group: 'stack', height: 22 },
  react: { label: 'React', labelEn: 'React', meaning: 'React 前端控制台或门户', meaningEn: 'React frontend application', group: 'stack', height: 22 },
  vue: { label: 'Vue', labelEn: 'Vue', meaning: 'Vue 前端单页应用', meaningEn: 'Vue frontend application', group: 'stack', height: 22 },
  mysql: { label: 'MySQL', labelEn: 'MySQL', meaning: 'MySQL / MariaDB 关系型数据库', meaningEn: 'MySQL / MariaDB database', group: 'stack', height: 22 },
  postgres: { label: 'PostgreSQL', labelEn: 'PostgreSQL', meaning: 'PostgreSQL 关系型数据库', meaningEn: 'PostgreSQL relational database', group: 'stack', height: 22 },
  mongodb: { label: 'MongoDB', labelEn: 'MongoDB', meaning: 'MongoDB 文档数据库', meaningEn: 'MongoDB document database', group: 'stack', height: 22 },
  redis: { label: 'Redis', labelEn: 'Redis', meaning: 'Redis 内存键值数据库', meaningEn: 'Redis in-memory data store', group: 'stack', height: 22 },
  kafka: { label: 'Kafka', labelEn: 'Kafka', meaning: 'Apache Kafka 分布式流平台', meaningEn: 'Apache Kafka event streaming', group: 'stack', height: 22 },
  rabbitmq: { label: 'RabbitMQ', labelEn: 'RabbitMQ', meaning: 'RabbitMQ 消息代理服务', meaningEn: 'RabbitMQ message broker', group: 'stack', height: 22 },
  elasticsearch: { label: 'Elasticsearch', labelEn: 'Elasticsearch', meaning: 'Elasticsearch 搜索与分析集群', meaningEn: 'Elasticsearch search & analytics', group: 'stack', height: 22 },
  prometheus: { label: 'Prometheus', labelEn: 'Prometheus', meaning: 'Prometheus 时序指标采集服务', meaningEn: 'Prometheus metrics collector', group: 'stack', height: 22 },
  grafana: { label: 'Grafana', labelEn: 'Grafana', meaning: 'Grafana 监控可视化面板', meaningEn: 'Grafana observability dashboard', group: 'stack', height: 22 },

  // 其他兜底
  generic: { label: '通用节点', labelEn: 'Generic Node', meaning: '尚未细分角色的主机或未纳管地址', meaningEn: 'Unclassified host or unmanaged address', group: 'other', height: 24 },
} as const satisfies Record<string, DeviceMeta>

export type DeviceKind = keyof typeof deviceCatalog
export const deviceKinds = Object.keys(deviceCatalog) as DeviceKind[]

export function deviceLabel(kind: DeviceKind, locale: 'zh' | 'en'): string {
  const item = Object.hasOwn(deviceCatalog, kind) ? deviceCatalog[kind] : deviceCatalog.generic
  return locale === 'en' ? item.labelEn : item.label
}

export function deviceMeaning(kind: DeviceKind, locale: 'zh' | 'en'): string {
  const item = Object.hasOwn(deviceCatalog, kind) ? deviceCatalog[kind] : deviceCatalog.generic
  return locale === 'en' ? item.meaningEn : item.meaning
}

// 具体品牌与专用角色优先匹配，避免 "redis-exporter" 被当成缓存或 "PostgreSQL 主库" 退化为无贴图圆柱
const nameKinds: [RegExp, DeviceKind][] = [
  [/openxdr[-_\s]*server|xdr[-_\s]*core|控制中心/i, 'core'],
  [/openxdr[-_\s]*sensor|流量探针|\bsensor\b/i, 'edge'],
  [/grafana/i, 'grafana'],
  [/prometheus|alertmanager/i, 'prometheus'],
  [/exporter|siem|zabbix|nagios|监控|态势/i, 'monitor'],
  [/elastic\s*search/i, 'elasticsearch'],
  [/opensearch|solr|meilisearch|kibana|全文检索|搜索引擎/i, 'search'],
  [/postgres|pgbouncer|\bpg[-_\d]|\bpsql\b/i, 'postgres'],
  [/mysql|mariadb|percona|tidb/i, 'mysql'],
  [/mongodb|\bmongo\b/i, 'mongodb'],
  [/redis|valkey|keydb/i, 'redis'],
  [/kafka/i, 'kafka'],
  [/rabbitmq|\brabbit\b/i, 'rabbitmq'],
  [/influx|clickhouse|timescale|tdengine|victoria|时序/i, 'timeseries'],
  [/hive|spark|数仓|warehouse|doris|starrocks|presto|trino/i, 'warehouse'],
  [/flink|storm|流处理|流式|stream/i, 'stream'],
  [/backup|备份|归档|veeam|restic|borg/i, 'backup'],
  [/\bnas\b|nfs|samba|\bsmb\b|rsync|ftp|文件共享|共享存储/i, 'nas'],
  [/harbor|nexus|artifactory|registry|镜像库|镜像仓库|制品库/i, 'registry'],
  [/jenkins|gitlab-ci|drone|argocd|tekton|\bci\b|流水线|构建/i, 'ci'],
  [/gitea|gitlab|github|gogs|bitbucket|\bgit\b|代码仓/i, 'git'],
  [/keycloak|oauth|ldap|active\s*directory|\bad\b|domain\s*controller|域控|\bsso\b|\biam\b|身份认证/i, 'iam'],
  [/vault|\bkms\b|密钥|凭据库/i, 'keyvault'],
  [/\bpki\b|cert-manager|step-ca|证书|签发/i, 'pki'],
  [/honeypot|蜜罐|诱饵|欺骗|decoy/i, 'honeypot'],
  [/sandbox|沙箱/i, 'sandbox'],
  [/bastion|jumpserver|teleport|堡垒|跳板/i, 'bastion'],
  [/nessus|openvas|nuclei|scanner|漏扫|扫描/i, 'scanner'],
  [/openxdr[-_\s]*agent|\bedr\b|hids|终端防护/i, 'edr'],
  [/\bwaf\b|modsecurity|coraza/i, 'waf'],
  [/\bids\b|\bips\b|suricata|snort|zeek|入侵检测/i, 'ids'],
  [/firewall|iptables|nftables|pfsense|forti|防火墙/i, 'firewall'],
  [/apache|httpd/i, 'apache'],
  [/nginx|tengine|openresty/i, 'nginx'],
  [/apisix|kong|\bapi\s*gateway\b|api\s*网关/i, 'apigateway'],
  [/haproxy|envoy|traefik|caddy|squid|proxy|gateway|反向代理|网关/i, 'gateway'],
  [/ingress/i, 'ingress'],
  [/\bcdn\b|cloudflare|边缘加速/i, 'cdn'],
  [/\bvpn\b|wireguard|openvpn|ipsec|tailscale/i, 'vpn'],
  [/\bnat\b|地址转换/i, 'nat'],
  [/\blb\b|keepalived|lvs|balanc|负载均衡/i, 'loadbalancer'],
  [/router|vyos|ospf|bgp|路由/i, 'router'],
  [/switch|交换机/i, 'switch'],
  [/\bdns\b|bind|coredns|unbound|dnsmasq|域名解析/i, 'dns'],
  [/\bwi-?fi\b|无线/i, 'wifi'],
  [/k8s|kube|control-plane|master-node/i, 'kubernetes'],
  [/docker|containerd|podman|容器/i, 'container'],
  [/node\.?js|nodejs|express|\bnest\b/i, 'node'],
  [/golang|\bgo\s*应用|\bgo\s*服务|gin-gonic/i, 'golang'],
  [/python|django|flask|fastapi|uvicorn|gunicorn|celery/i, 'python'],
  [/\bjava\b|openjdk|spring|tomcat|jetty|\bjvm\b/i, 'java'],
  [/\bphp\b|php-fpm|laravel|thinkphp/i, 'php'],
  [/ruby|rails|puma/i, 'ruby'],
  [/\brust\b|tokio|axum|actix/i, 'rust'],
  [/dotnet|asp\.net|\.net/i, 'dotnet'],
  [/typescript|\btsx\b/i, 'typescript'],
  [/\breact\b|next\.?js/i, 'react'],
  [/\bvue\b|nuxt/i, 'vue'],
  [/serverless|lambda|函数计算|\bfaas\b/i, 'serverless'],
  [/micro\s*service|微服务/i, 'microservice'],
  [/worker|sidekiq|定时|批处理|队列消费|cron|job/i, 'worker'],
  [/static|静态站点/i, 'static'],
  [/consul|nacos|etcd|eureka|zookeeper|注册发现|服务发现/i, 'discovery'],
  [/apollo|config[-_\s]*center|配置中心/i, 'configcenter'],
  [/threatbook|virustotal|\bioc\b|威胁情报|情报源/i, 'intel'],
  [/syslog|rsyslog|syslog-ng/i, 'syslog'],
  [/loki|logstash|fluent|vector|日志/i, 'logserver'],
  [/memcache|cache|缓存/i, 'cache'],
  [/nats|rocketmq|\bmq\b|queue|消息队列|pulsar|activemq/i, 'queue'],
  [/oracle|sql\s*server|mssql|sqlite|database|\bdb\b|数据库/i, 'database'],
  [/\bs3\b|minio|\boss\b|ceph|storage|bucket|对象存储/i, 'storage'],
  [/proxmox|kvm|esxi|vmware|qemu|虚拟机|宿主机/i, 'vm'],
  [/bare\s*metal|物理机|裸金属/i, 'baremetal'],
  [/\biot\b|mqtt|传感器|摄像头|物联网/i, 'iot'],
  [/spider|crawler|爬虫|自动化|\bbot\b/i, 'bot'],
  [/partner|第三方|webhook|外部对接/i, 'partner'],
  [/workstation|desktop|laptop|办公|开发机|终端/i, 'client'],
  [/mobile|ios|android|移动端/i, 'mobile'],
  [/\bapi\b|graphql|grpc|\brpc\b|接口/i, 'api'],
  [/mail|smtp|imap|postfix|dovecot|邮件/i, 'mail'],
  [/\bweb\b|frontend|portal|站点|门户|前端/i, 'web'],
]

// 端口号兜底映射（支持 "tcp/5432"、"5432/tcp" 或纯数字 "5432"）
const portPriority: [RegExp, DeviceKind][] = [
  [/^(6443|10250)$/, 'kubernetes'],
  [/^(2375|2376)$/, 'container'],
  [/^5432$/, 'postgres'],
  [/^3306$/, 'mysql'],
  [/^27017$/, 'mongodb'],
  [/^6379$/, 'redis'],
  [/^(9200|9300)$/, 'elasticsearch'],
  [/^9092$/, 'kafka'],
  [/^(5672|15672)$/, 'rabbitmq'],
  [/^9090$/, 'prometheus'],
  [/^3000$/, 'grafana'],
  [/^(1433|1521)$/, 'database'],
  [/^11211$/, 'cache'],
  [/^(4222|1883|6650)$/, 'queue'],
  [/^(8086|8123|9000)$/, 'timeseries'],
  [/^(5601|8983|7700)$/, 'search'],
  [/^(2379|8500|8848)$/, 'discovery'],
  [/^(389|636)$/, 'iam'],
  [/^53$/, 'dns'],
  [/^(25|465|587|110|143|993|995)$/, 'mail'],
  [/^(2049|445|139|21|873)$/, 'nas'],
  [/^(1194|500|4500|1723|51820)$/, 'vpn'],
  [/^514$/, 'logserver'],
  [/^8006$/, 'vm'],
  [/^(80|443|8080|8443)$/, 'web'],
]

function extractPortNumbers(ports?: string[]): string[] {
  if (!ports?.length) return []
  const out: string[] = []
  for (const raw of ports) {
    const m = /(\d{1,5})/.exec(raw)
    if (m) out.push(m[1])
  }
  return out
}

export function inferDeviceKind(
  texts: (string | null | undefined)[],
  ports?: string[],
  fallback: DeviceKind = 'generic',
): DeviceKind {
  const combined = texts
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .map(v => v.slice(0, 512))
    .join(' ')
  if (combined) {
    for (const [pattern, kind] of nameKinds) {
      if (pattern.test(combined)) return kind
    }
  }
  const nums = extractPortNumbers(ports)
  if (nums.length) {
    for (const [pattern, kind] of portPriority) {
      if (nums.some(p => pattern.test(p))) return kind
    }
  }
  return fallback
}

// 资产图谱节点 → 等轴设备类型
export function deviceKindForMapNode(node: MapNode): DeviceKind {
  if (node.kind === 'internet') return 'internet'
  const fallback: DeviceKind =
    node.kind === 'asset'
      ? node.zone.kind === 'cloud'
        ? 'vm'
        : 'app'
      : node.kind === 'managed'
        ? node.zone.kind === 'cloud'
          ? 'vm'
          : 'app'
        : 'generic'
  return inferDeviceKind([node.role, node.label], node.ports, fallback)
}

// 攻击面单条暴露服务 → 等轴设备类型
export function deviceKindForExposedService(e: ExposedService): DeviceKind {
  return inferDeviceKind(
    [e.note?.name, e.service.name, e.process, e.package],
    [String(e.port)],
    e.service.category === 'database'
      ? 'database'
      : e.service.category === 'container'
        ? 'container'
        : e.service.category === 'share'
          ? 'nas'
          : e.service.category === 'web'
            ? 'web'
            : e.service.category === 'remote'
              ? 'bastion'
              : 'app',
  )
}

// 攻击面资产卡片或仅作为访问方的对端 → 等轴设备类型
export function deviceKindForSurfaceCard(
  label: string,
  rows: ExposedService[],
  peer?: SurfacePeer,
): DeviceKind {
  if (peer?.kind === 'internet') return 'internet'
  if (!rows.length) {
    const fallback: DeviceKind =
      peer?.kind === 'asset' || peer?.kind === 'managed'
        ? peer.zone.kind === 'cloud'
          ? 'vm'
          : 'app'
        : 'generic'
    return inferDeviceKind([label], undefined, fallback)
  }
  // 优先按风险分最高的非通用暴露服务或主机名定型
  const byHost = inferDeviceKind([label], undefined, 'generic')
  if (byHost !== 'generic') return byHost
  for (const r of rows) {
    const k = deviceKindForExposedService(r)
    if (k !== 'app' && k !== 'bastion') return k
  }
  return rows[0].zone.kind === 'cloud' ? 'vm' : 'app'
}

// 事件关联图实体节点 → 等轴设备类型
export function deviceKindForIncidentNode(node: GraphNode): DeviceKind {
  switch (node.type) {
    case 'asset':
      return inferDeviceKind([node.label], undefined, 'edr')
    case 'process':
      return 'worker'
    case 'connection':
      return node.label.startsWith('DNS ') ? 'dns' : 'internet'
    case 'file':
      return 'storage'
    case 'alert':
      return 'attacker'
    default:
      return 'generic'
  }
}
