# Reality camouflage manager

可配置的 Xray Reality **伪装目标列表** + TLS 探活 **failover**。探活失败时按优先级切到下一可用 SNI/dest，并发布无密钥的 `/reality/status.json` 供客户端对齐。

本仓库为**脱敏可分享运维模板**，不含真实域名、IP、UUID、Reality 公私钥、shortId 或订阅 token。

## 架构

```
service_domains          reality_camouflage_targets
(本机已开通入口盘点)      (伪装 SNI/dest 优先级列表)
        │                           │
        │                           ▼
        │                 probe TLS to dest:443
        │                           │
        │              healthy? ──no──► next priority
        │                    │yes
        ▼                    ▼
  status.json ◄──── apply Xray realitySettings
  (nginx 公开)       rewrite subscribe SNI (可选)
                     systemd timer 周期探活
```

| 概念 | 含义 |
|------|------|
| `service_domains` | 你**已经**在 DNS/证书/反代/CF 上开通的域名角色盘点（gateway 橙云、直连订阅站等）。**不是** Reality 伪装站。 |
| `reality_camouflage_targets` | Reality `serverNames` / `dest` 伪装列表；`enabled` + `priority`；探活失败自动切下一个。 |
| Failover | 选中目标变了 → `mode=FAILOVER`；客户端须改 SNI 或重拉订阅。 |
| Fail-closed | 全部探活失败 → 保留 `last_good`，`mode=FAIL_CLOSED`，不盲目换到坏目标。 |

## 文件说明

| 路径 | 用途 |
|------|------|
| `reality_camouflage.py` | 探活、写 Xray conf、可选改写订阅 SNI、发布 status |
| `templates/config.yaml` | 配置模板（示例值） |
| `systemd/*` | `reality-camouflage-health.{service,timer}` |
| `nginx/reality-status.snippet.conf` | `/reality/status.json` location 片段 |
| `examples/status.json` | 无密钥 status 示例 |
| `examples/client-clash-meta.yaml` | Clash Meta 客户端占位模板 |
| `examples/client-sing-box.json` | sing-box 客户端占位模板 |

## 快速配置

1. 安装依赖：`python3` + `PyYAML`（`pip install pyyaml` 或发行版包）。
2. 复制模板：

```bash
sudo mkdir -p /etc/v2ray-agent/reality-manager \
  /var/lib/reality-manager /var/log/reality-manager /var/www/reality-status
sudo cp reality_camouflage.py /etc/v2ray-agent/reality-manager/
sudo cp templates/config.yaml /etc/v2ray-agent/reality-manager/config.yaml
# 编辑 inbound_tag / xray_conf_file / service_domains / subscribe_paths / address_hint
```

3. 安装 timer：

```bash
sudo cp systemd/reality-camouflage-health.service /etc/systemd/system/
sudo cp systemd/reality-camouflage-health.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now reality-camouflage-health.timer
```

4. 在**直连域名**的 nginx vhost 中加入 `nginx/reality-status.snippet.conf`（勿把 Reality TCP 挂在 Cloudflare 橙云后面）。

5. 试跑：

```bash
sudo python3 /etc/v2ray-agent/reality-manager/reality_camouflage.py inventory
sudo python3 /etc/v2ray-agent/reality-manager/reality_camouflage.py run
sudo python3 /etc/v2ray-agent/reality-manager/reality_camouflage.py status
# 强制切目标（需该 id 探活成功）:
sudo python3 .../reality_camouflage.py run --force-id microsoft
```

## 客户端如何对齐 SNI

- 连接地址：用 `service_domains` 里 **直连** 的主机名或 `<SERVER_IP>`（见 `client_sync.address_hint`），**不要**对橙云域名拨 Reality。
- `serverName` / Clash `servername`：**必须等于** `status.active.server_name`。
- 服务端 failover 后：重拉订阅（若开启 `subscribe_rewrite`），或手动把客户端 SNI 改成新的 active 值。
- 最小下发机制：公开 `https://direct.example.com/reality/status.json`（无密钥）。更强方案可自行加认证。

## 与 Cloudflare 橙云冲突

- Reality / VLESS+XTLS 是**直连 TCP + TLS 指纹伪装**，不能指望走 Cloudflare 代理（橙云）后再到源站完成 Reality 握手。
- `dns: cloudflare_proxied` 的域名适合做 HTTP(S) 网关/订阅页，**不适合**作为客户端 Reality `server` 地址。
- 推荐：单独 A 记录灰云/直连域名（或裸 IP）给 Reality；橙云域名继续给网关。

## 回退方法

1. 恢复 Xray 配置备份（部署脚本/运维应在改 conf 前留下 `*.bak.*`），然后 `systemctl restart xray`。
2. 停探活：`systemctl disable --now reality-camouflage-health.timer`。
3. 手工把 `realitySettings.dest` / `serverNames` 改回已知可用伪装站并重启 xray。
4. 需要固定某伪装目标时：配置里只 `enabled: true` 一项，或 `run --force-id <id>`。

## 安全注意

- 本工具**从不**在日志里写 private key / UUID / shortId。
- 不要把生产 `.env`、Reality 私钥、真实 `status` 快照、完整订阅内容提交进 git。
- 发布前再次搜索真实域名与 IP。

## License

MIT（运维脚本，按需使用）。
