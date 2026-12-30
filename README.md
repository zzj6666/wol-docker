# 内网唤醒（Wake-on-LAN）Docker

一个轻量容器：**网页 + HTTP API**，用来给同一局域网内的电脑发送 Wake-on-LAN 魔术包开机。
零第三方依赖（Python 标准库），镜像约 50MB。

- 源码：[github.com/zzj6666/wol-docker](https://github.com/zzj6666/wol-docker)
- 镜像：[hub.docker.com/r/zzjnb/wol-docker](https://hub.docker.com/r/zzjnb/wol-docker)

## 直接拉取镜像运行

```bash
docker pull zzjnb/wol-docker:latest

docker run -d --name wol --restart unless-stopped \
  --network host \
  -e WOL_BROADCAST=192.168.0.255 \
  -e WOL_PASSWORD=change-me \
  -v "$(pwd)/data:/data" \
  zzjnb/wol-docker:latest
```

也可以克隆仓库后用 `docker compose up -d`（或 `docker compose up -d --build` 本地构建）。

设置 `WOL_PASSWORD` 后，打开网页会先看到**密码登录页**（只需输入密码，没有用户名）；登录后工具栏可「退出登录」。

如果**不设置** `WOL_PASSWORD`，首次打开网页会进入「首次使用」页面，要求先设置一个登录密码（输入两次确认），设置完成后自动登录。密码会加盐哈希后保存在数据目录的 `auth.json`，不保存明文。之后想改密码，可以设置环境变量 `WOL_PASSWORD` 并重启容器（环境变量优先于 `auth.json`）；或在数据目录删除 `auth.json` 并重启容器，刷新网页后重新设置。

## 前置条件

1. 容器所在机器和要唤醒的电脑在**同一个局域网**。
2. 目标电脑的 BIOS/UEFI 已开启 **Wake-on-LAN / Power On By PCI-E**，系统网卡属性里开启了「魔术包唤醒」。
3. 目标电脑用**有线网卡**（Wi-Fi 大多不支持 WOL），且关机后网卡仍通电（主板待机供电）。
4. 知道目标电脑有线网卡的 **MAC 地址**，以及所在网段的广播地址（如 `192.168.0.255`）。

## 启动

```bash
cd /root/wol-docker
# 如果网段不是 192.168.0.0/24，先修改 docker-compose.yml 里的 WOL_BROADCAST
docker compose up -d --build
```

打开浏览器访问 `http://<宿主机IP>:8080`。

数据目录默认是项目下的 `./data`，可在项目根目录新建 `.env` 自定义（示例：`WOL_DATA_DIR=/vol1/1000/docker/wol/data`）。

> 必须使用 `network_mode: host`：广播包从宿主机网卡直接发出，才能真正到达局域网。

可选环境变量（在 `docker-compose.yml` 中配置）：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PORT` | `8080` | 网页/API 监听端口 |
| `WOL_BROADCAST` | `255.255.255.255` | 默认广播地址，建议改成网段广播如 `192.168.0.255` |
| `WOL_PORT` | `9` | 默认 WOL 端口（7 也常见，可在添加设备时单独指定） |
| `WOL_PASSWORD` | 空 | 访问密码（只需输入密码）。留空时首次打开网页需先设置密码；填写后直接生效并优先于网页设置的密码 |
| `WOL_TOKEN` | 空 | 兼容旧版的别名；未设置 `WOL_PASSWORD` 时作为密码使用 |
| `WOL_DEVICES` | 空 | 首次启动初始化设备列表，JSON 数组字符串 |

设备列表保存在 `./data/devices.json`，网页设置的密码哈希保存在同目录的 `auth.json`，容器重建不会丢失。添加/编辑设备时 IP 可手动填写（留空自动检测），扫描局域网/刷新状态时会自动更新匹配到的设备 IP。

## HTTP API

所有接口返回 JSON。访问受保护接口时需带请求头 `X-Token: <密码>`（网页登录后会自动携带）。

### 首次设置密码（仅未配置密码时可用）

```bash
curl -X POST http://<宿主机IP>:8080/api/setup \
  -H 'Content-Type: application/json' \
  -d '{"password":"change-me"}'
```

密码至少 4 位。已通过环境变量 `WOL_PASSWORD` 或网页设置过密码后，此接口返回 409。

### 验证密码 / 登录

```bash
curl -X POST http://<宿主机IP>:8080/api/login \
  -H 'Content-Type: application/json' \
  -d '{"password":"change-me"}'
```

密码正确返回 `{"ok":true}`，错误返回 401。

### 获取设备列表

```bash
curl -H 'X-Token: change-me' http://<宿主机IP>:8080/api/devices
```

### 添加设备

```bash
curl -X POST http://<宿主机IP>:8080/api/devices \
  -H 'Content-Type: application/json' \
  -d '{"name":"书房电脑","mac":"AA:BB:CC:DD:EE:FF","ip":"192.168.0.35","broadcast":"192.168.0.255","port":9}'
```

`ip`、`broadcast`、`port` 均可省略；`ip` 用于页面显示，扫描/刷新状态时会按 MAC 自动更新。同一 MAC 不允许重复添加。

### 扫描局域网

```bash
curl http://<宿主机IP>:8080/api/scan
```

返回 `{"networks":["192.168.0.0/24"],"devices":[{"ip":"192.168.0.30","mac":"34:FA:1C:9D:36:1B","hostname":""}]}`。只能发现当前开机的设备，扫描耗时约 2 秒。

### 唤醒设备（按列表下标，从 0 开始）

```bash
curl -X POST http://<宿主机IP>:8080/api/wake \
  -H 'Content-Type: application/json' \
  -d '{"index":0}'
```

### 唤醒设备（直接指定 MAC，无需先添加）

```bash
curl -X POST http://<宿主机IP>:8080/api/wake \
  -H 'Content-Type: application/json' \
  -d '{"mac":"AA:BB:CC:DD:EE:FF","broadcast":"192.168.0.255","port":9}'
```

### 修改设备

```bash
curl -X PUT http://<宿主机IP>:8080/api/devices \
  -H 'Content-Type: application/json' \
  -d '{"index":0,"name":"新名字","mac":"AA:BB:CC:DD:EE:FF","broadcast":"192.168.0.255","port":9}'
```

### 在线状态

```bash
curl http://<宿主机IP>:8080/api/status
```

返回当前在线设备的 MAC 列表 `{"macs":[...],"hosts":[...]}`，基于局域网 ARP 扫描。

### 删除设备

```bash
curl -X DELETE http://<宿主机IP>:8080/api/devices \
  -H 'Content-Type: application/json' \
  -d '{"index":0}'
```

成功后响应示例：

```json
{"ok":true,"mac":"AA:BB:CC:DD:EE:FF","broadcast":"192.168.0.255","port":9,"bytes":102}
```

## 常见问题

- **点了唤醒没反应**：先确认 MAC 是**有线网卡**的、BIOS 和系统都开了 WOL；再确认 `WOL_BROADCAST` 是你电脑所在网段的广播地址（不是容器网段）；抓包可用 `sudo tcpdump -i any udp port 9 -X` 确认包有没有发出去。
- **跨网段/VPS 唤醒**：需要路由器把 UDP 9 定向广播转发到内网，或先连 VPN，再把 `WOL_BROADCAST` 设为内网广播地址。
- 点击设备列表右上角「扫描局域网」，可自动发现在线电脑的 IP 和 MAC，点「添加」即可加入设备列表（支持「全部添加」）。
  - 注意：**只有当前开机的电脑能被扫描到**；关机的电脑不会响应 ARP，需要先手动记下它的 MAC 地址添加。
  - 主机名通过反向 DNS 获取，若路由器/电脑未提供则显示为「设备 + IP」。
- **查看日志**：`docker logs -f wol`
