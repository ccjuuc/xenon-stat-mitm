# XL Stat MITM（分享用）

一键抓取并解码迅数 `data_list`（`rcv-x.xunlei.com`）。

默认启动：

`%LOCALAPPDATA%\XunleiBrowser\Application\XunleiBrowser.exe`

并自动设置 xbase 代理环境变量。

---

## Windows 用户（推荐，无需 Python）

1. 拿到 **`dist\xl_stat_mitm\` 整个目录**（非单文件：含 `xl_stat_mitm.exe` + `_internal\`）
2. 运行 `xl_stat_mitm.exe`（若已有本工具 / mitmweb / `--exe` 目标浏览器在跑，会先自动结束再启动）

会：启动 mitmweb → 设环境变量 → 开迅雷浏览器 → 打开 http://127.0.0.1:8081  

关闭迅雷浏览器后，本工具（含 mitmweb）会自动退出。

解码日志：与 exe **同目录** 的 **`xl_stat_decoded.log`**（规则解码结果）  
全量 HTTP：同目录 **`xl_stat_logs\<域名>.log`**（按 Host 分文件，记录请求和响应；图片/CSS/JS/字体/音视频等静态文件不记；每次重启清空）

指定浏览器路径（统一 `--key=value`）：

```bat
xl_stat_mitm.exe --browser=D:\path\XunleiBrowser.exe
xl_stat_mitm.exe --exe=D:\path\XunleiBrowser.exe
xl_stat_mitm.exe --path=D:\path\XunleiBrowser.exe
```

把其它 `--key=value` 转传给浏览器（主程序）：

```bat
xl_stat_mitm.exe --browser=D:\path\XunleiBrowser.exe --xl-player-dev-url=http://127.0.0.1:9529/

REM 无 --browser= 时，默认路径启动浏览器，其余参数同样转传
xl_stat_mitm.exe --xl-player-dev-url=http://127.0.0.1:9529/
```

或环境变量：

```bat
set XL_STAT_BROWSER=D:\path\XunleiBrowser.exe
xl_stat_mitm.exe
```

其它子命令：`xl_stat_mitm.exe web` / `browser` / `dump` / `decode-file ...`

---

## 维护者：打 Windows 包

本机需 Python 3.10+（仅打包机）：

```bat
cd tools\xl-stat-mitm
build_windows.cmd
```

产物：`dist\xl_stat_mitm\`（**onedir**，分享整个文件夹）

可选：`set XL_STAT_PYTHON=C:\path\to\python.exe` 再跑 build。

---

## 开发用（需本机 Python）

```bat
start.cmd
start.cmd --browser=D:\path\XunleiBrowser.exe
start.cmd --browser=D:\path\XunleiBrowser.exe --xl-player-dev-url=http://127.0.0.1:9529/
```

或：

```bash
python3 xl_stat_mitm.py start --browser=/path/to/app
python3 xl_stat_mitm.py start --browser=/path/to/app --xl-player-dev-url=http://127.0.0.1:9529/
./start.sh --browser=/path/to/app
```

依赖：`pip install -r requirements.txt`（`start` 时也会自动装）。

---

## 浏览器环境变量（可配置）

启动浏览器时**自动加载 exe 同目录**的 `env_map.json`（不存在则自动生成）：

```json
{
  "_XL_STAT_5128fec1-a854-489a-9c56-9e022f487759_": "1",
  "_XL_STAT_Proxy_Host": "{host}",
  "_XL_STAT_Proxy_Port": "{port}"
}
```

占位符会在启动时替换：

| 占位符 | 含义 |
|--------|------|
| `{host}` | 代理 Host（默认 `127.0.0.1`） |
| `{port}` | 代理端口（默认 `8866`） |
| `{web_port}` | mitmweb 端口（默认 `8081`） |

可按需增删键值。改完后重新启动工具即可。

可选覆盖浏览器路径：`XL_STAT_BROWSER`（或 `XL_STAT_BROWSER_PATH`）

---

## 域名映射（自动加载）

启动时**自动加载 exe 同目录**的 `host_map.json`（不存在则自动生成默认内容）。

支持两种写法（值类型自动识别）：

```json
{
  "api-pan.xunlei.com": "api-alpha-drive.office.k8s.xunlei.cn",
  "login.xunlei.com": "39.108.58.239"
}
```

| 值类型 | 行为 |
|--------|------|
| 域名 | 改写上游 Host / 连接目标 |
| IP | hosts 风格：连到该 IP，保留原域名 Host/SNI |

改映射：直接编辑 `dist\xl_stat_mitm\host_map.json`。  
禁用某条：前面加 `//` 注释（支持 JSONC）：

```json
{
  // "api-pan.xunlei.com": "api-alpha-drive.office.k8s.xunlei.cn",
  "login.xunlei.com": "39.108.58.239"
}
```

全部禁用：写成 `{}`，或把条目都注释掉。  
`decode_rules.json` / `env_map.json` 同样支持 `//` 与 `/* */`。  
修改后需**重启 mitmweb**才会生效（`decode_rules` 会按文件变更重载）。

---

## 解码规则（通用可配置）

启动时**自动加载 exe 同目录**的 `decode_rules.json`。默认包含迅数 `data_list` 规则，可自行增删：

```json
{
  "rules": [
    {
      "name": "xl-stat-data-list",
      "enabled": true,
      "on": "request",
      "match": {
        "host_exact": ["rcv-x.xunlei.com"],
        "method": ["POST"]
      },
      "extract": {
        "from": "form",
        "field": "data_list"
      },
      "pipeline": ["urldecode", "base64", "gzip", "json"],
      "output": {
        "log": true,
        "show_decoded": true
      },
      "limits": {
        "max_input_bytes": 2097152,
        "max_output_bytes": 8388608,
        "log_rotate_bytes": 52428800,
        "log_backups": 3
      }
    },
    {
      "name": "api-response-cipher",
      "enabled": false,
      "on": "response",
      "match": {
        "host_contains": ["api.example.com"],
        "path_regex": ["^/config(/.*)?$"],
        "status": [200]
      },
      "extract": { "from": "json", "field": "data.cipher" },
      "pipeline": ["base64", "utf8", "json"],
      "output": {
        "log": true,
        "show_decoded": true
      }
    }
  ]
}
```

### on（作用侧）

| 值 | 含义 |
|----|------|
| `request`（默认） | 解码请求；`show_decoded` 只改 mitmweb Request 展示，**不影响实际上游请求** |
| `response` | 解码响应；`show_decoded` 只改 mitmweb Response 展示（contentview `xl-decoded`），**不影响返回给客户端的真实响应** |

request / response 可各匹配一条规则（同侧 first-match）。

### match（匹配，可组合）

| 字段 | 含义 |
|------|------|
| `host_contains` / `host_exact` / `host_regex` | Host |
| `path_contains` / `path_regex` | Path |
| `url_contains` / `url_regex` | 完整 URL |
| `method` | HTTP 方法，如 `POST` |
| `status` / `status_code` | 响应状态码（仅 `on=response` 时有效） |

以上字段推荐写成**数组**（「任一匹配」）；单个值也写成单元素数组：

```json
"match": {
  "host_contains": ["rcv-x.xunlei.com", "stat.xunlei.com"],
  "path_regex": ["^/config(/.*)?$", "^/api/v1/.*"],
  "method": ["POST", "PUT"],
  "status": [200, 201]
}
```

### extract（取值）

| `from` | 说明 |
|--------|------|
| `form` | `application/x-www-form-urlencoded` 字段（`field`） |
| `query` | URL query 参数（始终取自 request） |
| `json` | JSON body；`field` 支持 `a.b.c` |
| `header` | 当前侧的 header（`header` 或 `field`） |
| `body` | 当前侧整个 body |

### output

| 字段 | 说明 |
|------|------|
| `log` | 写入 `xl_stat_decoded.log`（默认 true） |
| `show_decoded` | 是否在 mitmweb 中显示解码结果（默认 true）；**从不改真实请求/响应** |

request / response 的解码展示都通过 `xl-decoded` content view 完成；原始 flow
内容保持不变，可正常导出或重放。

### limits（资源限制）

| 字段 | 默认值 | 说明 |
|------|--------|------|
| `max_input_bytes` | 2 MiB | 单条规则允许处理的最大提取值 |
| `max_output_bytes` | 8 MiB | 每个 pipeline 步骤允许产生的最大结果；同时限制 gzip/zlib 解压 |
| `log_rotate_bytes` | 50 MiB | 当前日志达到该阈值时轮转 |
| `log_backups` | 3 | 保留的历史日志数量；`0` 表示轮转时直接清空旧日志 |

轮转文件名为 `xl_stat_decoded.log.1`、`xl_stat_decoded.log.2` 等。限制可按规则覆盖；
未配置时使用以上安全默认值。

### pipeline（按序处理）

步骤可以是字符串，或带参数的对象。

**基础步骤：**  
`urldecode` / `urldecode_plus` / `base64` / `base64url` / `hex` / `hex_encode` / `gzip` / `zlib` / `utf8` / `json` / `json_compact` / `strip`

**解密步骤（对象写法）：**

```json
"pipeline": [
  "base64",
  {
    "op": "aes",
    "mode": "cbc",
    "key": "hex:00112233445566778899aabbccddeeff",
    "iv": "hex:0102030405060708090a0b0c0d0e0f10",
    "padding": "pkcs7"
  },
  "utf8",
  "json"
]
```

也支持简写：`{"aes": {"mode":"cbc","key":"...","iv":"..."}}`

| op | 说明 |
|----|------|
| `aes` | AES 解密；`mode`: `ecb` / `cbc` / `cfb` / `ofb` / `ctr` / `gcm`；`padding`: `pkcs7`(默认) / `zero` / `none` |
| `des3` | 3DES；`mode`: `ecb` / `cbc`；key 16/24 字节 |
| `rc4` | RC4/ARC4；需要 `key` |
| `xor` | 循环异或；需要 `key` |

**key / iv / tag 编码前缀：**

| 写法 | 含义 |
|------|------|
| `"plain-secret"` | UTF-8 |
| `"hex:deadbeef"` | 十六进制 |
| `"base64:..."` | Base64 |
| `"env:MY_AES_KEY"` | 从环境变量读取（值本身也可带 `hex:`/`base64:`） |

GCM：默认认为密文末尾带 16 字节 tag（可用 `tag_len` 改）；或单独设 `"tag": "hex:..."`。可用 `"aad"` 传附加认证数据。

第一条匹配成功的规则生效。输出写入 `xl_stat_decoded.log`，并通过 content view
显示解码内容，不修改捕获到的原始请求或响应。

---

## 说明

- 迅数默认约 30s 批量，一条 HTTP 可能含多条 event
- 分享给同事：发整个 `dist\xl_stat_mitm\` 目录（不要只发 exe）
