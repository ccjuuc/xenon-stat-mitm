# XL Stat MITM（分享用）

一键抓取并解码迅数 `data_list`（`rcv-x.xunlei.com`）。

默认启动：

`%LOCALAPPDATA%\XunleiBrowser\Application\XunleiBrowser.exe`

并自动设置 xbase 代理环境变量。

---

## Windows 用户（推荐，无需 Python）

1. 拿到 **`dist\xl_stat_mitm\` 整个目录**（非单文件：含 `xl_stat_mitm.exe` + `_internal\`）
2. 运行 `xl_stat_mitm.exe`（会清理当前端口上确认属于本目录工具的旧代理；默认重启完整路径匹配的目标浏览器）

会：启动 mitmweb → 设环境变量 → 开迅雷浏览器 → 打开 http://127.0.0.1:8081  

内置 mitmproxy / mitmweb **12.2.3**。可运行 `xl_stat_mitm.exe --version` 查看包内版本。
mitmweb 12 需要登录令牌；默认启动会自动打开本次带令牌的地址。仅启动代理时，可运行
`xl_stat_mitm.exe web --open-browser` 自动打开已认证的界面，或使用代理控制台显示的完整地址。

关闭迅雷浏览器后，本工具（含 mitmweb）会自动退出。

代理默认仅监听 `127.0.0.1`。`start` / `web` / `dump` 可用 `--host=地址` 指定代理监听地址；Web 页面仍只监听本机。无关服务占用端口时会报错退出，不结束该服务；启动失败或中断时会回收本次创建的代理进程。

代理监听地址和端口、Web 端口和登录令牌、域名改写所需的连接策略以本工具启动设置为准，不会被用户目录下的 mitmproxy YAML 配置覆盖；原 CA 目录继续使用。

解码日志：exe 同目录下的 **`xl_stat_logs/xl_stat_decoded.log`**（规则解码结果）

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

其它子命令：`xl_stat_mitm.exe config` / `web` / `browser` / `dump` / `decode-file ...`

---

## 维护者：打 Windows 包

本机需 Python 3.12+（仅打包机）；当前固定使用 mitmproxy / mitmweb **12.2.3**。

首次准备开发环境（推荐使用项目内虚拟环境）：

```bat
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

已有 Python 3.11 或更早版本创建的 `.venv`，需改用 Python 3.12+ 重新创建。然后打包：

```bat
build_windows.cmd
```

产物：`dist\xl_stat_mitm\`（**onedir**，分享整个文件夹）

更新前关闭正在运行的工具。打包先生成到 `build/package/`，成功后更新程序；若目标 EXE 仍在运行，脚本会停止部署并保留新包。`_internal/` 与新包同步并移除过时的运行库，保留 `dist/xl_stat_mitm/` 已有外置配置和日志，不覆盖通用配置及 EXE 专属配置。

缺少的统一配置会从三份源码模板补齐，已有同名统一配置保持不变。

`build_windows.cmd` 和 `start.cmd` 优先使用 `XL_STAT_PYTHON`，其次是项目内 `.venv\Scripts\python.exe`，最后查找符合 Python 3.12+ 要求的系统解释器。可选：`set XL_STAT_PYTHON=C:\path\to\python.exe` 再运行脚本。

---

## 开发用（需本机 Python）

需要 Python 3.12+。Windows 可按上面的步骤准备 `.venv`，然后：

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

macOS / Linux 可先运行 `python3 -m venv .venv`，再运行 `.venv/bin/python -m pip install -r requirements.txt`。`start.sh` 同样优先使用 `XL_STAT_PYTHON`，其次使用项目 `.venv`，最后查找 Python 3.12+ 的系统解释器。

依赖：`python -m pip install -r requirements.txt`（`start` 时也会自动装）；安装依赖时使用与启动脚本相同的解释器。

---

## 一个环境一份配置

五类配置集中在同一个 JSONC 文件中，都受 `--exe-index` 控制。文件放在 **xl_stat_mitm.exe 同目录**（源码运行时放在脚本同目录），EXE 名称取目标文件名去掉 `.exe`。

| 文件 | 用途 |
|------|------|
| `config.json` | 通用模板；不指定目标 EXE 或 index 的 `config` / `web` / `dump` 直接使用它 |
| `XunleiBrowser_config.json` | 迅雷浏览器未指定编号／名称时的独立配置 |
| `XunleiBrowser_test_config.json` | `--exe-index=test` 的完整配置 |
| `XunleiBrowser_online_config.json` | `--exe-index=online` 的完整配置 |
| `XunleiBrowser_2_config.json` | `--exe-index=2` 的完整配置 |

结构如下，每一组的写法在后文说明：

```jsonc
{
  "version": 1,
  "host_map": { "hosts": {}, "host_rewrite": {} },
  "env_map": {},
  "browser_args": { "args": [] },
  "decode_rules": { "rules": [] },
  "response_rules": { "rules": [] }
}
```

**选中后只读取这一份文件。** 缺少的组视为空，不再从默认文件或其他环境补齐；例如 `host_map` 为空就没有域名映射，缺少 `response_rules` 就不改写响应。`{}` 是合法的全空配置。文件有误时启动报错，不切换到其他环境。所有文件支持 `//` 和 `/* */` 注释，字符串中的 URL 不受影响。

### 自动创建与首次保存参数

指定目标 EXE 和 `--exe-index=test`，即选择 `<EXE>_test_config.json`。文件不存在时，优先使用包内同名模板，再从 `<EXE>_config.json`、`config.json` 的可用模板初始化。因此删除 test 文件后重新创建，会恢复包内的 test 初始设置。只在创建时复制模板，后续各环境独立；不会复制另一个名称／编号的配置。

不传 `--exe-index` 时，从该 EXE 的统一配置名中选出**最大正整数编号**；没有数字编号时选择或创建 `<EXE>_config.json`。`test`、`online`、`qa-2` 等名称必须显式指定，不参与最大编号选择。数字不允许前导零；名称以英文字母开头，后续可含字母、数字、`_`、`-`，文件名匹配不区分大小写。

首次创建配置时，启动命令中转传给目标 EXE 的参数会保存进 `browser_args.args`。配置已存在后，命令行参数仅覆盖本次运行，不写回文件。`--exe`、`--exe-index`、代理监听端口等工具自身选项不存入 `browser_args`。

可先用 `config` 命令初始化或验证配置，**不会启动代理或目标 EXE**：

```bat
REM 初始化或验证通用配置
xl_stat_mitm.exe config

REM 首次创建 qa 配置并保存目标程序参数；已有文件只验证，不覆盖
xl_stat_mitm.exe config --exe="G:\xl-browser\src\out\release_64\XunleiBrowser.exe" --exe-index=qa --enable-logging --remote-debugging-port=9223
```

启动日志显示实际选中的统一文件路径，代理子进程沿用同一文件。

### 测试与线上共用一套程序

新构建只提供以下三份外置模板，不再分别发布五类配置文件：

```text
xl_stat_mitm.exe
_internal/
config.json                       # 通用模板：域名映射为空
XunleiBrowser_test_config.json     # 39 条 IP 映射、2 条域名改写及四个测试启动参数
XunleiBrowser_online_config.json   # 域名映射和额外启动参数为空
```

三份模板都保留默认代理环境变量、迅数解码规则及九条默认禁用的响应改写示例；线上模板不会启用测试映射或响应改写。

```bat
REM 测试：加载 test 文件全部五组配置
xl_stat_mitm.exe --exe-index=test

REM 线上：加载 online 文件全部五组配置
xl_stat_mitm.exe --exe-index=online

REM 四个测试参数从 test 文件的 browser_args 加载
xl_stat_mitm.exe --exe="G:\xl-browser\src\out\release_64\XunleiBrowser.exe" --exe-index=test

REM 本次覆盖调试端口，不修改 test 文件
xl_stat_mitm.exe --exe="G:\xl-browser\src\out\release_64\XunleiBrowser.exe" --exe-index=test --remote-debugging-port=9333

REM 只启动代理，使用 chrome 的第 2 套配置
xl_stat_mitm.exe web --exe=chrome.exe --exe-index=2
```

`start`（默认命令）、`browser`、`web`、`dump` 和 `config` 都支持 `--exe-index`。`browser` 只应用 `env_map` 和 `browser_args` 启动目标程序；需要同时切换代理规则时重新运行 `start`。`web` / `dump` 不启动目标浏览器，也不会把 `browser_args` 传给 mitmproxy。

| 配置组 | 修改后生效时机 |
|--------|----------------|
| `host_map` | 重启工具／mitmweb |
| `env_map`、`browser_args` | 重新启动目标浏览器 |
| `decode_rules`、`response_rules` | 保存当前选中的文件后，后续请求／响应热更新 |

---

## 浏览器环境变量（可配置）

可选 `--no-close-browser`（`start` / `browser`，也支持省略 `start`）：保留已运行的目标浏览器，不强制结束，也不启动替代进程。`start` 仍会启动 mitmweb、打开带登录令牌的 Web 页面，并等待浏览器退出。未传此参数时保持原行为。

```bat
xl_stat_mitm.exe start --exe="G:\xl-browser\src\out\release_64\XunleiBrowser.exe" --exe-index=hosts_capture --no-close-browser
```

已有进程无法接收新的 `env_map` / 浏览器参数，因此只有原本已配置为使用该代理的流量能够被抓取。如果浏览器未运行，该参数仍正常启动浏览器并应用配置。`--` 后的同名参数会透传给目标程序。

启动浏览器时读取所选统一文件的 `env_map`。以下是该组的默认内容（替换 `env_map` 的值，不是整个文件）：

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

## 浏览器命令行参数（可配置）

所选统一文件的 `browser_args` 保存传给 `--exe` 指定目标程序的命令行参数；`env_map` 设置目标进程的环境变量。`--exe`、`--exe-index`、代理端口等 **xl_stat_mitm 自身的选项仍写在启动命令中，不放进 browser_args**。

`XunleiBrowser_test_config.json` 的 `browser_args` 已提供以下内容：

```jsonc
{
  // 每个字符串是一个参数项；无需添加命令行转义引号。
  "args": [
    "--enable-logging",
    "--remote-debugging-port=9223",
    "--enable-videovrx",
    "--xl-bookmark-test-env"
  ]
}
```

使用 `xl_stat_mitm.exe --exe="G:\xl-browser\src\out\release_64\XunleiBrowser.exe" --exe-index=test`，即可将上述四项参数传给浏览器。`XunleiBrowser_online_config.json` 的 `browser_args.args` 为空，选择 `--exe-index=online` 时不从配置追加参数。

推荐将带值选项写成一个字符串，如 `"--remote-debugging-port=9223"`；也支持拆成两个字符串 `"--remote-debugging-port", "9223"`。包含空格的值保留在对应字符串内，例如 `"--user-data-dir=C:\\Browser Profiles\\test"`，不要额外包裹命令行引号。

命令行显式传入的同名选项优先，支持 `--key=value` 和 `--key value`。例如配置中的端口为 `9223`，启动命令再加 `--remote-debugging-port=9333`，浏览器收到的端口就是 `9333`，其余配置参数继续保留。配置已存在时，显式命令行参数不会保存进文件；将 `browser_args` 设为 `{}` 或 `{"args": []}` 可清空该环境的默认参数，显式命令行参数仍会转传。

拆分写法会将开关后紧跟且不以 `-` 开头的一项视为它的值。为避免布尔开关后面的 URL 或文件被误认为值，建议带值选项使用 `=`，位置参数放在 `--` 后。配置数组中的 `"--"` 会作为目标程序的分隔符保留。启动命令中的第一个 `--` 由工具消费，用来强制转传后续参数；若目标程序也需要这个分隔符，可写成 `xl_stat_mitm.exe --exe-index=test -- -- https://example.com`。

支持 JSONC 的 `//` 和 `/* */` 注释。文件在启动时加载，修改后需重新启动目标浏览器；使用默认 `start` 命令时，重新启动工具即可生效。

---

## 域名映射（自动加载）

读取所选统一文件的 `host_map`。同名 EXE 可用序号或名称区分配置。以下内容是 `host_map` 的值，分为两组：

```jsonc
{
  "hosts": {
    // 指定连接 IP，保留逻辑域名的 Host / SNI
    "login.xunlei.com": "39.108.58.239",
    "pan.xunlei.com": "10.10.63.137"
  },
  "host_rewrite": {
    // 替换逻辑域名，同时修改上游 Host / SNI
    "api-pan.xunlei.com": "api-alpha-drive.office.k8s.xunlei.cn"
  }
}
```

| 分组 | 内容 | 行为 |
|------|------|------|
| `hosts` | 域名 → IPv4 / IPv6 地址 | 连接指定 IP，保留逻辑域名的 Host / SNI |
| `host_rewrite` | 域名 A → 域名 B | 将上游逻辑域名、Host / SNI 改为 B |

**先执行一次 `host_rewrite`，再用改写后的域名查询 `hosts`。** 例如同时指定域名替换和连接 IP：

```json
{
  "hosts": {
    "api-alpha-drive.office.k8s.xunlei.cn": "10.10.63.137"
  },
  "host_rewrite": {
    "api-pan.xunlei.com": "api-alpha-drive.office.k8s.xunlei.cn"
  }
}
```

请求 `https://api-pan.xunlei.com/api` 时，上游 Host / SNI 为 `api-alpha-drive.office.k8s.xunlei.cn`，实际连接 `10.10.63.137`。若 `hosts` 没有改写后的域名 B，则按 B 正常解析，**不会回退到 `hosts[A]`**。`host_rewrite` 不递归：即使另有 B → C，也只执行 A → B；没有域名替换时，直接查原域名的 `hosts`。

两组共用所选统一文件。缺少某组时，该组视为空，不从默认配置补充条目。将 `host_map` 设为 `{}` 或 `{"hosts": {}, "host_rewrite": {}}` 可全部禁用。

改映射时，直接编辑启动日志中显示的统一文件中的 `host_map`。支持 JSONC 的 `//` 和 `/* */` 注释，可注释单条映射来禁用；其他组同样支持注释。

域名映射在启动时加载，修改后需**重启 mitmweb**才会生效。`decode_rules` 和 `response_rules` 根据这份统一文件的变更热加载。解码规则在运行中被删除或暂时写坏时，会警告并保留上一次有效规则；文件修复后继续从原路径重载，不切换到默认配置。

---

## 响应改写（修改返回内容和状态码）

统一文件的 `response_rules` 会**真正修改返回给客户端的响应**。服务器仍会收到并执行请求，代理收到响应后再改写；它不是跳过服务器的本地 mock。`decode_rules` 则只负责解码展示，不修改实际流量。

例如用 `--exe-index=test` 启动时，编辑 `XunleiBrowser_test_config.json` 的 `response_rules`。三份模板附带 9 条带中文注释的常用示例，全部为 `enabled: false`，因此默认不改流量。选择需要的示例，调整匹配条件及返回内容后再启用。

| 示例 | 匹配路径 | 修改效果 |
|------|----------|----------|
| `01-api-status-400` | `/api` | 仅将状态码改为 400 |
| `02-token-json` | `/token` | 替换完整 token JSON，保留状态码 |
| `03-error-status-and-json` | `/api/error` | 返回 401 和登录过期 JSON |
| `04-plain-text` | `/health` | 返回纯文本 `OK` |
| `05-empty-json-list` | `/api/list` | 返回空数组 `[]` |
| `06-response-headers` | `/api/cache` | 设置禁止缓存等响应头，删除 ETag / Last-Modified |
| `07-match-host-method-path-and-status` | `/api/items/数字ID` | 限定域名、GET/POST 和原始 500/502/503，改为 200 和示例 JSON |
| `08-no-content-204` | `/api/empty` | 返回 204，自动清空正文 |
| `09-redirect-302` | `/old-path` | 返回 302 和 Location，清空正文 |

示例 07 限定 `api.example.com`；其余示例默认不限制域名，可在 `match` 中增加 `host_exact`。未指定方法则匹配所有方法。`json` / `body` 是整段替换，不会合并原 JSON 字段。

### 修改指定接口的响应

将 `XunleiBrowser_test_config.json` 中的 `response_rules` 替换为以下对象，把域名和路径改成实际接口（保留文件里的其他组）：

```json
{
  "rules": [
    {
      "name": "example-response-rewrite",
      "enabled": true,
      "match": {
        "host_exact": "api.example.com",
        "path_exact": "/api/example",
        "method": "GET"
      },
      "response": {
        "status_code": 200,
        "json": {
          "code": 0,
          "message": "mock response"
        },
        "headers": {
          "Content-Type": "application/json; charset=utf-8"
        }
      }
    }
  ]
}
```

```bat
xl_stat_mitm.exe --exe-index=test
```

然后重新触发该 GET 请求；例如 `https://api.example.com/api/example?page=1` 也会命中，因为 `path_exact` 不包含 query。此功能需要启动包含响应改写功能的新版程序。启动后，编辑日志中显示的所选配置文件会自动重载，后续响应使用新规则；已经完成的请求不受影响。文件临时损坏或被删除时，保留上一次有效规则并警告，修复后继续从同一路径加载。要切换配置名称或加载另一文件，需要重新启动。

### 匹配条件与处理顺序

| `match` 字段 | 含义 |
|-------------|------|
| `host_exact` | 客户端请求的域名，不区分大小写 |
| `path_exact` | 精确路径，不含 `?` 之后的 query |
| `path_contains` / `path_regex` | 路径包含文本／正则匹配，包含 query |
| `url_exact` / `url_contains` / `url_regex` | 完整 URL 精确／包含／正则匹配 |
| `method` | 请求方法，例如 `GET`、`POST`，不区分大小写 |
| `status_code` | 改写前的响应状态码，例如 `500` |

Host 和 URL 使用客户端的原始目标，`host_map` 改写上游目标不影响匹配。每个字段可以是单个值或数组；**不同字段必须同时满足，同一数组内任意一个值匹配即可**。例如 `"method": ["GET", "POST"]`、`"status_code": [500, 502]`。

在 mitmweb 中编辑请求后重放，会按本次编辑后的原始目标重新匹配；未改目标的重放只应用一次域名映射，不沿用上次改写结果继续执行下一条映射。

规则从上到下检查，**第一条启用且匹配的规则生效**，不继续叠加后续规则。每条规则至少提供一个匹配条件和一个改写动作。

### 仅修改状态码或正文

保留上例的 `name`、`enabled` 和 `match`，按需替换整个 `response` 对象。

只改状态码，保留原正文：

```json
"response": { "status_code": 503 }
```

只替换 JSON 正文，保留原状态码：

```json
"response": {
  "json": { "code": 0, "data": [] },
  "headers": { "Content-Type": "application/json; charset=utf-8" }
}
```

替换为 UTF-8 文本，同时设置或删除响应头：

```json
"response": {
  "body": "temporarily unavailable",
  "headers": {
    "Content-Type": "text/plain; charset=utf-8",
    "Cache-Control": "no-store",
    "ETag": null
  }
}
```

`status_code` 为 200–599 的整数。`json` 可以是任意 JSON 值，包括数组和 `null`；`body` 必须是字符串，二者不能同时设置，都是**替换整个正文**。`headers` 中字符串表示设置响应头，`null` 表示删除。HEAD 请求及 204、205、304 状态遵循无正文规则，不会发送配置中的正文。

不支持在 `headers` 中设置或删除 `Content-Encoding`，这类配置会报错；替换正文时工具会自动清理原压缩信息。替换上游 206 的完整正文且未指定状态码时，自动改为 200 并清理旧的 Range 信息；可以显式设置其他状态码，但不能将 `status_code: 206` 与 `body` / `json` 组合。仅修改普通响应头时仍保留合法的 206 正文和范围信息。

### 关闭规则与线上隔离

关闭单条规则，将其 `enabled` 改为 `false`；关闭所选环境的全部改写，将 `response_rules` 设为：

```json
{ "rules": [] }
```

例如在 `XunleiBrowser_online_config.json` 中将 `response_rules` 设为上述空对象，然后使用 `--exe-index=online` 启动。其他文件中的启用规则不会补入线上配置。删除所选文件在本次运行中会保留旧规则，下次启动可能重新初始化该配置，**不能用删除文件代替关闭规则**。

---

## 解码规则（可配置）

启动时读取统一文件的 `decode_rules`，并监控所选文件的变更以重载规则。模板默认包含迅数 `data_list` 规则，可自行增删。以下示例只替换 `decode_rules` 的值：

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
| `log` | 写入 `xl_stat_logs/xl_stat_decoded.log`（默认 true） |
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

轮转文件也放在 `xl_stat_logs` 目录，文件名为 `xl_stat_decoded.log.1`、`xl_stat_decoded.log.2` 等。限制可按规则覆盖；
未配置时使用以上安全默认值。

HTTP 正文解压也受大小限制：流量日志最多解析 1 MiB 正文，规则的 body / form / json 提取使用 `max_input_bytes` 上限。gzip、deflate、Brotli 和 zstd 均按上限解压；超限或无法安全解压时，日志记录摘要，规则提取报告失败，不完整展开正文，也不改变实际转发的原始字节。已识别的二进制媒体只记录类型和大小。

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

第一条匹配成功的规则生效。输出写入 `xl_stat_logs/xl_stat_decoded.log`，并通过 content view
显示解码内容，不修改捕获到的原始请求或响应。

---

## 说明

- 迅数默认约 30s 批量，一条 HTTP 可能含多条 event
- 分享给同事：发整个 `dist\xl_stat_mitm\` 目录（不要只发 exe）
