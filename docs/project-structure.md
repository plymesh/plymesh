# 目录规范

| 目录 | 放什么 | 不放什么 |
|---|---|---|
| `crates/` | 供开发者引用的库 | 可执行程序 |
| `apps/` | 供用户直接运行的程序 | 可复用的协议或传输逻辑 |
| `examples/` | 使用 SDK 或中继接口的示例，每个示例是一个独立的小项目 | 正式产品功能 |
| `deploy/` | Dockerfile、Compose 文件、systemd 单元、示例配置 | 真实密钥、线上配置 |
| `packaging/` | 安装包的描述和安装脚本，由 `scripts/package.sh` 使用 | 程序本身的功能，例如注册服务 |
| `docs/sdk/` | 面向开发者的使用文档 | 设计稿、计划 |
| `docs/protocol.md` | 协议格式 | 使用说明、设计取舍 |
| `docs/app/` | 面向用户的安装和使用文档 | 设计稿、计划 |
| `scripts/` | 构建和检查脚本 | 一次性的个人脚本 |

目录在有实际内容时才创建，不提交空目录。

## 模块

| 模块 | 职责 | 状态 |
|---|---|---|
| `crates/plymesh-proto` | 协议格式、握手和会话加密 | 开发中 |
| `crates/plymesh-network` | 虚拟网络的成员证明、名册，以及组网程序与成员之间的消息，中继不需要 | 开发中 |
| `crates/plymesh-system` | 系统服务、本机命令、私有文件、日志，以及可翻译的消息，供 `plymesh-client` 和 `plymesh-control` 使用，不面向开发者 | 开发中 |
| `crates/plymesh-client-commands` | 命令行和桌面界面与正在运行的 `plymesh-client` 通信的格式，以及 `doctor` 的检查，不面向开发者 | 开发中 |
| `crates/plymesh-page` | 桌面界面和组网程序的网页共用的文件：Preact、样式和基本组件。没有构建步骤，不面向开发者 | 开发中 |
| `crates/plymesh-callback` | 用签名的 HTTP 请求询问使用者自己的服务，供 `plymesh-relay` 和 `plymesh-control` 使用，不面向开发者 | 开发中 |
| `crates/plymesh-udp` | 一次发送多个 UDP 包（Linux、Windows），供核心库和中继使用，不面向开发者 | 开发中 |
| `crates/plymesh` | 核心 P2P 库，对外入口 | 开发中 |
| `crates/plymesh-local` | 应用使用本机 `plymesh-client` 的接口，不依赖 `plymesh` | 开发中 |
| `crates/plymesh-netstack` | 检查 IP 包，把它们装入数据报，在本机终结 TCP 连接。只处理内存中的数据，不碰系统接口，不含 `unsafe` | 开发中 |
| `crates/plymesh-ffi` | 其他语言的绑定 | 未创建 |
| `apps/plymesh-relay` | 自建中继服务端 | 开发中 |
| `apps/plymesh-control` | 组网程序：持有网络的密钥，决定谁能加入，不转发数据。附带管理网页 | 开发中 |
| `apps/plymesh-client` | 开箱即用的客户端：加入网络和虚拟网卡、一台机器上的应用共用的节点、端口转发和文件传输 | 开发中 |
| `apps/plymesh-desktop` | 客户端的窗口和托盘，只与正在运行的 `plymesh-client` 通信。编译需要系统的网页组件，因此不在默认成员中 | 开发中 |

## 依赖规则

1. `apps/` 可以依赖 `crates/`，反过来不行。
2. `plymesh` 不能依赖虚拟网卡、`plymesh-netstack` 或 `plymesh-ffi`，必须能在普通权限的进程里运行。
3. `plymesh-proto` 位于最底层，不依赖其他 Plymesh 模块。
4. `plymesh-local` 不依赖其他 Plymesh 模块，使用它的应用因此不包含网络和加密代码。
5. `plymesh` 和 `plymesh-relay` 不能依赖 `plymesh-network`：中继只检查通行证，不知道虚拟网络的存在。
6. `plymesh-system` 除 `plymesh-local` 外不依赖其他 Plymesh 模块。
7. `plymesh-control` 不能依赖虚拟网卡和 `plymesh-netstack`，它不是网络的成员；`plymesh-client` 只能在测试中依赖它。
8. `plymesh-client-commands` 只依赖 `plymesh-local` 和 `plymesh-system`，使用它的程序因此不包含网络代码。
9. `plymesh-desktop` 也不能依赖核心库、`plymesh-network`、`plymesh-netstack` 和虚拟网卡：它不启动自己的节点，出错时不影响网络。
10. `plymesh`、`plymesh-relay` 和 `plymesh-client` 不能依赖 `hyper`：只有组网程序带有网页服务端。

除第 3 条外由 `scripts/check-layers.sh` 在 CI 中检查（需要 `jq`）。第 2 条按已知包名检查，引入新的虚拟网卡库时要同步更新脚本。

## 命名

- 包名和目录名一致，使用 `plymesh-` 前缀，核心库直接叫 `plymesh`。
- 文档文件名使用小写英文和连字符，例如 `getting-started.md`。
