# Plymesh

多路径 P2P 传输库，以及基于它的开箱即用组网工具。

> 项目处于早期阶段，接口和协议随时可能不兼容地修改，协议尚未经过独立的安全评审。目前节点可以经自建中继连接并自动打洞直连，屏蔽 UDP、只放行 HTTPS 或必须经过 HTTP 代理的网络也能使用，并能同时使用多个网络接口和多条路径，由策略决定哪些数据走哪里。

- **给开发者**：`crates/plymesh`，可嵌入应用的 P2P 库，不需要管理员权限。
- **给用户**：`apps/`，可直接运行的程序：客户端 `plymesh-client`（端口转发、传文件，并让其他应用共用一个节点）和自建中继 `plymesh-relay`。虚拟网卡组网还在计划中。

## 构建

```sh
cargo build --workspace
```

试一试（两个终端，在同一台机器或同一局域网内；跨网络时需要中继，用法见示例开头的说明）：

```sh
cargo run -p plymesh-example-echo -- listen
cargo run -p plymesh-example-echo -- connect <上一条命令显示的地址>
```

## 文档

- [使用 SDK](docs/sdk/getting-started.md)
- [使用客户端](docs/app/client.md)：端口转发、传文件
- [编写使用客户端的应用](docs/app/local.md)，任何语言都可以
- [自建中继](docs/app/relay.md)，有现成的 Docker 镜像
- [协议格式](docs/protocol.md)
- [目录规范](docs/project-structure.md)

## 测试

```sh
cargo test --workspace
cargo test --release -p plymesh-relay --test endpoint -- --ignored   # 经中继传输 1 GiB
```

模糊测试需要 nightly 工具链和 `cargo-fuzz`：

```sh
cd crates/plymesh-proto
cargo +nightly fuzz run parsers
cargo +nightly fuzz run network
cd ../plymesh
cargo +nightly fuzz run connection
cargo +nightly fuzz run addresses
```

## 许可证

[MIT](LICENSE)
