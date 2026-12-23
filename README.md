# Plymesh

多路径 P2P 传输库，以及基于它的开箱即用组网工具。

> 项目处于早期阶段，还不能使用。目前完成了握手和会话加密（`plymesh-proto`）以及中继（`plymesh-relay`），还没有能连接中继的客户端。协议尚未经过独立的安全评审。

- **给开发者**：`crates/plymesh`，可嵌入应用的 P2P 库，不需要管理员权限。
- **给用户**：`apps/`，可直接运行的程序，包括自建中继和组网客户端（计划中）。

## 构建

```sh
cargo build --workspace
cargo test --workspace
```

代码组织方式见[目录规范](docs/project-structure.md)，协议见[协议格式](docs/protocol.md)，中继的用法见[自建中继](docs/app/relay.md)。

解析代码的模糊测试需要 nightly 工具链和 `cargo-fuzz`：

```sh
cd crates/plymesh-proto
cargo +nightly fuzz run parsers
cargo +nightly fuzz run network
```

## 许可证

[MIT](LICENSE)
