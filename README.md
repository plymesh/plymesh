# Plymesh

多路径 P2P 传输库，以及基于它的开箱即用组网工具。

> 项目处于早期阶段，目前只有代码骨架，还没有可用功能。

- **给开发者**：`crates/plymesh`，可嵌入应用的 P2P 库，不需要管理员权限。
- **给用户**：`apps/`，可直接运行的程序，包括自建中继和组网客户端（计划中）。

## 构建

```sh
cargo build --workspace
cargo test --workspace
```

代码组织方式见[目录规范](docs/project-structure.md)。

## 许可证

[MIT](LICENSE)
