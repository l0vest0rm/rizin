# rz-mcp 客户端配置

## 手动配置

使用编译后的绝对路径，避免客户端继承开发目录变化：

```json
{
  "mcpServers": {
    "rizin": {
      "command": "/absolute/path/to/rizin/build-mcp/binrz/rz-mcp/rz-mcp",
      "args": []
    }
  }
}
```

`rz-mcp` 默认启动 supervisor；不要把 `--worker` 注册给客户端。supervisor 会为每个连接创建自己的 Rizin worker。

## 验证

```sh
ninja -C build-mcp binrz/rz-mcp/rz-mcp
python3 scripts/verify_mcp.py
```

客户端重新连接后才会重新读取 `tools/list`。配置修改只影响新连接，不会动态替换已经运行的 MCP session。

## 会话句柄

先调用 `open_target`，再调用 `target_session` 取得 `analysis_id`（格式为 `rizin:<generation>:<sha256-prefix>`）。除 `open_target`、`close_target` 和 `target_session` 外，所有工具调用都必须在 `arguments.analysis_id` 中回传该句柄；目标重新打开或 worker 被回收后必须重新取得句柄。

`function_summary` 返回的 `function_handle` 可通过后续函数工具的 `arguments.handle` 使用；它不能替代 `analysis_id`。

## 安全边界

- 目标以只读方式打开。
- 不提供 shell、任意 Rizin command、目标执行或写 bytes。
- worker 超时、取消、崩溃后 session 会被丢弃。
- 注册前应备份客户端配置；本项目不自动修改客户端配置文件。
