# 常见问题与已知限制

[English](TROUBLESHOOTING.md) | [简体中文](TROUBLESHOOTING_zh.md)

## 当前已知限制（`v0.1.0-preview`）

1. **偶发早期大核 `el0_da` 崩溃（`0.26–0.52 秒`）**：
   - 在 `SM8850` 上（主要出现于大核 CPU 6/7，但在 `maxcpus=6` 测试中亦观察到 CPU 0 触发），早期 `/init` 有低概率触发 `SIGSEGV`（`el0_da`），此时设备会自动干净重启回原厂安卓。
   - 诊断方法：回安卓后取出 `/sys/fs/pstore/pmsg-ramoops-0`，用内置解码器查看栈帧：
     ```bash
     python3 tools/diagnostics/decode_pstore.py pmsg-ramoops-0
     ```
2. **偶发起跳卡死（`JUMP_UNRESPONSIVE`）**：
   - 极少数情况下，内核热切交接瞬间会卡死（黑屏无响应、USB 显示 offline/未知设备）。
   - **安全恢复方法**：**长按电源键约 10 秒**强制硬件重启，即可 100% 毫发无损回到原厂绿锁安卓，绝不会变砖或丢数据。
3. **无 `--diag-obs` 的纯生产路径仍在收口**：
   - 目前最稳妥的拔线一键启动方式默认开启 `--diag-obs`；把纯生产路径的最小依赖彻底精简并独立化已排入路线图。
4. **输入法连续切换边界问题**：
   - 连续快速切换 `Fcitx5` 与 `Maliit` 时偶发触屏点击输入框不自动弹出虚拟键盘，可手动点状态栏键盘图标或重启 `maliit-keyboard` 恢复。
5. **返回安卓后的 root 持久性**：
   - 如果你的安卓侧使用的是非持久化 root，每次返回安卓后需先恢复你自己的合法 root，才能再次运行 `boot-linux.sh`。

---

## 常见问题解答（FAQ）

### 问：运行 `boot-linux.sh` 后我立刻锁屏了，为什么过了好几分钟都没跳转？
请确保使用的是最新版 `boot-linux.sh` 模板（`devices/vivo-pad6-pro-sm8850/boot-linux.sh`），它内置了内核 `wakelock`（`/sys/power/wake_lock`），防止关闭管理器并锁屏后安卓进入深度休眠把前期 SHA-256 校验挂起。

### 问：这套方案会变砖、清数据，或者破坏绿锁吗？
**绝不会刷写任何闪存分区。** 起跳前必须全部通过四门禁校验，原生 Linux 也绝不挂载或修改安卓加密分区，全程保持 `Verified Boot: green / Bootloader: locked / SELinux: Enforcing`。哪怕内存中发生任何异常，长按电源键 10 秒重启即可 100% 回到原厂安卓。

### 问：为什么空载时 `uptime` 的 `load average` 总是 ~4.0？
高通 SM8850 的 Linux 6.12 GKI 内核中有 4 个常驻内核线程（`hfi_core_dbg_client_listener`、`adci_thread`、`zram_comp`、`rsc_gki_group_late_init`）长期处于 `D` 状态，在 Linux 里会固定给 `load average` 贡献 `+4.0` 底噪，属于正常现象，排查负载请看各进程实时 CPU%。

### 问：遇到意外重启回安卓，怎么查看崩溃日志？
在安卓侧以 root 读取 `/sys/fs/pstore/pmsg-ramoops-0`，然后运行本仓库自带的解码器：
```bash
python3 tools/diagnostics/decode_pstore.py /path/to/pmsg-ramoops-0
```
它会自动解析 `====<时间戳>-C` 头、执行有界 raw-DEFLATE 解压，并高亮提取 `Kernel panic` / `Internal error` / `Oops` 堆栈。
