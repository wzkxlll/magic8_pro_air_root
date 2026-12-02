# 荣耀 Magic8 Pro Air（LDY-AN00）临时 root —— APK 化资料包

在 **Honor LDY-AN00 / MagicOS 11.0.0.117 / Android 17 / 内核 6.12.58-android16-6-g142ddad31e60** 上，
用内核漏洞链拿到**临时 root**（不写分区、不解 BL、重启即失效），并把整条链路做成一个可安装的 APK。

本仓库是**实测跑通之后的整理产物**，不是设想方案。所有结论都有设备端日志支撑。

---

## 这个仓库解决什么问题

MagicOS 11.0.0.117 上，公开的 GhostLock（CVE-2026-43499）已经失效；但 MagicRoot 走的
**CVE-2026-98260** 链在这版固件上仍然可用。上游 MagicRoot 只提供源码、且明确不下发编译产物，
所以在特定内核 build 上跑通它需要自己编译 + 自己补一处适配。

本仓库提供三样东西：

1. **逐个踩坑的记录**（`docs/说明.md`，11 章）——包括 Shizuku 的私有 API、FUSE 无可执行位、
   荣耀 vendor LSM 在模块 live 后拒绝新 connect 等等，都是不写下来必然重踩的坑；
2. **一处必要的代码补丁**（`patches/`）——把 `insmod` 与 `ksud late-load` 合并进**同一个 rootd 会话**，
   绕开「模块上线后连不上、于是装不了用户空间」的死锁；
3. **一份可编译的参考 APK 工程**（`reference-apk/`）——把资产部署、Shizuku 调用、
   进度渲染、成功判定都写完并逐行注释，产品化时只需要改 UI。

## 实测结果

| 检查项 | 结果 |
|---|---|
| KASLR 泄漏 | `0x105f000000`，两次采样一致且已对齐 |
| 内核模块 | `/proc/modules: kernelsu 221184 1 - Live` |
| `su -c id` | `uid=0(root) gid=0(root) context=u:r:ksu:s0` |
| SELinux | 保持 **Enforcing**（不是关 SELinux 换来的提权） |
| 管理器 | KernelSU 32680 显示「工作中 [越狱模式]」 |
| 可逆性 | 重启后 `/proc/modules` 无残留，未变砖 |

## 目录

```
docs/说明.md                            完整技术文档（必读，11 章）
docs/快速开始.txt                        5 分钟上手
source/                                 上游运行时子集：设备端脚本 + 资产 + payload 源码（AGPL-3.0）
patches/run98260-combined-insmod-lateload.diff   本仓库唯一的代码修改
reference-apk/                          可编译的参考 APK 工程
tools/                                  备用方案：PC 端一键提权脚本（Windows，adb 自备）
```

## 与上游的差异

**加了一处补丁**（`patches/`，已合入 `source/`），原因与细节见 `MODIFICATIONS.md`。

**做了一次裁剪**：`source/` 只保留设备端运行时需要的部分，删掉了与"做一个 APK"无关的内容：

| 已删除 | 原因 |
|---|---|
| `main/compose-app/` | 上游自研 App 源码（Compose + Miuix，需 JDK 25 / SDK 37 才能构建），与本仓库的 `reference-apk/` 职责重复 |
| `tools/` | 142 个上游开发期 Python 脚本（符号提取、反汇编注解、审计），使用者不需要 |
| `main/app/build.ps1` | 上游 APK 打包脚本，依赖上一条的 `compose-app` |
| `docs/build.md` | 上游 APK 构建说明，同样依赖被删内容 |

`source/docs/architecture.md` 与 `release-notes.md` 保留（讲清了漏洞链结构），
其中提到 `compose-app` 的段落不适用于本仓库。完整上游见
[Aoki-Shinshi/MagicRoot](https://github.com/Aoki-Shinshi/MagicRoot)。

## 快速上手

```bash
git clone <this-repo>
cd reference-apk
# 1) 放入运行时资产（本仓库不分发二进制，见下节）
# 2) 编译
./gradlew assembleDebug
```

详细步骤、环境变量表、失败模式对照表、红线清单，全部在 **`docs/说明.md`**。

## 关于二进制

本仓库**不包含**编译产物与第三方运行时资产，你需要自己准备：

- `exploit-android-key-ptr`、`pc98260-su` 及各 helper：用 `source/binary-sources/98260-6.12/`
  下的脚本自行编译（NDK r28c，一条命令）；
- KernelSU 的 LKM / ksud / 管理器 APK：从 [tiann/KernelSU](https://github.com/tiann/KernelSU/releases)
  对应版本取；
- Shizuku APK 与 `dev.rikka.shizuku:{api,provider,aidl,shared}:13.1.5`：
  从 [RikkaApps/Shizuku](https://github.com/RikkaApps/Shizuku) 与 Maven Central 取。

`docs/说明.md` 第 3 章列了每个文件的确切文件名、体积和 SHA256，可以逐个核对。

## 适用范围与免责

- **只对 `6.12.58-android16-6-g142ddad31e60-abogki576095858-4k` 这一组内核偏移验证过**。
  其它 build 上跑属于未知，脚本自带 fail-closed 校验，不要用 `--force` 绕过。
- 同一 boot 内**只能执行一次** UAF；失手后必须重启，否则可能内核 panic。
- 提权链会加载未签名内核模块、临时改动 cred。**可能重启、可能丢未保存数据**，先备份。
- 仅供学习与研究。解锁、提权行为可能违反厂商用户协议，风险自担。

## 许可

本仓库包含基于 **AGPL-3.0** 的 MagicRoot 源码及其修改，整体以 **AGPL-3.0** 发布，
见 `LICENSE`、`NOTICE.md`；修改内容见 `MODIFICATIONS.md`。
第三方组件（KernelSU、Shizuku 等）各自保留原许可，见 `source/THIRD_PARTY_NOTICES.md`。
