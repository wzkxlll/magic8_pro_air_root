# 本仓库对上游 MagicRoot 的修改

上游：`Aoki-Shinshi/MagicRoot`（AGPL-3.0），本仓库 `source/` 为其源码快照。

## 修改清单

| 文件 | 类型 | 说明 |
|---|---|---|
| `source/main/app/assets/98260/run98260.sh` | 修改 | 新增 `run_combined_insmod_lateload()`，替换原 insmod 段调用。补丁原文见 `patches/run98260-combined-insmod-lateload.diff` |

除此之外，`source/` 里的脚本与资产与上游逐字节一致。

**另有一处非代码改动**：`source/` 做了裁剪，删掉了上游的 `main/compose-app/`、`tools/`、
`main/app/build.ps1` 与 `docs/build.md`（都与"做一个 APK"无关，详见 `README.md` 的
「与上游的差异」）。裁剪不影响 `run.sh` 及其它设备端脚本 —— 它们不引用被删内容。

## 为什么改

上游在 KSU 接管阶段的流程是：

```
第 1 次连接 $SU  ->  insmod ksu-init-cred.ko
   （模块此刻变成 live）
第 2 次连接 $SU  ->  ksud late-load --kmi ...
```

第 2 次连接在 Honor 设备上**必然失败**。上游脚本自己在注释里写明了原因：

> The rootd command channel can start refusing connect() (EACCES from the vendor LSM)
> once the KSU module is live.

即荣耀的 vendor LSM 在模块 live 后，对 rootd 通道的新 `connect()` 返回 EACCES。
于是模块进了内核、但用户空间永远建不起来，日志表现为：

```
98260_INIT_CRED_MODULE_LIVE=1
98260_FAKE_LATELOAD_SU=none
98260_KSU_USERSLATE_WARN=module_live_userspace_failed
```

## 怎么改的

把两条命令塞进**同一条 stdin 行**，只用一次 `connect()`，在模块尚未 live 时就把 `insmod`
和 `late-load` 一起送进对端 shell，由对端串行执行：

```sh
printf 'export LD_LIBRARY_PATH="%s"; "%s" insmod "%s" %s; ...; "%s" late-load --kmi "%s" --package-name "%s"%s\n' \
    ... | "$_cl_su"
```

`$SU` 会被依次尝试 `$SU` 变量、`/system/bin/su`、`su`（探测存在且可执行）。

改动后 `KSU_METHOD` 从 `fake-cred-init-cred-insmod` 变为 `fake-cred-init-cred-combined`，
便于在日志里区分走的是哪条路径。原来的 `run_fake_late_load` 保留未删，作为降级路径。

成功时日志特征：

```
98260_COMBINED_SU=/data/local/tmp/magic/98260-g142/pc98260-su
98260_COMBINED_PIPE_RC=0
98260_INIT_CRED_MODULE_LIVE=1
COMBINED_INSMOD_RC=0
COMBINED_LATELOAD_RC=0
```

## 已验证的局限

- 仅在 `6.12.58-android16-6-g142ddad31e60-abogki576095858-4k` + MagicOS 11.0.0.117 上实测通过（2 次）。
- 依赖 `$SU` 是一个「读 stdin 当命令执行」的 shell。若某设备上 `pc98260-su` 改为逐条 exec 而
  不读 stdin，本补丁会退化成只执行第一条命令 —— 此时 `COMBINED_LATELOAD_RC` 不会出现，可按此判断。
- 没有修复上游在 Honor 上的其它潜在问题（如 `28260` 之外的链、SukiSU 分支），
  只处理了 `98260` + KernelSU 这条路径。
