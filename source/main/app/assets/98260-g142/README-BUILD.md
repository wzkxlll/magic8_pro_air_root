# 本目录缺两个可执行文件（按设计）

上游仓库与本仓库都**不分发**这两个编译产物：

- `exploit-android-key-ptr`
- `pc98260-su`

`SHA256SUMS.txt` 里列出了它们应有的哈希，仅供编译后比对。

## 编译方法

在仓库根目录执行（Windows 下用 build-98260-6.12.ps1，需 NDK r28c）：

```
build-98260-6.12.ps1 -Kernel g142 -NdkHome <NDK r28c 路径> -Install
```

脚本位置：`source/binary-sources/98260-6.12/`。
`-Install` 会把产物写回本目录。

**不要用 `build-98260-direct.ps1`** —— 那是遗留的静态链接配方，产物 2.2MB，
与真机验证过的动态 PIE 版行为不同。

## 编译后应得到

| 文件 | 体积（参考） |
|---|---|
| `exploit-android-key-ptr` | ~103 KB |
| `pc98260-su` | ~2.1 MB（内嵌静态运行时） |

哈希与 `SHA256SUMS.txt` 不一致是正常的：不同 clang 版本（NDK 19.0.1 vs Termux clang 21.x）
会产生不同字节，上游脚本自身也注明了这点。**关键看体积和形态一致，且能通过预检**
（`MAGICROOT_98260_PREFLIGHT=1` 跑出 `verdict":"ok"`）。
