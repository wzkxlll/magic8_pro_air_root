参考实现工程 —— 速读
====================

这是一个「可直接编译」的最小工程骨架，不是最终产品。UI 只有两个控件，
目的是把整条链路跑通并验证；产品化（进度条、日志导出、失败重试等）由你们决定。

目录
----
settings.gradle / build.gradle        Gradle 配置（AGP 8.5.2）
app/build.gradle                      模块配置（compileSdk 35 / minSdk 30 / Java 17）
app/src/main/AndroidManifest.xml      含 Shizuku Provider 必需声明
app/src/main/java/.../MainActivity.java   主实现（约 450 行，全部注释）
app/src/main/assets-extra/            需要你自己创建，放 4 个不随仓库分发的运行时文件

运行时资产从哪来
----------------
assets 通过 sourceSets 指向 ../source/main/app/assets（230 个文件，随仓库提供），
另外需要你手工创建 app/src/main/assets-extra/，放进下面 5 个文件：

  exploit-android-key-ptr    自己编译，见 source/binary-sources/98260-6.12/
  pc98260-su                 同上
  ko-kernelsu.ko             取自 tiann/KernelSU v3.3.1 的 lkm-aarch64-android16-6.12
  ksud_kernelsu.manager      取自同一 Release 的 ksud-aarch64-linux-android
  ksu_flavor                 内容只有一行：kernelsu

确切文件名、体积、SHA256 见 docs/说明.md 第 3 章。目录名与内部结构必须保持一致
（assets-extra/ 下的相对路径直接决定设备端路径）。

依赖
----
默认走 Maven Central：
    implementation 'dev.rikka.shizuku:api:13.1.5'
    implementation 'dev.rikka.shizuku:provider:13.1.5'
    compileOnly 'androidx.annotation:annotation:1.3.0'

Shizuku 库在 Maven 上最新只到 13.1.5（13.6.0 是 App 版本号，不是库版本）。
若需要完全离线，把 api / provider / aidl / shared 的 .aar 与 annotation .jar
放进 app/libs，改用 build.gradle 末尾注释掉的那行 fileTree。

编译
----
用 Android Studio 打开本目录直接 Build，命令行：
    gradlew assembleDebug

首次构建若报 AGP 找不到，按 docs/说明.md 第 5.3 节换成本机已有的 AGP 版本。

运行前
------
手机上必须先装好 Shizuku 并让它处于「运行中」。见 docs/说明.md 第 6 章。

改哪里
------
产品化时主要改 MainActivity：
  · runChain()          里的环境变量集合 —— 已经是真机验证过的，别乱加
  · verifyRoot()        成功判定
  · 日志区域             建议改成可滚动 + 可导出文件
核心链路（deployAssetsToStage / pushStageToDevice / sh）不要重写，
里面的注释标明了每个"反直觉"的设计原因。
