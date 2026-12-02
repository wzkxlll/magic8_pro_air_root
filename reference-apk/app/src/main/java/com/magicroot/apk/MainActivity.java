package com.magicroot.apk;

import android.app.Activity;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.BufferedReader;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import moe.shizuku.server.IRemoteProcess;
import moe.shizuku.server.IShizukuService;
import rikka.shizuku.Shizuku;

/**
 * 参考实现：通过 Shizuku 取得 shell 身份，在设备本地完成 MagicRoot 的 98260 提权链。
 *
 * 设计约束（重要，改动前请先读 说明.md）：
 *  1. 本 APP 自身是普通应用（untrusted_app 域），无法直接访问 tracefs / 加载内核模块。
 *  2. 必须借助 Shizuku 以 shell(uid=2000) 身份执行命令，这正是 exploit 需要的上下文。
 *  3. 资产由两部分组成：source/main/app/assets（随仓库提供）与 app/src/main/assets-extra
 *     （自己放的 5 个二进制），Gradle 会把两者合并进 APK 的 assets。运行时统一解到
 *     getExternalFilesDir()/stage，再由 shell 复制到 /data/local/tmp/magic。
 *  4. 提权是「临时」的：重启后内核模块消失，需重新点击按钮。
 */
public class MainActivity extends Activity {

    private static final int REQ_SHIZUKU = 1001;
    private static final String WORK_DIR = "/data/local/tmp/magic";

    private TextView logView;
    private Button actionButton;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private volatile boolean running = false;

    // ------------------------------------------------------------------ UI

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(16);
        root.setPadding(pad, pad, pad, pad);

        actionButton = new Button(this);
        actionButton.setText("开始获取临时 ROOT");
        actionButton.setOnClickListener(v -> startFlow());
        root.addView(actionButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        logView = new TextView(this);
        logView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        logView.setTextIsSelectable(true);
        logView.setGravity(Gravity.START);
        logView.setText("准备就绪。\n"
                + "前提：Shizuku 必须已在运行并授予本应用权限。\n"
                + "重启手机后 Shizuku 也会停止，需要先打开 Shizuku 重新启动服务。\n\n");

        ScrollView scroll = new ScrollView(this);
        scroll.addView(logView, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        lp.topMargin = dp(12);
        root.addView(scroll, lp);

        setContentView(root);
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density);
    }

    private void log(final String line) {
        ui.post(() -> {
            logView.append(line + "\n");
            // 自动滚动到底部
            if (logView.getParent() instanceof ScrollView) {
                final ScrollView sv = (ScrollView) logView.getParent();
                sv.post(() -> sv.fullScroll(ScrollView.FOCUS_DOWN));
            }
        });
        android.util.Log.i("MagicRootApk", line);
    }

    private String stamp() {
        return new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
    }

    // ------------------------------------------------------------ 权限流程

    private void startFlow() {
        if (running) {
            log("[!] 正在执行中，请等待");
            return;
        }
        if (!Shizuku.pingBinder()) {
            log("[x] Shizuku 未运行。请先打开 Shizuku 应用并启动服务：");
            log("    设置 → 开发者选项 → 无线调试 → 配对后，在 Shizuku 里点「通过无线调试启动」");
            return;
        }
        if (Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
            log("[*] 向 Shizuku 申请授权，请在弹窗中点「允许」");
            Shizuku.requestPermission(REQ_SHIZUKU);
            return;
        }
        actionButton.setEnabled(false);
        new Thread(this::doWork, "magicroot-worker").start();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_SHIZUKU) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                log("[√] Shizuku 授权成功");
                startFlow();
            } else {
                log("[x] Shizuku 授权被拒绝，无法继续");
                actionButton.setEnabled(true);
            }
        }
    }

    // ------------------------------------------------------------ 主流程

    private void doWork() {
        running = true;
        try {
            log("===== " + stamp() + " 开始 =====");

            File stage = deployAssetsToStage();
            pushStageToDevice(stage);
            runChain();
            verifyRoot();

        } catch (Throwable t) {
            log("[x] 异常：" + t.getClass().getSimpleName() + ": " + t.getMessage());
            for (StackTraceElement e : t.getStackTrace()) {
                log("    at " + e);
            }
        } finally {
            running = false;
            ui.post(() -> actionButton.setEnabled(true));
            log("===== " + stamp() + " 结束 =====");
        }
    }

    /**
     * 把 APK 内置的 assets 递归复制到 getExternalFilesDir()/stage。
     * 必须用外部私有目录：shell(uid=2000) 读不到 /data/data/<pkg>。
     */
    private File deployAssetsToStage() throws Exception {
        File base = getExternalFilesDir(null);
        if (base == null) base = getFilesDir();
        File stage = new File(base, "stage");

        deleteRecursively(stage);
        if (!stage.mkdirs() && !stage.isDirectory()) {
            throw new IllegalStateException("无法创建 stage 目录: " + stage);
        }
        // 让 shell 能读
        stage.setReadable(true, false);
        stage.setExecutable(true, false);

        List<String> files = new ArrayList<>();
        listAssets("", files);
        log("[*] 待部署文件数：" + files.size());

        byte[] buf = new byte[128 * 1024];
        long total = 0;
        for (String rel : files) {
            File out = new File(stage, rel);
            File parent = out.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();

            try (InputStream in = getAssets().open(rel);
                 FileOutputStream fos = new FileOutputStream(out)) {
                int n;
                while ((n = in.read(buf)) > 0) {
                    fos.write(buf, 0, n);
                    total += n;
                }
                fos.getFD().sync();
            }
            out.setReadable(true, false);
        }
        log("[√] 已解出 " + files.size() + " 个文件，共 " + (total / 1024 / 1024) + " MB");
        return stage;
    }

    private void listAssets(String path, List<String> out) throws Exception {
        String[] children = getAssets().list(path);
        if (children == null || children.length == 0) {
            if (!path.isEmpty()) out.add(path);
            return;
        }
        for (String c : children) {
            String full = path.isEmpty() ? c : path + "/" + c;
            String[] sub = getAssets().list(full);
            if (sub != null && sub.length > 0) {
                listAssets(full, out);
            } else {
                out.add(full);
            }
        }
    }

    private void deleteRecursively(File f) {
        if (f == null || !f.exists()) return;
        File[] kids = f.listFiles();
        if (kids != null) {
            for (File k : kids) deleteRecursively(k);
        }
        //noinspection ResultOfMethodCallIgnored
        f.delete();
    }

    /** 用 shell 身份把 stage 目录整体复制到 /data/local/tmp/magic，并修正权限。 */
    private void pushStageToDevice(File stage) throws Exception {
        String src = stage.getAbsolutePath();
        log("[*] 复制资产到 " + WORK_DIR + " ...");

        String cmd =
                "mkdir -p " + WORK_DIR + " && " +
                "cp -rf '" + src + "/.' " + WORK_DIR + "/ && " +
                // 脚本统一 755
                "find " + WORK_DIR + " -name '*.sh' -exec chmod 755 {} + && " +
                // 无扩展名的可执行文件（关键，漏一个链条就断）
                "chmod 755 " + WORK_DIR + "/ko_patch " +
                        WORK_DIR + "/addrcalc " +
                        WORK_DIR + "/ksu_grant " +
                        WORK_DIR + "/wait_helper " +
                        WORK_DIR + "/cred_target " +
                        WORK_DIR + "/t64560_v36 " +
                        WORK_DIR + "/t64560_cred " +
                        WORK_DIR + "/forker " +
                        WORK_DIR + "/kaslr_slide_61258 " +
                        WORK_DIR + "/ko-kernelsu.ko " +
                        WORK_DIR + "/ksud_kernelsu.manager " +
                        WORK_DIR + "/98260-g142/exploit-android-key-ptr " +
                        WORK_DIR + "/98260-g142/pc98260-su && " +
                // 符号表保持可读
                "chmod 644 " + WORK_DIR + "/syms_*.txt 2>/dev/null; " +
                "test -x " + WORK_DIR + "/run.sh && test -x " + WORK_DIR +
                        "/98260-g142/exploit-android-key-ptr && echo DEPLOY_OK";

        String out = shRead(cmd, 180);
        log(out.trim());
        if (!out.contains("DEPLOY_OK")) {
            throw new IllegalStateException("资产部署校验失败，输出：" + out);
        }
        log("[√] 资产部署完成");
    }

    /** 执行提权链。参数与真机验证过的一致，不要随意改动。 */
    private void runChain() throws Exception {
        String cmd = "cd " + WORK_DIR + " && "
                + "MAGICROOT_KSU_FLAVOR=kernelsu "
                + "MAGICROOT_KSUD=" + WORK_DIR + "/ksud_kernelsu.manager "
                + "MAGICROOT_MANAGER_KO=" + WORK_DIR + "/ko-kernelsu.ko "
                + "MAGICROOT_KSU_MANAGER_VERSION=32680 "
                + "MAGICROOT_CHAIN=98260 "
                + "MAGICROOT_ENABLE_98260=1 "
                + "MAGICROOT_98260_PREFLIGHT=0 "
                + "MAGICROOT_98260_KSU=1 "
                + "MAGICROOT_ALLOW_SHELL=1 "
                + "MAGICROOT_KEEP_ROOTD=1 "
                + "timeout 300 sh run.sh < /dev/null 2>&1";

        log("[*] 执行提权链（约 30-90 秒，期间可能黑屏，属正常）...");
        Process p = sh(cmd);

        BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), "UTF-8"));
        String line;
        boolean ok = false;
        while ((line = r.readLine()) != null) {
            // 只打印关键行，避免刷屏；完整输出仍在设备 /data/local/tmp/magic/*.log
            if (line.contains("98260_CHAIN_END")
                    || line.contains("98260_SUCCESS")
                    || line.contains("98260_VICTIM")
                    || line.contains("FAIL=")
                    || line.contains("98260_KSU=")
                    || line.contains("INIT_CRED_MODULE_LIVE")
                    || line.contains("COMBINED_")
                    || line.contains("DONE")) {
                log("  " + line);
            }
            if (line.contains("98260_CHAIN_END=OK")) ok = true;
        }
        int rc = p.waitFor();
        log("[*] 链路退出码 = " + rc);
        if (!ok) {
            log("[!] 未检测到 98260_CHAIN_END=OK，继续验证 su 以确认实际状态");
        }
    }

    /** 验证 su。注意：su 走 execve 钩子虚拟化，which su 是找不到的，只能直接调。 */
    private void verifyRoot() throws Exception {
        String out = shRead("su -c id 2>&1", 20).trim();
        log("[*] su -c id → " + out);
        if (out.contains("uid=0")) {
            log("");
            log("======================================");
            log("  成功：已获得临时 ROOT");
            log("  " + out);
            log("======================================");
            log("提示：");
            log("  · 打开 KernelSU 管理器可看到「工作中」状态");
            log("  · 其他应用需要 root 时，会在 KernelSU 里弹窗授权");
            log("  · 重启手机后 root 消失，重新点击本按钮即可");
        } else {
            log("[x] su 不可用。若链路刚失败过，请重启手机再试一次。");
        }
    }

    // ------------------------------------------------------ Shizuku 进程封装

    private Process shRead(String cmd, int timeoutSec) throws Exception {
        // 读 stdout 必须一直读到 EOF，中途不能 waitFor，否则管道写满会死锁。
        // 所以超时只能由设备端的 timeout 命令保证，不能靠 waitFor(timeout)。
        Process p = shWithTimeout(cmd, timeoutSec);
        StringBuilder sb = new StringBuilder();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), "UTF-8"))) {
            String l;
            while ((l = r.readLine()) != null) sb.append(l).append('\n');
        }
        p.waitFor();   // 已读到 EOF，进程必然已退出
        return sb;
    }

    /** 用设备端 `timeout` 包一层；Android 的 toybox 自带该命令。 */
    private Process shWithTimeout(String cmd, int timeoutSec) throws Exception {
        if (timeoutSec <= 0) return sh(cmd);
        return sh("timeout " + timeoutSec + " sh -c " + quote(cmd));
    }

    private static String quote(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }

    /**
     * 通过 Shizuku 以 shell 身份启动进程。
     *
     * 注意：Shizuku.newProcess() 在 api 13.1.5 里是 private，不能直接调；
     * 必须走 IShizukuService.Stub.asInterface(Shizuku.getBinder())。
     */
    private Process sh(String cmd) throws Exception {
        IBinder binder = Shizuku.getBinder();
        if (binder == null || !binder.pingBinder()) {
            throw new IllegalStateException("Shizuku 不可用（binder 为空）");
        }
        IShizukuService service = IShizukuService.Stub.asInterface(binder);
        IRemoteProcess remote = service.newProcess(
                new String[]{"sh", "-c", cmd},
                new String[]{
                        "PATH=/system/bin:/system/xbin:/data/adb/ksu/bin",
                        "HOME=/",
                        "TMPDIR=/data/local/tmp"
                },
                "/");
        if (remote == null) {
            throw new IllegalStateException("Shizuku 拒绝启动 shell");
        }
        return new RemoteProcess(remote);
    }

    /**
     * 把 IRemoteProcess 包装成 java.lang.Process。
     * 必须异步排空 stderr，否则 stderr 管道写满会导致 waitFor 卡死。
     */
    private static final class RemoteProcess extends Process {
        private final IRemoteProcess remote;
        private OutputStream stdin;
        private InputStream stdout;
        private InputStream stderr;
        private Integer exitCode;

        RemoteProcess(IRemoteProcess remote) {
            this.remote = remote;
            Thread drain = new Thread(() -> {
                try (InputStream err = getErrorStream()) {
                    byte[] b = new byte[4096];
                    while (err.read(b) != -1) {
                        // 丢弃，仅用于排空管道
                    }
                } catch (Throwable ignored) {
                }
            }, "magicroot-stderr-drain");
            drain.setDaemon(true);
            drain.start();
        }

        @Override
        public synchronized OutputStream getOutputStream() {
            if (stdin == null) {
                try {
                    stdin = new ParcelFileDescriptor.AutoCloseOutputStream(remote.getOutputStream());
                } catch (Throwable t) {
                    throw new RuntimeException("stdin", t);
                }
            }
            return stdin;
        }

        @Override
        public synchronized InputStream getInputStream() {
            if (stdout == null) {
                try {
                    stdout = new ParcelFileDescriptor.AutoCloseInputStream(remote.getInputStream());
                } catch (Throwable t) {
                    throw new RuntimeException("stdout", t);
                }
            }
            return stdout;
        }

        @Override
        public synchronized InputStream getErrorStream() {
            if (stderr == null) {
                try {
                    stderr = new ParcelFileDescriptor.AutoCloseInputStream(remote.getErrorStream());
                } catch (Throwable t) {
                    throw new RuntimeException("stderr", t);
                }
            }
            return stderr;
        }

        @Override
        public synchronized int waitFor() throws InterruptedException {
            try {
                exitCode = remote.waitFor();
                return exitCode;
            } catch (Throwable t) {
                throw new RuntimeException("waitFor", t);
            }
        }

        @Override
        public synchronized boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
            try {
                boolean exited = remote.waitForTimeout(timeout, unit.toString());
                if (exited) exitCode = remote.exitValue();
                return exited;
            } catch (Throwable t) {
                String m = t.getMessage();
                if (m != null && m.contains("not end")) return false;   // 超时是正常返回 false
                throw new RuntimeException("waitForTimeout", t);
            }
        }

        @Override
        public synchronized int exitValue() {
            if (exitCode == null) {
                try {
                    exitCode = remote.exitValue();
                } catch (Throwable t) {
                    throw new IllegalThreadStateException("process has not yet terminated");
                }
            }
            return exitCode;
        }

        @Override
        public synchronized void destroy() {
            try {
                remote.destroy();
            } catch (Throwable ignored) {
            }
        }
    }
}
