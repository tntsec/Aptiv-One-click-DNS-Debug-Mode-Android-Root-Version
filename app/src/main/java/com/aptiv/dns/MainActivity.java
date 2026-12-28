package com.aptiv.dns;

import android.app.Activity;
import android.app.Dialog;
import android.content.Context;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.net.wifi.WifiConfiguration;
import android.net.wifi.WifiManager;
import android.os.AsyncTask;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.DisplayMetrics;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Method;
import java.util.Locale;

/** 安波福一键DNS 主界面：开启热点（含 DNS 劫持）、网站启动（80/443）、停止全部。 */
public class MainActivity extends Activity {

    private TextView tvStatus;
    private TextView tvLog;
    private TextView tvApState;
    private TextView tvApSsid;
    private TextView tvApPass;
    private TextView tvApIp;
    private TextView tvTip;
    private View btnHotspot;
    private View btnStop;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private boolean dnsOn;
    private boolean webOn;
    private volatile boolean rootReady;   // 打开软件主动向 Magisk 申请后是否已获授权

    private static final String AP_SSID = "AptivDNS";
    private static final String AP_PASS = "12345678";

    // 每 3 秒刷新热点信息（状态/IP 可能变化）
    private final Runnable apRefresh = new Runnable() {
        @Override
        public void run() {
            refreshApInfo();
            ui.postDelayed(this, 3000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        tvStatus = (TextView) findViewById(R.id.tv_status);
        tvLog = (TextView) findViewById(R.id.tv_log);
        tvApState = (TextView) findViewById(R.id.tv_ap_state);
        tvApSsid = (TextView) findViewById(R.id.tv_ap_ssid);
        tvApPass = (TextView) findViewById(R.id.tv_ap_pass);
        tvApIp = (TextView) findViewById(R.id.tv_ap_ip);
        tvTip = (TextView) findViewById(R.id.tv_tip);
        btnHotspot = findViewById(R.id.btn_hotspot);
        btnStop = findViewById(R.id.btn_stop);

        btnHotspot.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                btnHotspot.setEnabled(false);
                task("一键启动", new Runnable() {
                    @Override
                    public void run() {
                        startAll();
                        ui.post(new Runnable() {
                            @Override
                            public void run() {
                                btnHotspot.setEnabled(true);
                            }
                        });
                    }
                });
            }
        });

        btnStop.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                task("一键停止", new Runnable() {
                    @Override
                    public void run() {
                        stopAll();
                    }
                });
            }
        });

        append("设备: " + Build.MANUFACTURER + " " + Build.MODEL
                + " | Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")");
        append("目标域名: dzsms.gwm.com.cn -> 热点网关 IP");

        // 启动即弹出「版权声明」，10 秒倒计时结束才可点「同意 / 拒绝」
        showEulaDialog();
    }

    /** 启动版权声明弹窗：10 秒倒计时内按钮禁用，之后同意进入、拒绝退出。 */
    private void showEulaDialog() {
        final Dialog d = new Dialog(this);
        d.requestWindowFeature(Window.FEATURE_NO_TITLE);
        d.setContentView(R.layout.dialog_eula);
        d.setCancelable(false);
        d.setCanceledOnTouchOutside(false);

        final Window w = d.getWindow();
        if (w != null) {
            w.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
        }

        final TextView btnAgree = (TextView) d.findViewById(R.id.btn_eula_agree);
        final TextView btnReject = (TextView) d.findViewById(R.id.btn_eula_reject);
        final Handler h = new Handler(Looper.getMainLooper());
        final int[] left = {10};

        btnAgree.setEnabled(false);
        btnReject.setEnabled(false);
        btnAgree.setAlpha(0.45f);
        btnReject.setAlpha(0.45f);
        btnAgree.setText("同意 (" + left[0] + "s)");
        btnReject.setText("拒绝 (" + left[0] + "s)");

        final Runnable tick = new Runnable() {
            @Override
            public void run() {
                if (!d.isShowing()) {
                    return;
                }
                left[0]--;
                if (left[0] <= 0) {
                    btnAgree.setEnabled(true);
                    btnReject.setEnabled(true);
                    btnAgree.setAlpha(1f);
                    btnReject.setAlpha(1f);
                    btnAgree.setText(R.string.eula_agree);
                    btnReject.setText(R.string.eula_reject);
                    return;
                }
                btnAgree.setText("同意 (" + left[0] + "s)");
                btnReject.setText("拒绝 (" + left[0] + "s)");
                h.postDelayed(this, 1000);
            }
        };
        h.postDelayed(tick, 1000);

        btnAgree.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (!btnAgree.isEnabled()) {
                    return;
                }
                h.removeCallbacks(tick);
                d.dismiss();
                onEulaAgreed();
            }
        });
        btnReject.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (!btnReject.isEnabled()) {
                    return;
                }
                h.removeCallbacks(tick);
                d.dismiss();
                finishAffinity();
            }
        });

        d.show();
        // show 后设置宽度才稳定生效；小屏时按屏高收紧滚动区
        DisplayMetrics dm = getResources().getDisplayMetrics();
        if (w != null) {
            w.setLayout((int) (dm.widthPixels * 0.92f), WindowManager.LayoutParams.WRAP_CONTENT);
        }
        View sv = d.findViewById(R.id.sv_eula);
        if (sv != null) {
            int maxH = (int) (dm.heightPixels * 0.50f);
            int baseH = (int) (340 * dm.density);
            android.view.ViewGroup.LayoutParams lp = sv.getLayoutParams();
            lp.height = Math.min(baseH, maxH);
            sv.setLayoutParams(lp);
        }
    }

    /** 用户同意版权声明后，开始正常初始化（申请 ROOT、刷新状态与定时刷新）。 */
    private void onEulaAgreed() {
        requestRootOnStart();
        refreshStatus();
        refreshApInfo();
        ui.postDelayed(apRefresh, 3000);
    }

    @Override
    protected void onDestroy() {
        ui.removeCallbacks(apRefresh);
        super.onDestroy();
    }

    /* ---------------- 操作 ---------------- */

    /** 一键启动：ROOT → 热点 → 关热点 IPv6 → DNS 53 → 网站 80/443。 */
    private void startAll() {
        append("======== 一键启动 ========");

        // 0) 确保 ROOT（若启动申请尚未完成，这里再触发一次）
        if (!rootReady && !isRoot()) {
            requestRootOnStart();
        }
        if (!rootReady) {
            append("ROOT 未授权，请在 Magisk 弹窗中允许本应用");
            refreshStatus();
            return;
        }

        // 1) 开热点
        append("[1/4] 开启热点 " + AP_SSID + " / " + AP_PASS);
        boolean apOk = enableHotspot();
        append("热点下发: " + (apOk ? "成功" : "失败（见日志）"));
        try {
            Thread.sleep(2000);
        } catch (InterruptedException ignored) {
        }
        String ip = readHotspotIp();
        append("热点 IP: " + ip);

        // 2) 关闭热点 IPv6（只针对热点接口，不影响蜂窝/WiFi 数据）
        append("[2/4] 关闭热点 IPv6");
        disableHotspotIpv6();

        // 3) DNS 劫持 53
        append("[3/4] 启动 DNS 劫持 53");
        boolean dnsOk = startDaemon("dns");
        dnsOn = dnsOk;
        append("DNS: " + (dnsOk ? "运行中" : "启动失败"));

        // 4) 网站 80/443
        append("[4/4] 启动网站 80/443");
        boolean webOk = startDaemon("web");
        webOn = webOk;
        append("WEB: " + (webOk ? "运行中" : "启动失败"));
        if (webOk) {
            append("HTTP : http://" + ip + "/  -> index.html");
            append("API  : /apiv2/car_apk_update -> 升级 JSON");
        }
        append("======== 启动完成 ========");
        refreshStatus();
        refreshApInfo();
    }

    /** 关闭热点接口的 IPv6 地址与 IPv6 协议栈（全局关闭仅作为兜底）。 */
    private void disableHotspotIpv6() {
        String iface = softapIface();
        if (iface == null || iface.equals("-")) {
            append("未识别热点接口，跳过 IPv6 关闭");
            return;
        }
        // 逐接口关闭：先 flush 地址，再 disable_ipv6（sysctl 路径因内核而异，逐个尝试）
        String r1 = shell("ip -6 addr flush dev " + iface).out.trim();
        String r2 = shell("sysctl -w net.ipv6.conf." + iface + ".disable_ipv6=1 2>&1").out.trim();
        String r3 = shell("sysctl -w net.ipv6.conf.all." + iface + ".disable_ipv6=1 2>&1").out.trim();
        append("接口 " + iface + " IPv6 已关闭" + (r2.isEmpty() ? "" : " | " + r2));
        String remain = shell("ip -6 addr show dev " + iface
                + " 2>/dev/null | grep -oE 'inet6 [fe80-feff][0-9a-f:]*' | head -1").out.trim();
        append("剩余 IPv6: " + (remain.isEmpty() ? "无" : remain));
    }

    /** 一键停止：停 DNS/WEB 守护进程 + 关热点。 */
    private void stopAll() {
        append("======== 一键停止 ========");
        // app_process 的进程名不含类名，pkill -f 类名为空操作；改按 pid 文件精确 kill -9
        String dpid = readPid("dns").trim();
        String wpid = readPid("web").trim();
        StringBuilder cmd = new StringBuilder();
        if (!dpid.isEmpty()) {
            cmd.append("kill -9 ").append(dpid).append(" 2>/dev/null; ");
        }
        if (!wpid.isEmpty()) {
            cmd.append("kill -9 ").append(wpid).append(" 2>/dev/null; ");
        }
        cmd.append("rm -f /data/local/tmp/aptiv_dns.pid /data/local/tmp/aptiv_web.pid "
                + "/data/local/tmp/aptiv_dns.log /data/local/tmp/aptiv_web.log");
        shell(cmd.toString());
        append("已终止 PID: dns=" + (dpid.isEmpty() ? "-" : dpid) + ", web=" + (wpid.isEmpty() ? "-" : wpid));

        // 清理 DNS REDIRECT 规则（幂等：删到失败为止，避免残留多条）
        for (int i = 0; i < 5; i++) {
            ShellResult r = shell("iptables -t nat -D PREROUTING -p udp --dport 53 "
                    + "-j REDIRECT --to-ports 1053 2>/dev/null");
            if (r.exit != 0) {
                break;
            }
        }
        append("已清理 DNS 重定向规则");

        // 关热点（Android 10+ / 9 两种语法）
        for (String c : new String[]{"cmd wifi stop-softap", "cmd wifi set-softap-enabled disabled"}) {
            ShellResult r = shell(c);
            if (r.exit == 0) {
                append("热点已关闭: " + c);
                break;
            }
        }
        dnsOn = false;
        webOn = false;
        append("======== 已全部停止 ========");
        refreshStatus();
        refreshApInfo();
    }

    /* ---------------- 热点 ---------------- */

    private boolean enableHotspot() {
        try {
            WifiManager wm = (WifiManager) getSystemService(Context.WIFI_SERVICE);
            WifiConfiguration config = new WifiConfiguration();
            config.SSID = "AptivDNS";
            config.preSharedKey = "12345678";
            config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.WPA_PSK);
            config.allowedAuthAlgorithms.set(WifiConfiguration.AuthAlgorithm.OPEN);
            config.status = WifiConfiguration.Status.ENABLED;

            Method m = null;
            try {
                m = WifiManager.class.getDeclaredMethod("setWifiApEnabled",
                        WifiConfiguration.class, boolean.class);
            } catch (NoSuchMethodException ignored) {
            }
            if (m == null) {
                for (Method cand : WifiManager.class.getDeclaredMethods()) {
                    if ("setWifiApEnabled".equals(cand.getName())) {
                        m = cand;
                        break;
                    }
                }
            }
            if (m == null) {
                append("setWifiApEnabled 反射未找到方法");
            } else {
                m.setAccessible(true);
                Object result = m.invoke(wm, config, true);
                append("setWifiApEnabled -> " + result);
                return true;
            }
        } catch (Throwable t) {
            append("反射开热点异常: " + t);
        }

        // 兜底：ROOT shell（Android 9 与 Android 10+ 语法不同，逐个尝试）
        String[] cmds = new String[]{
                // Android 10+/12/13/14/15/16: cmd wifi start-softap <ssid> (open|wpa2|wpa3|...) <pass> [-b 2|5|...]
                "cmd wifi start-softap AptivDNS wpa2 12345678 -b 2",
                "cmd wifi start-softap AptivDNS wpa2 12345678",
                // Android 9/10 老语法
                "cmd wifi set-softap-enabled true",
                "svc wifi enable"
        };
        for (String c : cmds) {
            ShellResult r = shell(c);
            append(c + " -> exit=" + r.exit + (r.out.isEmpty() ? "" : " | " + r.out.trim()));
            if (r.exit == 0) {
                return true;
            }
        }
        return false;
    }

    /* ---------------- 守护进程 ---------------- */

    private boolean startDaemon(String mode) {
        if (!isRoot()) {
            append("错误：未获取 ROOT 权限");
            return false;
        }
        String apk = getApplicationInfo().sourceDir;
        String cmd = "CLASSPATH=" + quote(apk)
                + " app_process /system/bin com.aptiv.dns.RootDaemon "
                + mode + " " + quote(apk)
                + " >/data/local/tmp/aptiv_" + ("dns".equals(mode) ? "dns" : "web")
                + ".log 2>&1 &";
        ShellResult r = shell(cmd);
        append("启动 " + mode + " exit=" + r.exit);
        if (!r.out.isEmpty()) {
            append(r.out.trim());
        }
        try {
            Thread.sleep(1200);
        } catch (InterruptedException ignored) {
        }
        String pid = readPid(mode);
        append("PID(" + mode + ")=" + (pid.isEmpty() ? "未写入" : pid));
        String log = readLog(mode);
        if (!log.isEmpty()) {
            append(log.length() > 600 ? log.substring(log.length() - 600) : log);
        }
        return !pid.isEmpty();
    }

    /* ---------------- 工具 ---------------- */

    private String quote(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }

    private boolean isRoot() {
        return shell("id").out.contains("uid=0");
    }

    /** 打开软件即主动向 Magisk 申请 ROOT：后台执行 su 触发授权弹窗，回写 rootReady。 */
    private void requestRootOnStart() {
        append("正在向 Magisk 申请 ROOT 权限...");
        new AsyncTask<Void, Void, Boolean>() {
            @Override
            protected Boolean doInBackground(Void... params) {
                return isRoot();
            }

            @Override
            protected void onPostExecute(Boolean granted) {
                rootReady = granted;
                append("ROOT 授权: " + (granted ? "已获取" : "未获取（请在 Magisk 弹窗中允许）"));
                refreshStatus();
            }
        }.execute();
    }

    private String readPid(String mode) {
        String name = "aptiv_" + ("dns".equals(mode) ? "dns" : "web") + ".pid";
        return readFile("/data/local/tmp/" + name);
    }

    private String readLog(String mode) {
        String name = "aptiv_" + ("dns".equals(mode) ? "dns" : "web") + ".log";
        return readFile("/data/local/tmp/" + name);
    }

    /** 热点接口名：从 dumpsys wifi 的 ROLE_SOFTAP 项提取（最可靠，client 与 AP 可区分）。 */
    private String softapIface() {
        String dump = shell("dumpsys wifi | grep -i ROLE_SOFTAP").out;
        // 形如 SoftApManager{... iface=wlan2 role=ROLE_SOFTAP_TETHERED}
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("iface=([A-Za-z0-9_]+)[^}]{0,80}ROLE_SOFTAP").matcher(dump);
        if (m.find()) {
            return m.group(1);
        }
        m = java.util.regex.Pattern
                .compile("ROLE_SOFTAP[^}]{0,80}iface=([A-Za-z0-9_]+)").matcher(dump);
        return m.find() ? m.group(1) : null;
    }

    /** 查指定接口的 IPv4 地址（严格校验格式，避免把 [err] 等错误文本当 IP）。 */
    private String ipOfIface(String iface) {
        if (iface == null) {
            return null;
        }
        String out = shell("ip -4 addr show dev " + iface
                + " 2>/dev/null | grep -oE 'inet [0-9.]+' | awk '{print $2}'").out.trim();
        // 只接受纯 IPv4（如 10.184.114.29）；过滤 [err] / Permission denied 等
        if (out.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
            return out;
        }
        return null;
    }

    private String readHotspotIp() {
        // 1) 热点接口真实 IP（兼容 10.x 等非标准网段）
        String ip = ipOfIface(softapIface());
        if (ip != null) {
            return ip;
        }
        // 2) 回退：cmd wifi status 的 iface=
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("iface=([A-Za-z0-9_]+)").matcher(shell("cmd wifi status").out);
        while (m.find()) {
            ip = ipOfIface(m.group(1));
            if (ip != null) {
                return ip;
            }
        }
        // 3) 回退：标准热点网段
        String out = shell("ip addr 2>/dev/null | grep -oE '192\\.168\\.(43|137)\\.[0-9]+' | head -1").out.trim();
        return out.isEmpty() ? "未获取（热点可能未开启）" : out;
    }

    /** 刷新三个按钮下方的热点信息卡片。 */
    private void refreshApInfo() {
        new AsyncTask<Void, Void, String[]>() {
            @Override
            protected String[] doInBackground(Void... params) {
                String iface = softapIface();
                String ip = ipOfIface(iface);
                // 热点接口有非回环 IPv4 即视为已开启；接口识别失败时再回退全局扫描
                if (ip == null || ip.equals("127.0.0.1")) {
                    String fallback = readHotspotIp();
                    if (!fallback.startsWith("未获取")) {
                        ip = fallback;
                    }
                }
                boolean on = (ip != null && !ip.equals("127.0.0.1"));
                return new String[]{Boolean.toString(on), iface == null ? "-" : iface,
                        ip == null ? "未获取" : ip};
            }

            @Override
            protected void onPostExecute(String[] r) {
                boolean on = Boolean.parseBoolean(r[0]);
                tvApState.setText("热点状态：" + (on ? "已开启" : "未开启"));
                tvApState.setTextColor(on ? 0xFF0F766E : 0xFFB91C1C);
                tvApSsid.setText("热点名称：" + AP_SSID);
                tvApPass.setText("热点密码：" + AP_PASS);
                tvApIp.setText("热点IP：" + r[2]);
                tvTip.setText(on ? ("接口 " + r[1] + " · 车机连此热点后 DNS 指向该 IP")
                        : "点击「一键启动」后显示网关地址");
            }
        }.execute();
    }

    private String readFile(String path) {
        StringBuilder sb = new StringBuilder();
        try {
            FileInputStream fis = new FileInputStream(path);
            BufferedReader br = new BufferedReader(new InputStreamReader(fis, "UTF-8"));
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append('\n');
            }
            br.close();
        } catch (Throwable ignored) {
        }
        return sb.toString();
    }

    private static final class ShellResult {
        final int exit;
        final String out;

        ShellResult(int exit, String out) {
            this.exit = exit;
            this.out = out;
        }
    }

    private ShellResult shell(String command) {
        StringBuilder sb = new StringBuilder();
        int exit = -1;
        Process p = null;
        try {
            p = Runtime.getRuntime().exec(new String[]{"su", "-c", command});
            BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), "UTF-8"));
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append('\n');
            }
            br.close();
            BufferedReader err = new BufferedReader(new InputStreamReader(p.getErrorStream(), "UTF-8"));
            while ((line = err.readLine()) != null) {
                sb.append("[err] ").append(line).append('\n');
            }
            err.close();
            exit = p.waitFor();
        } catch (Throwable t) {
            sb.append("[shell error] ").append(t).append('\n');
        } finally {
            if (p != null) {
                p.destroy();
            }
        }
        return new ShellResult(exit, sb.toString());
    }

    private void task(final String title, final Runnable work) {
        new AsyncTask<Void, Void, Void>() {
            @Override
            protected Void doInBackground(Void... params) {
                work.run();
                return null;
            }
        }.execute();
    }

    private void append(final String msg) {
        ui.post(new Runnable() {
            @Override
            public void run() {
                tvLog.append("• " + msg + "\n");
                final int scroll = tvLog.length();
                tvLog.post(new Runnable() {
                    @Override
                    public void run() {
                        // ScrollView 自动跟随底部由外层处理
                    }
                });
            }
        });
    }

    private void refreshStatus() {
        ui.post(new Runnable() {
            @Override
            public void run() {
                String s = String.format(Locale.CHINA, "状态：ROOT %s | DNS %s | WEB %s",
                        rootReady ? "已授权" : "待授权",
                        dnsOn ? "运行中(53)" : "未启动", webOn ? "运行中(80/443)" : "未启动");
                tvStatus.setText(s);
            }
        });
    }
}
