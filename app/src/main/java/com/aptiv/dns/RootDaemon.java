package com.aptiv.dns;

import android.os.Process;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Enumeration;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * 以 root 身份通过 app_process 运行：
 *
 *   su -c "CLASSPATH=<apk路径> app_process /system/bin com.aptiv.dns.RootDaemon dns <apk路径>"
 *   su -c "CLASSPATH=<apk路径> app_process /system/bin com.aptiv.dns.RootDaemon web <apk路径>"
 *
 * dns 模式：UDP 53 监听，dzsms.gwm.com.cn -> 热点网关 IP，其他域名转发公网 DNS。
 * web 模式：TCP 80/443 监听，按 nginx.conf 语义返回升级 JSON / 3.0.apk / index.html，
 *           未匹配路径反代到上游（DNS 用公网服务器解析，避免被自身劫持形成回环）。
 */
public final class RootDaemon {

    private static final String TAG = "AptivRootDaemon";
    private static final String TARGET_HOST = "dzsms.gwm.com.cn";
    private static final String UPSTREAM_DNS = "223.5.5.5";
    private static final String UPSTREAM_HOST = "dzsms.gwm.com.cn";
    private static final int UPSTREAM_PORT = 443;
    private static final String STORE_PASS = "123456";

    // netd 占用 53 端口，改用 iptables REDIRECT 把客户端 DNS 引流到高端口
    private static final int DNS_LISTEN_PORT = 1053;
    private static final String REDIRECT_RULE =
            "-t nat -A PREROUTING -p udp --dport 53 -j REDIRECT --to-ports " + DNS_LISTEN_PORT;
    private static final String UNREDIRECT_RULE =
            "-t nat -D PREROUTING -p udp --dport 53 -j REDIRECT --to-ports " + DNS_LISTEN_PORT;

    private static final ExecutorService POOL = Executors.newCachedThreadPool();
    private static final Object LOCK = new Object();

    private static byte[] INDEX_HTML;
    private static byte[] APK_BYTES;
    private static byte[] P12_BYTES;

    private static final String UPGRADE_JSON =
            "{\n" +
            "    \"code\": 200,\n" +
            "    \"message\": \"查询成功\",\n" +
            "    \"data\": {\n" +
            "        \"apk_version\": \"99999\",\n" +
            "        \"apk_url\": \"https://dzsms.gwm.com.cn/3.0.apk\",\n" +
            "        \"apk_msg\": \"90APT提供，不欢迎哈弗益达使用\",\n" +
            "        \"isUpdate\": \"Yes\",\n" +
            "        \"apk_forceUpdate\": \"Yes\",\n" +
            "        \"notice\": {\n" +
            "            \"vin_notice\": [\n" +
            "                \"VIN码可以在仪表板左上方（前风挡玻璃后面）和车辆铭牌上获得。\",\n" +
            "                \"本应用适用于2019年及之后生产的车型。\"\n" +
            "            ],\n" +
            "            \"add_notice\": [\n" +
            "                \"制造年月可通过车辆铭牌获得。\",\n" +
            "                \"本应用适用于2019年及之后生产的车型。\"\n" +
            "            ]\n" +
            "        },\n" +
            "        \"notice_en\": {\n" +
            "            \"vin_notice\": [],\n" +
            "            \"add_notice\": [\n" +
            "                \"The date can be obtained from the certification label.\"\n" +
            "            ]\n" +
            "        }\n" +
            "    }\n" +
            "}";

    private RootDaemon() {
    }

    public static void main(String[] args) {
        String mode = args.length > 0 ? args[0] : "all";
        String apkPath = args.length > 1 ? args[1] : "";
        try {
            loadAssets(apkPath);
            writePid(mode);
            log(mode + " daemon started, pid=" + Process.myPid() + ", apk=" + apkPath);

            if ("dns".equals(mode) || "all".equals(mode)) {
                setupDnsRedirect();
                POOL.execute(new DnsServer());
            }
            if ("web".equals(mode) || "all".equals(mode)) {
                POOL.execute(new WebServer(80, false));
                POOL.execute(new WebServer(443, true));
            }
            synchronized (LOCK) {
                LOCK.wait();
            }
        } catch (Throwable t) {
            log("FATAL: " + t);
            t.printStackTrace();
        }
    }

    /* ---------------- assets ---------------- */

    private static void loadAssets(String apkPath) throws IOException {
        ZipFile zip = new ZipFile(new File(apkPath));
        INDEX_HTML = readEntry(zip, "assets/index.html");
        APK_BYTES = readEntry(zip, "assets/3.0.apk");
        P12_BYTES = readEntry(zip, "assets/server.p12");
        zip.close();
        log("assets: index=" + n(INDEX_HTML) + ", apk=" + n(APK_BYTES) + ", p12=" + n(P12_BYTES));
    }

    private static byte[] readEntry(ZipFile zip, String name) throws IOException {
        ZipEntry e = zip.getEntry(name);
        if (e == null) {
            throw new IOException("missing asset: " + name);
        }
        InputStream in = zip.getInputStream(e);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int len;
        while ((len = in.read(buf)) > 0) {
            out.write(buf, 0, len);
        }
        in.close();
        return out.toByteArray();
    }

    private static int n(byte[] b) {
        return b == null ? -1 : b.length;
    }

    private static void writePid(String mode) {
        try {
            String path = pidPath(mode);
            FileOutputStream fos = new FileOutputStream(path);
            fos.write(String.valueOf(Process.myPid()).getBytes(StandardCharsets.US_ASCII));
            fos.close();
        } catch (Throwable ignored) {
        }
    }

    static String pidPath(String mode) {
        return "/data/local/tmp/aptiv_" + ("dns".equals(mode) ? "dns" : "web") + ".pid";
    }

    static void log(String msg) {
        System.out.println(TAG + ": " + msg);
    }

    /* ---------------- DNS 53 ---------------- */

    private static final class DnsServer implements Runnable {
        @Override
        public void run() {
            final DatagramSocket[] holder = new DatagramSocket[1];
            try {
                DatagramSocket socket = new DatagramSocket(null);
                holder[0] = socket;
                socket.setReuseAddress(true);
                socket.bind(new InetSocketAddress("0.0.0.0", DNS_LISTEN_PORT));
                log("DNS listening on udp/" + DNS_LISTEN_PORT + " (iptables REDIRECT from 53)");
                byte[] buf = new byte[4096];
                while (true) {
                    DatagramPacket req = new DatagramPacket(buf, buf.length);
                    socket.receive(req);
                    final DatagramPacket captured = req;
                    final byte[] query = new byte[req.getLength()];
                    System.arraycopy(req.getData(), req.getOffset(), query, 0, query.length);
                    POOL.execute(new Runnable() {
                        @Override
                        public void run() {
                            try {
                                handleDns(holder[0], query, captured);
                            } catch (Throwable t) {
                                log("dns handle: " + t);
                            }
                        }
                    });
                }
            } catch (Throwable t) {
                log("DNS FATAL: " + t);
            } finally {
                if (holder[0] != null) {
                    holder[0].close();
                }
            }
        }
    }

    private static void handleDns(DatagramSocket server, byte[] query, DatagramPacket req) throws Exception {
        if (query.length < 12) {
            return;
        }
        ByteBuffer bb = ByteBuffer.wrap(query);
        int id = bb.getShort() & 0xFFFF;
        int flags = bb.getShort() & 0xFFFF;
        int qdcount = bb.getShort() & 0xFFFF;
        bb.getShort();
        bb.getShort();
        bb.getShort();

        String name = "";
        int qtype = 0;
        int questionLen = 0;
        if (qdcount > 0) {
            int start = bb.position();
            StringBuilder sb = new StringBuilder();
            int guard = 0;
            while (guard++ < 128) {
                int len = bb.get() & 0xFF;
                if (len == 0) {
                    break;
                }
                if ((len & 0xC0) == 0xC0) {
                    bb.get();
                    break;
                }
                byte[] label = new byte[len];
                bb.get(label);
                sb.append(new String(label, StandardCharsets.US_ASCII)).append('.');
            }
            name = sb.toString();
            if (bb.remaining() >= 4) {
                qtype = bb.getShort() & 0xFFFF;
                bb.getShort();
            }
            questionLen = bb.position() - start;
        }

        String normalized = name.toLowerCase(Locale.US);
        if (normalized.endsWith(".")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        boolean target = TARGET_HOST.equals(normalized) || normalized.endsWith("." + TARGET_HOST);

        byte[] response;
        if (target && (qtype == 1 || qtype == 255 || qtype == 0)) {
            String ip = detectHotspotIp();
            response = buildAAnswer(id, flags, query, questionLen, ip);
            log("DNS hijack " + name + " -> " + ip);
        } else {
            response = forwardDns(query);
        }

        if (response != null) {
            server.send(new DatagramPacket(response, response.length, req.getAddress(), req.getPort()));
        }
    }

    private static byte[] buildAAnswer(int id, int flags, byte[] query, int questionLen, String ip)
            throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(bos);
        dos.writeShort(id);
        dos.writeShort(0x8180 | (flags & 0x0100));
        dos.writeShort(1);
        dos.writeShort(1);
        dos.writeShort(0);
        dos.writeShort(0);
        dos.write(query, 12, questionLen);
        dos.writeShort(0xC00C);
        dos.writeShort(1);
        dos.writeShort(1);
        dos.writeInt(60);
        dos.writeShort(4);
        String[] parts = ip.split("\\.");
        for (String p : parts) {
            dos.writeByte(Integer.parseInt(p.trim()));
        }
        dos.flush();
        return bos.toByteArray();
    }

    private static byte[] forwardDns(byte[] query) {
        DatagramSocket upstream = null;
        try {
            upstream = new DatagramSocket();
            upstream.setSoTimeout(4000);
            InetAddress dns = resolvePublic(UPSTREAM_DNS);
            upstream.send(new DatagramPacket(query, query.length, dns, 53));
            byte[] buf = new byte[4096];
            DatagramPacket reply = new DatagramPacket(buf, buf.length);
            upstream.receive(reply);
            byte[] out = new byte[reply.getLength()];
            System.arraycopy(reply.getData(), reply.getOffset(), out, 0, out.length);
            return out;
        } catch (Throwable t) {
            log("dns forward: " + t);
            return null;
        } finally {
            if (upstream != null) {
                upstream.close();
            }
        }
    }

    private static volatile String cachedHotspotIp = null;

    /** 读取热点真实网关 IP：优先从 cmd wifi status 拿 iface 再查其地址，兼容非标准网段。 */
    private static String detectHotspotIp() {
        if (cachedHotspotIp != null) {
            return cachedHotspotIp;
        }
        String ip = null;
        // 1) 从 dumpsys wifi 提取 ROLE_SOFTAP 的 iface（精确区分 AP 与 client）
        String dump = exec("dumpsys wifi | grep -i ROLE_SOFTAP");
        if (dump != null) {
            java.util.regex.Matcher m = java.util.regex.Pattern
                    .compile("iface=([A-Za-z0-9_]+)[^}]{0,80}ROLE_SOFTAP").matcher(dump);
            if (!m.find()) {
                m = java.util.regex.Pattern
                        .compile("ROLE_SOFTAP[^}]{0,80}iface=([A-Za-z0-9_]+)").matcher(dump);
            }
            if (m.find()) {
                String candidate = ipOf(m.group(1));
                if (candidate != null && !candidate.equals("127.0.0.1")) {
                    ip = candidate;
                }
            }
        }
        // 2) 回退：枚举接口，排除 client wlan 与蜂窝，找 192.168.43/137 或 10.x
        if (ip == null) {
            try {
                Enumeration<java.net.NetworkInterface> nis = java.net.NetworkInterface.getNetworkInterfaces();
                while (nis.hasMoreElements()) {
                    java.net.NetworkInterface ni = nis.nextElement();
                    if (!ni.isUp() || ni.isVirtual() || ni.isLoopback()) {
                        continue;
                    }
                    Enumeration<InetAddress> addrs = ni.getInetAddresses();
                    while (addrs.hasMoreElements()) {
                        InetAddress a = addrs.nextElement();
                        if (!(a instanceof java.net.Inet4Address)) {
                            continue;
                        }
                        String cand = a.getHostAddress();
                        if (cand.startsWith("192.168.43.") || cand.startsWith("192.168.137.")
                                || (cand.startsWith("10.") && !ni.getName().startsWith("rmnet"))) {
                            ip = cand;
                            break;
                        }
                    }
                    if (ip != null) {
                        break;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        cachedHotspotIp = (ip != null) ? ip : "192.168.43.1";
        log("hotspot IP detected: " + cachedHotspotIp);
        return cachedHotspotIp;
    }

    private static String ipOf(String iface) {
        String out = exec("ip -4 addr show dev " + iface);
        if (out == null) {
            return null;
        }
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("inet\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)/").matcher(out);
        return m.find() ? m.group(1) : null;
    }

    /** 设置 iptables REDIRECT：客户端发往 53 的 DNS 引到 1053。先删再加保证幂等。 */
    private static void setupDnsRedirect() {
        try {
            // 先清理可能存在的旧规则（幂等）
            exec("iptables " + UNREDIRECT_RULE);
            String out = exec("iptables " + REDIRECT_RULE);
            String check = exec("iptables -t nat -L PREROUTING -n -v");
            boolean ok = check.contains("1053");
            log("iptables REDIRECT 53->" + DNS_LISTEN_PORT + ": " + (ok ? "OK" : "FAILED")
                    + (out.trim().isEmpty() ? "" : " | " + out.trim()));
            if (!ok) {
                log("iptables rules: " + check.substring(0, Math.min(600, check.length())));
            }
        } catch (Throwable t) {
            log("setupDnsRedirect error: " + t);
        }
    }

    private static String exec(String command) {
        StringBuilder sb = new StringBuilder();
        try {
            java.lang.Process p = Runtime.getRuntime().exec(new String[]{"sh", "-c", command});
            BufferedReader br = new BufferedReader(new java.io.InputStreamReader(p.getInputStream()));
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append('\n');
            }
            br.close();
            p.waitFor();
        } catch (Throwable ignored) {
        }
        return sb.toString();
    }

    /* ---------------- Web 80 / 443 ---------------- */

    private static final class WebServer implements Runnable {
        private final int port;
        private final boolean ssl;

        WebServer(int port, boolean ssl) {
            this.port = port;
            this.ssl = ssl;
        }

        @Override
        public void run() {
            ServerSocket server = null;
            try {
                if (ssl) {
                    SSLContext ctx = SSLContext.getInstance("TLS");
                    java.security.KeyStore ks = java.security.KeyStore.getInstance("PKCS12");
                    ks.load(new java.io.ByteArrayInputStream(P12_BYTES), STORE_PASS.toCharArray());
                    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                    kmf.init(ks, STORE_PASS.toCharArray());
                    ctx.init(kmf.getKeyManagers(), trustAllManagers(), new SecureRandom());
                    SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(port);
                    server = ss;
                } else {
                    ServerSocket ss = new ServerSocket();
                    ss.setReuseAddress(true);
                    ss.bind(new InetSocketAddress("0.0.0.0", port));
                    server = ss;
                }
                log("WEB listening on tcp/" + port + (ssl ? " (TLS)" : ""));
                while (true) {
                    final Socket socket = server.accept();
                    POOL.execute(new Runnable() {
                        @Override
                        public void run() {
                            try {
                                handleHttp(socket, ssl);
                            } catch (Throwable t) {
                                log("http handle: " + t);
                            }
                        }
                    });
                }
            } catch (Throwable t) {
                log("WEB " + port + " FATAL: " + t);
            } finally {
                if (server != null) {
                    try {
                        server.close();
                    } catch (IOException ignored) {
                    }
                }
            }
        }
    }

    private static void handleHttp(Socket socket, boolean ssl) throws Exception {
        socket.setSoTimeout(15000);
        InputStream in = socket.getInputStream();
        OutputStream out = socket.getOutputStream();

        ByteArrayOutputStream headBuf = new ByteArrayOutputStream();
        int b;
        int consecutiveNewlines = 0;
        while ((b = in.read()) != -1) {
            headBuf.write(b);
            if (b == '\n') {
                consecutiveNewlines++;
            } else if (b != '\r') {
                consecutiveNewlines = 0;
            }
            if (consecutiveNewlines >= 2) {
                break;
            }
            if (headBuf.size() > 65536) {
                break;
            }
        }
        byte[] head = headBuf.toByteArray();
        String headStr = new String(head, StandardCharsets.ISO_8859_1);
        String[] lines = headStr.split("\\r?\\n");
        if (lines.length == 0) {
            socket.close();
            return;
        }
        String[] requestLine = lines[0].split(" ");
        String method = requestLine.length > 0 ? requestLine[0] : "GET";
        String rawPath = requestLine.length > 1 ? requestLine[1] : "/";
        String path = rawPath.split("\\?")[0];

        try {
            if ("/apiv2/car_apk_update".equals(path)) {
                log("HTTP " + method + " " + path + " -> upgrade JSON");
                send(out, 200, "application/json; charset=utf-8", UPGRADE_JSON.getBytes(StandardCharsets.UTF_8));
            } else if ("/3.0.apk".equals(path) || path.endsWith("/3.0.apk")) {
                log("HTTP " + method + " " + path + " -> 3.0.apk (" + n(APK_BYTES) + ")");
                send(out, 200, "application/vnd.android.package-archive", APK_BYTES);
            } else if ("/".equals(path) || "/index.html".equals(path) || "/index.htm".equals(path)) {
                log("HTTP " + method + " " + path + " -> index.html (" + n(INDEX_HTML) + ")");
                send(out, 200, "text/html; charset=utf-8", INDEX_HTML);
            } else {
                log("HTTP " + method + " " + path + " -> reverse proxy");
                proxy(socket, head, method);
            }
        } finally {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static void send(OutputStream out, int code, String contentType, byte[] body) throws IOException {
        String reason = code == 200 ? "OK" : "Bad Gateway";
        String headers = "HTTP/1.1 " + code + " " + reason + "\r\n" +
                "Content-Type: " + contentType + "\r\n" +
                "Content-Length: " + body.length + "\r\n" +
                "Cache-Control: no-store\r\n" +
                "Connection: close\r\n\r\n";
        out.write(headers.getBytes(StandardCharsets.ISO_8859_1));
        out.write(body);
        out.flush();
    }

    /**
     * 未匹配路径反代。上游地址用公网 DNS 解析，绕开本机 53 劫持，避免自环。
     * 出站 TLS 全程信任所有证书（忽略证书错误），与需求一致。
     */
    private static void proxy(Socket client, byte[] requestHead, String method) {
        Socket upstream = null;
        try {
            InetAddress addr = resolvePublic(UPSTREAM_HOST);
            if (UPSTREAM_PORT == 443) {
                SSLContext ctx = SSLContext.getInstance("TLS");
                ctx.init(null, trustAllManagers(), new SecureRandom());
                SSLSocketFactory factory = ctx.getSocketFactory();
                upstream = factory.createSocket(addr, UPSTREAM_PORT);
                if (upstream instanceof SSLSocket) {
                    ((SSLSocket) upstream).setSoTimeout(15000);
                    javax.net.ssl.SNIHostName sni = new javax.net.ssl.SNIHostName(UPSTREAM_HOST);
                    javax.net.ssl.SSLParameters params = ((SSLSocket) upstream).getSSLParameters();
                    params.setServerNames(java.util.Collections.singletonList(sni));
                    ((SSLSocket) upstream).setSSLParameters(params);
                    ((SSLSocket) upstream).startHandshake();
                }
            } else {
                upstream = new Socket();
                upstream.connect(new InetSocketAddress(addr, UPSTREAM_PORT), 8000);
            }
            upstream.setSoTimeout(15000);
            OutputStream uout = upstream.getOutputStream();
            uout.write(requestHead);
            uout.flush();

            String methodUpper = method.toUpperCase(Locale.US);
            if ("POST".equals(methodUpper) || "PUT".equals(methodUpper) || "PATCH".equals(methodUpper)) {
                // 本场景无请求体；保持连接关闭语义即可
            }

            InputStream uin = upstream.getInputStream();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int len;
            while ((len = uin.read(buf)) > 0) {
                bos.write(buf, 0, len);
            }
            client.getOutputStream().write(bos.toByteArray());
            client.getOutputStream().flush();
        } catch (Throwable t) {
            log("proxy error: " + t);
            try {
                send(client.getOutputStream(), 502, "text/plain; charset=utf-8",
                        ("upstream error: " + t).getBytes(StandardCharsets.UTF_8));
            } catch (Throwable ignored) {
            }
        } finally {
            if (upstream != null) {
                try {
                    upstream.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    /* ---------------- helpers ---------------- */

    /** 用公网 DNS 直接解析，避免被本机 53 劫持成自身 IP 形成回环。 */
    private static InetAddress resolvePublic(String host) throws Exception {
        // 字面量 IP 直接返回，不走 DNS
        if (host.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) {
            return InetAddress.getByName(host);
        }
        DatagramSocket s = new DatagramSocket();
        try {
            s.setSoTimeout(4000);
            byte[] q = buildDnsQuery(host);
            s.send(new DatagramPacket(q, q.length, InetAddress.getByName(UPSTREAM_DNS), 53));
            byte[] buf = new byte[4096];
            DatagramPacket r = new DatagramPacket(buf, buf.length);
            s.receive(r);
            return parseFirstA(r.getData(), r.getOffset(), r.getLength());
        } finally {
            s.close();
        }
    }


    private static byte[] buildDnsQuery(String host) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(bos);
        dos.writeShort(0x1234);
        dos.writeShort(0x0100);
        dos.writeShort(1);
        dos.writeShort(0);
        dos.writeShort(0);
        dos.writeShort(0);
        String[] labels = host.split("\\.");
        for (String label : labels) {
            byte[] lb = label.getBytes(StandardCharsets.US_ASCII);
            dos.writeByte(lb.length);
            dos.write(lb);
        }
        dos.writeByte(0);
        dos.writeShort(1);
        dos.writeShort(1);
        dos.flush();
        return bos.toByteArray();
    }

    private static InetAddress parseFirstA(byte[] packet, int offset, int length) throws Exception {
        ByteBuffer bb = ByteBuffer.wrap(packet, offset, length);
        bb.getShort();
        int flags = bb.getShort() & 0xFFFF;
        int qd = bb.getShort() & 0xFFFF;
        int an = bb.getShort() & 0xFFFF;
        bb.getShort();
        bb.getShort();
        for (int i = 0; i < qd; i++) {
            int guard = 0;
            while (guard++ < 128) {
                int len = bb.get() & 0xFF;
                if (len == 0) {
                    break;
                }
                if ((len & 0xC0) == 0xC0) {
                    bb.get();
                    break;
                }
                bb.position(bb.position() + len);
            }
            bb.getShort();
            bb.getShort();
        }
        for (int i = 0; i < an; i++) {
            int nameStart = bb.position();
            int len = bb.get() & 0xFF;
            if ((len & 0xC0) == 0xC0) {
                bb.get();
            } else {
                while (len > 0) {
                    bb.position(bb.position() + len);
                    len = bb.get() & 0xFF;
                }
            }
            int type = bb.getShort() & 0xFFFF;
            bb.getShort();
            bb.getInt();
            int rdlen = bb.getShort() & 0xFFFF;
            byte[] rdata = new byte[rdlen];
            bb.get(rdata);
            if (type == 1 && rdlen == 4) {
                return InetAddress.getByAddress(rdata);
            }
            if (bb.position() >= offset + length) {
                break;
            }
        }
        throw new IOException("no A record (flags=" + Integer.toHexString(flags) + ")");
    }

    private static TrustManager[] trustAllManagers() {
        return new TrustManager[]{new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }};
    }
}
