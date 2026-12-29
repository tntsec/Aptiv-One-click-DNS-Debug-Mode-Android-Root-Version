# 安波福一键DNS调试模式安卓root版

**Aptiv One-click DNS Debug Mode Android Root Version**

第三代哈弗H6 2021-2024款

一代哈弗大狗 2021-2024款

H6经典版 2024-2025款

坦克300 2021-2024款

12.3英寸中控屏📺︎，华阳100A、安波福403A车机


一个需要 ROOT 的 Android 应用：在手机热点上劫持 `dzsms.gwm.com.cn` 并本地复刻原 nginx 站点
（静态说明页、升级接口 JSON、本地 `3.0.apk` 分发），用于车机调试模式相关研究与测试。

> 本项目原理与工具完全免费，仅供研究车机原理测试使用。任何个人和组织不得以任何形式出售，
> 任何商业行为与作者无关。使用本工具即表示同意启动页《版权声明》中的全部内容，
> 因使用本工具造成的任何损失或数据错误请自行承担。

![](1.jpg)
![防骗提醒哈弗益达冒充王忘杰骗钱](防骗提醒哈弗益达冒充王忘杰骗钱.jpg)

## 功能

- **一键启动**：依次执行 申请 ROOT → 开启热点（`AptivDNS` / `12345678`）→ 关闭热点接口 IPv6
  → 启动 DNS 劫持 → 启动 80/443 网站服务。
- **一键停止**：终止 DNS/WEB 守护进程，清理 iptables 规则，关闭热点。
- **热点信息卡片**：实时显示热点状态、名称、密码、热点 IP（每 3 秒刷新）。
- **启动版权声明**：启动即弹出，10 秒倒计时结束才可点击「同意 / 拒绝」；拒绝则退出应用。
- **DNS 劫持**：`dzsms.gwm.com.cn` 解析到热点网关 IP；因 Android `netd` 占用 53 端口，
  使用 `iptables -t nat PREROUTING REDIRECT 53→1053` 把客户端 DNS 引流到守护进程。
- **网站服务**：监听 80（说明页）与 443（TLS，自签证书 `assets/server.p12`），路由与原 nginx 项目一致：
  - `/`、`/index.html` → 本地说明页 `assets/index.html`
  - `/3.0.apk` → 本地 `assets/3.0.apk`
  - `/apiv2/car_apk_update` → 固定升级 JSON
  - 其他路径 → 反代上游 `https://dzsms.gwm.com.cn`（忽略上游证书错误）

## 架构

```
app/src/main/java/com/aptiv/dns/
├─ MainActivity.java   界面、权限申请、热点开关、守护进程起停、弹窗
└─ RootDaemon.java     root 守护进程（app_process 启动）
                        ├─ DNS 服务（UDP 1053，iptables 从 53 重定向）
                        ├─ Web 服务（TCP 80 / 443 TLS）
                        └─ 上游反代（信任所有证书）
```

守护进程通过 `su -c "CLASSPATH=<apk> app_process /system/bin com.aptiv.dns.RootDaemon <mode> <apk>"` 启动，
日志写入 `/data/local/tmp/aptiv_dns.log` 与 `aptiv_web.log`。

## 环境要求

| 项 | 要求 |
|---|---|
| 系统 | Android 5.0+ 可安装（minSdk 21）；**建议 Android 7.0+**（反代用到 API 24 的 `SNIHostName`）；目标 Android 9+ 验证 |
| 权限 | **ROOT（Magisk）**，需允许本应用获取超级用户权限 |
| 构建 | JDK 11/15、Android SDK Platform 28、Build-Tools 33.0.2、AGP 7.4.2（Gradle 7.6.2） |

## 构建

1. 复制 `local.properties.example` 为 `local.properties`，写入本机 SDK 路径：
   ```
   sdk.dir=D:\\Android\\Sdk
   ```
2. 命令行构建（需已安装 Gradle 7.6.2 或使用 `gradlew`）：
   ```bash
   gradle assembleRelease
   ```
   产物：`app/build/outputs/apk/release/app-release-unsigned.apk`，使用自己的 keystore 签名后安装。
3. 安装到已开启 USB 调试且已 ROOT 的手机：
   ```bash
   adb install -r app-release-signed.apk
   ```

## 使用

1. 打开「安波福一键DNS调试模式安卓root版」，等待 10 秒后点「同意」。
2. 在 Magisk 弹窗中允许本应用获取 ROOT。
3. 点「一键启动」，等待日志显示 DNS / WEB 运行中。
4. 车机连接热点 `AptivDNS`（密码 `12345678`），再访问 `dzsms.gwm.com.cn`。
5. 结束调试后点「一键停止」。

## 目录结构

```
AptivOneKeyDns/
├─ app/
│  ├─ build.gradle
│  └─ src/main/
│     ├─ AndroidManifest.xml
│     ├─ assets/            index.html、3.0.apk、server.p12
│     ├─ java/com/aptiv/dns/ MainActivity.java、RootDaemon.java
│     └─ res/               布局、drawable、图标、字符串（含 values-en）
├─ build.gradle / settings.gradle / gradle.properties
├─ .gitignore
└─ README.md
```

## 第三方素材说明

- `app/src/main/assets/index.html`：说明页（基于公开教程页整理），页面中的 90APT.com / B 站教程链接为公开引用。
- `app/src/main/assets/3.0.apk`：原 nginx 项目分发的调试包（包名 `com.tencent.sotainstaller`，应用名「调试设置」），
  为运行所必需的第三方二进制，版权归原作者所有，仅随本项目作研究用途，请勿商用。
- `app/src/main/assets/server.p12`：自签名 TLS 证书与私钥，仅用于本地 443 服务，密码 `123456`。

## 免责声明

本文和工具不是为了让“车友”在使用车机时，自己进行破解使用。然而，我认为每个人都应该有测试和备份自己车机程序的选择。
本文原理和工具完全免费，仅供研究车机原理测试使用，任何个人和组织不得以任何形式进行出售，任何商业行为与我本人没有任何关系，
并非我的本意。如果你车机有任何问题，请前往长城4S店处理。

本人不鼓励自行破解，对于不正确的使用，请自行承担责任。我不会同意以任何形式进行车机破解和不负责任的非法使用。
当且仅当你拥有了软件的完整副本时，那么你可以将这些程序用于备份目的，且仅用于备份目的。最终用户许可协议(EULA)的影响如何，
还有待观察，它不能取代法律，请务必牢记。此外，不对使用工具可能发生的损失或任何数据错误承担任何责任。

如果你使用本工具，则表示你自动同意上述书面协议，因此，有关 EULA 影响的任何责任和后果请自负。
根据《计算机软件保护条例》的第十七条规定：为了学习和研究软件内含的设计思想和原理，通过安装、显示、传输或者存储软件等方式使用软件的，
可以不经软件著作权人许可，不向其支付报酬。本文和工具作为原理研究、交流使用，完全免费，任何人不得用于商业用途，
且下载后请务必于 24 小时内删除，如果是付费获得，那么你肯定被骗了！！！

计算机软件保护条例：<https://www.gov.cn/gongbao/content/2013/content_2339471.htm>
