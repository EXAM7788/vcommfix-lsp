# VCommFix-LSP — LSPosed 模块（ColorOS17 / fuxi）

对应大佬教程「情况3」：平板拿不到 SIM（`VCOMM_SIM_LOAD_STATE=0`、`GET_ICC_STATUS` 无应答）
→ 原厂由 vendor `libqcrilNr.so` 的 `VirtualRILService` 应答，小米 vendor 没有这一段
→ 本模块在 `com.oplus.virtualcomm` 进程里用 Java 接管 SIM 状态应答（回 3003）。

## 当前进度（v3）

> **v3 变更**：实机确认 `com.oplus.virtualcomm` 没有独立进程，`OplusVirtualComm.apk` 的 dex/vdex
> 是由 `com.android.phone`（uid 1001）进程**动态加载**的（`/proc/<pid>/maps` 可见
> `OplusVirtualComm.vdex`）。v2 用 `lp.classLoader` 找类全是 `class NOT found`。
> v3 改为 hook `ClassLoader.loadClass`，捕获到加载 `com.oplus.virtualcomm.*` 的 ClassLoader
> 后再装 sniffer + responder。**作用域只需勾 `电话服务 com.android.phone`**。

| 项 | 状态 |
|---|---|
| 工程骨架 / Manifest / xposed_init / Gradle / CI | ✅ 已完成 |
| DMTP 出入报文抓取（写 LSPosed 日志 tag `VCommFix`） | ✅ 已完成 |
| 3002（SIM 状态请求）→ 自组 3003 应答 | ✅ 已实现（反射调用，失败只记日志） |
| 3000 / 3004（ICCID IO / IMSI 请求）应答 | ⚠️ 只记录，不代答（等 3002 通了再看平板还缺什么） |

### 签名/常量来源（设备上 dexdump 反汇编实测，不靠猜）

`OplusVirtualComm.apk` → `classes.dex`：

```
DmtpRILMsgId: 3000 IC_ICCIO_REQ / 3001 RSP / 3002 SIM_STATUS_REQ / 3003 RSP / 3004 IMSI_REQ / 3005 RSP

DmtpMessageWrap       msgId:int  data:byte[]  msgType:byte  reply:int  local:boolean
DmtpProviderClient    onMessage(int,wrap)V   onReceive(wrap)V   sendResponse(wrap, byte[])I
OplusTelephonyDmtpClient extends DmtpProviderClient
                      mContext / mHalSwitcher:IOplusHalSwitcher / onReceive(wrap)V
IccCardStatusResponse setCardStatus(V1_2_CardStatus) setError(Radio_Errno) setPlatform(PlatformType) setSerial(int)
V1_2_CardStatus       setBase(V1_0_CardStatus) setIccid(String) setAtr(ByteString) setPhysicalSlotId(int)
V1_0_CardStatus       setCardState(CardState) setUniversalPinState(PinState)
                      setGsmUmtsSubscriptionAppIndex(int) setCdmaSubscriptionAppIndex(int)
                      setImsSubscriptionAppIndex(int) addApplications(AppStatus)
AppStatus             setAppType(AppType) setAppState(AppState) setPersoSubstate(PersoSubstate) setPin1Replaced(int)
枚举                  CardState{CARD_ABSENT,CARD_PRESENT,...} AppType{...,APPTYPE_USIM} AppState{...,APPSTATE_READY}
                      PersoSubstate{PERSO_READY,...} PlatformType{QCOM,MTK,ZEKU,UNKNOW}
```

枚举值一律按 **常量名** 反射取（`enumOf(...)`），不写死数字，跨版本不会错位。

## 编译

### 方式 1：GitHub Actions（推荐）

1. 新建 public 仓库，把本目录内容推到根目录（`.github/` 也要）
2. 推到 `main` 自动触发 `.github/workflows/build.yml`（也可手动 Run workflow）
3. Actions → 运行 → Artifacts 下载 `vcommfix-lsp.zip`，解压得 `app-debug.apk`

### 方式 2：本地

JDK 17 + Android SDK 34：

```bash
gradle :app:assembleDebug
```

## 安装与生效

1. 安装 `app-debug.apk`
2. LSPosed 管理器 → 启用 **VCommFix-LSP**
3. 作用域勾 `com.android.phone`、`com.oplus.virtualcomm`（要打开「显示系统应用」）
4. `killall com.android.phone` 或重启，让目标进程重载

## 运行时输出（不用 logcat）

LSPosed 管理器 → 日志 → 筛选 `VCommFix`：

```
VCommFix: ==== loaded pkg=com.oplus.virtualcomm process=... respond=true ====
VCommFix: responder: installed on OplusTelephonyDmtpClient#onReceive
VCommFix: [rx] msgId=3002 len=... hex=...
VCommFix: buildSimStatusResponse ok: iccid=8986****12 len=...
VCommFix: [respond] 3003 ok rc=0 len=...
```

## 开关

- 只抓包不回包：`su -c 'touch /data/adb/vcommfix_respond_off'`（下次进程重载生效）
- 恢复回包：`su -c 'rm /data/adb/vcommfix_respond_off'`
- 彻底关闭：LSPosed 里取消作用域勾选

## 风险

- 所有反射调用都 try/catch，异常只写日志，不抛给原逻辑
- 仅 hook 两个进程，不动其它应用
- 代答只发生在 `msgId=3002`；若组包失败则完全不干预（保持原行为）
