package com.vcomm.fix;

import android.content.Context;
import android.telephony.TelephonyManager;
import android.util.Log;

import java.io.File;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.HashMap;
import java.util.concurrent.atomic.AtomicInteger;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * VCommFix-LSP  (v2: sniffer + SIM responder)
 *
 * 目标：修复 ColorOS「通信共享」情况 3
 *   平板拿不到 SIM -> VCOMM_SIM_LOAD_STATE=0 / GET_ICC_STATUS 无应答
 *   根因：手机侧应答 3002(RADIO_SIM_STATUS_REQUEST) 的实现原本在 vendor
 *         libqcrilNr.so 的 VirtualRILService 里（小米 vendor 没有），
 *         Java 层 com.oplus.virtualcomm 只是转发，所以没人回 3003。
 *   做法：在 com.oplus.virtualcomm 进程里 hook DMTP 入站分发
 *         OplusTelephonyDmtpClient#onReceive(DmtpMessageWrap)，
 *         命中 msgId=3002 就自己组一个 VirtualTelephony$IccCardStatusResponse，
 *         通过 DmtpProviderClient#sendResponse(wrap, byte[]) 直接回给平板。
 *
 * 以下签名/常量全部来自设备上 dexdump 反汇编 OplusVirtualComm.apk（classes.dex）实测：
 *
 *   vendor.oplus.hardware.communicationcenter.DmtpRILMsgId
 *     RADIO_SIM_ICCIO_REQUEST   = 3000      RADIO_SIM_ICCIO_RESPONSE  = 3001
 *     RADIO_SIM_STATUS_REQUEST  = 3002      RADIO_SIM_STATUS_RESPONSE = 3003
 *     RADIO_SIM_IMSI_REQUEST    = 3004      RADIO_SIM_IMSI_RESPONSE   = 3005
 *
 *   com.oplus.dmtp.client.DmtpMessageWrap
 *     字段 msgId:int / data:byte[] / msgType:byte / reply:int / local:boolean
 *
 *   com.oplus.dmtp.client.DmtpProviderClient
 *     onMessage(int, DmtpMessageWrap)V
 *     onReceive(DmtpMessageWrap)V          <- 子类 OplusTelephonyDmtpClient 实现
 *     sendResponse(DmtpMessageWrap, byte[])I   <- 回包入口
 *     sendRequestToPeer(int, byte[])V
 *
 *   com.oplus.virtualcomm.OplusTelephonyDmtpClient  extends DmtpProviderClient
 *     字段 mContext:Context  mHalSwitcher:IOplusHalSwitcher  mDeviceType:int
 *     方法 onReceive(DmtpMessageWrap)V   initial(Context)V   getHal()IOplusHalSwitcher
 *          toSend(int, byte[], IVirtualCommResponse)V
 *          toSendForProvider(boolean, String, int, byte[])V
 *
 *   com.oplus.virtualcomm.evolutionhal.IOplusHalWorker（原厂应答链路，小米缺失这一层）
 *     canSwitchToVirtualModem()Z   initialPhysicalSimStatus()V
 *     isPhysicalSlotPresent(int, IBooleanConsumer)V   isWorkingOnVirtualModem(int)Z
 *     onPrimarySlotChanged(int)V   onSimStatusChanged()V
 *     switchToVirtualModem(String, int)Z   switchToPhysicalModem(String)Z
 *
 *   com.oplus.virtualcomm.VirtualTelephony$IccCardStatusResponse
 *     setCardStatus(V1_2_CardStatus) / setError(Radio_Errno) / setPlatform(PlatformType) / setSerial(int)
 *   $V1_2_CardStatus : setBase(V1_0_CardStatus) / setIccid(String) / setAtr(ByteString) / setPhysicalSlotId(int)
 *   $V1_0_CardStatus : setCardState(CardState) / setUniversalPinState(PinState)
 *                      setGsmUmtsSubscriptionAppIndex(int) / setCdmaSubscriptionAppIndex(int)
 *                      setImsSubscriptionAppIndex(int) / addApplications(AppStatus)
 *   $AppStatus      : setAppType(AppType) / setAppState(AppState) / setPersoSubstate(PersoSubstate)
 *                     setPin1Replaced(int) / setPin1(PinState) / setPin2(PinState)
 *                     setAidPtr(String) / setAppLabelPtr(String)
 *   枚举：CardState{CARD_ABSENT,CARD_PRESENT,CARD_ERROR,CARD_RESTRICTED}
 *         AppType{APPTYPE_UNKNOWN,APPTYPE_SIM,APPTYPE_USIM,APPTYPE_RUIM,APPTYPE_CSIM,APPTYPE_ISIM}
 *         AppState{APPSTATE_UNKNOWN,APPSTATE_DETECTED,APPSTATE_PIN,APPSTATE_PUK,
 *                  APPSTATE_SUBSCRIPTION_PERSO,APPSTATE_READY}
 *         PersoSubstate{...PERSO_READY...}
 *         PlatformType{QCOM,MTK,ZEKU,UNKNOW}
 *
 * 开关：/data/adb/vcommfix_respond_off 存在 -> 只抓包不回包（方便对比）
 */
public class VcommHook implements IXposedHookLoadPackage {

    private static final String TAG = "VCommFix";

    private static final String PKG_PHONE = "com.android.phone";
    private static final String PKG_VC = "com.oplus.virtualcomm";

    private static final String CLS_VT = "com.oplus.virtualcomm.VirtualTelephony";
    private static final String CLS_PROVIDER = "com.oplus.dmtp.client.DmtpProviderClient";
    private static final String CLS_TEL_DMTP = "com.oplus.virtualcomm.OplusTelephonyDmtpClient";
    private static final String CLS_WRAP = "com.oplus.dmtp.client.DmtpMessageWrap";

    /** DMTP radio 消息号（dexdump 实测常量） */
    private static final int MSG_ICCID_IO_REQ = 3000;
    private static final int MSG_ICCID_IO_RSP = 3001;
    private static final int MSG_SIM_STATUS_REQ = 3002;
    private static final int MSG_SIM_STATUS_RSP = 3003;
    private static final int MSG_IMSI_REQ = 3004;
    private static final int MSG_IMSI_RSP = 3005;

    private static final String OFF_FLAG = "/data/adb/vcommfix_respond_off";

    private static final String[] WATCH_CLASSES = {
            "com.oplus.virtualcomm.OplusTelephonyDmtpClient",
            "com.oplus.dmtp.client.DmtpClient",
            "com.oplus.dmtp.client.DmtpClientMaster",
            "com.oplus.dmtp.client.DmtpProviderClient",
            "com.oplus.dmtp.client.DmtpChannelClient",
            "com.oplus.virtualcomm.VirtualTelephony",
            "com.oplus.virtualcomm.TelephonyMsgId",
            "com.oplus.virtualcomm.VirtualTelephonyMsgId"
    };

    private static final String[] METHOD_HINTS = {
            "handle", "onMessage", "onReceive", "send", "request", "response",
            "notify", "dispatch", "frame", "Frame", "State", "state", "Icc", "icc"
    };

    private static final int MAX_LOG_PER_METHOD = 200;
    private static final HashMap<String, Integer> COUNTER = new HashMap<>();
    private static final AtomicInteger SERIAL = new AtomicInteger(1);

    // =====================================================================

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lp) throws Throwable {
        boolean phone = PKG_PHONE.equals(lp.packageName);
        boolean vc = PKG_VC.equals(lp.packageName);
        if (!phone && !vc) return;

        log("==== loaded pkg=" + lp.packageName + " process=" + lp.processName
                + " respond=" + respondEnabled() + " ====");

        sniffer(lp);

        if (vc) {
            responder(lp);
        } else {
            log("(phone 进程只抓包，不代答)");
        }
    }

    // ---------------------------------------------------------------- 抓包

    private void sniffer(XC_LoadPackage.LoadPackageParam lp) {
        for (String cn : WATCH_CLASSES) {
            try {
                Class<?> clazz = XposedHelpers.findClassIfExists(cn, lp.classLoader);
                if (clazz == null) {
                    log("class NOT found: " + cn);
                    continue;
                }
                hookClass(clazz);
            } catch (Throwable t) {
                log("hook class fail " + cn + " : " + t);
            }
        }
    }

    private void hookClass(Class<?> clazz) {
        Method[] methods = clazz.getDeclaredMethods();
        for (Method m : methods) {
            if (m.isSynthetic()) continue;
            if (Modifier.isAbstract(m.getModifiers())) continue;
            if (!interesting(m.getName())) continue;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        report(param);
                    }
                });
            } catch (Throwable t) {
                log("hook method fail " + clazz.getName() + "#" + m.getName() + " : " + t);
            }
        }
        for (Constructor<?> c : clazz.getDeclaredConstructors()) {
            try {
                XposedBridge.hookMethod(c, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        report(param);
                    }
                });
            } catch (Throwable ignored) {
            }
        }
    }

    private boolean interesting(String name) {
        for (String h : METHOD_HINTS) if (name.contains(h)) return true;
        return false;
    }

    private void report(XC_MethodHook.MethodHookParam param) {
        try {
            String owner = param.method instanceof Method
                    ? ((Method) param.method).getDeclaringClass().getSimpleName() + "#" + param.method.getName()
                    : "ctor@" + param.method.getDeclaringClass().getSimpleName();
            if (!limit("in:" + owner)) return;

            StringBuilder sb = new StringBuilder("[in] ").append(owner).append('(');
            Object[] args = param.args;
            if (args != null) {
                for (int i = 0; i < args.length && i < 6; i++) {
                    if (i > 0) sb.append(", ");
                    sb.append(summary(args[i]));
                }
            }
            sb.append(')');
            log(sb.toString());
        } catch (Throwable ignored) {
        }
    }

    // ------------------------------------------------------------ Responder

    private void responder(XC_LoadPackage.LoadPackageParam lp) {
        try {
            Class<?> clazz = XposedHelpers.findClassIfExists(CLS_TEL_DMTP, lp.classLoader);
            if (clazz == null) {
                log("responder: " + CLS_TEL_DMTP + " 不存在，跳过");
                return;
            }

            Method target = null;
            for (Method m : clazz.getDeclaredMethods()) {
                if (m.getName().equals("onReceive") && m.getParameterTypes().length == 1) {
                    target = m;
                    break;
                }
            }
            if (target == null) {
                for (Method m : clazz.getMethods()) {
                    if (m.getName().equals("onReceive") && m.getParameterTypes().length == 1) {
                        target = m;
                        break;
                    }
                }
            }
            if (target == null) {
                log("responder: 没找到 onReceive(DmtpMessageWrap)，只抓包");
                return;
            }
            final ClassLoader cl = lp.classLoader;
            XposedBridge.hookMethod(target, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    try {
                        onDmtpInbound(param, cl);
                    } catch (Throwable t) {
                        log("responder error: " + t);
                    }
                }
            });
            log("responder: installed on " + target.getDeclaringClass().getSimpleName() + "#onReceive");
        } catch (Throwable t) {
            log("responder install fail: " + t);
        }
    }

    private void onDmtpInbound(XC_MethodHook.MethodHookParam param, ClassLoader cl) {
        Object wrap = param.args[0];
        if (wrap == null) return;

        int msgId;
        byte[] data;
        try {
            msgId = XposedHelpers.getIntField(wrap, "msgId");
            data = (byte[]) XposedHelpers.getObjectField(wrap, "data");
        } catch (Throwable t) {
            return;
        }

        log("[rx] msgId=" + msgId + " len=" + (data == null ? 0 : data.length)
                + " hex=" + hex(data, 40));

        if (!respondEnabled()) return;

        if (msgId == MSG_SIM_STATUS_REQ) {
            Context ctx = safeContext(param.thisObject);
            byte[] payload = buildSimStatusResponse(cl, ctx);
            if (payload == null) {
                log("[respond] 3003 build FAILED，不代答（保持原行为）");
                return;
            }
            try {
                Object rc = XposedHelpers.callMethod(param.thisObject, "sendResponse", wrap, payload);
                log("[respond] 3003 ok rc=" + rc + " len=" + payload.length);
                param.setResult(null);   // 吃掉原实现，避免重复应答
            } catch (Throwable t) {
                log("[respond] sendResponse FAIL: " + t);
            }
        } else if (msgId == MSG_ICCID_IO_REQ) {
            log("[respond] 收到 3000(ICCID IO 请求)，暂不代答，只记录 payload");
        } else if (msgId == MSG_IMSI_REQ) {
            log("[respond] 收到 3004(IMSI 请求)，暂不代答，只记录 payload");
        }
    }

    /** 组 VirtualTelephony$IccCardStatusResponse 并序列化成 byte[] */
    private byte[] buildSimStatusResponse(ClassLoader cl, Context ctx) {
        try {
            Class<?> cResp = XposedHelpers.findClass(CLS_VT + "$IccCardStatusResponse", cl);
            Class<?> cV12 = XposedHelpers.findClass(CLS_VT + "$V1_2_CardStatus", cl);
            Class<?> cV10 = XposedHelpers.findClass(CLS_VT + "$V1_0_CardStatus", cl);
            Class<?> cApp = XposedHelpers.findClass(CLS_VT + "$AppStatus", cl);
            Class<?> cCardState = XposedHelpers.findClass(CLS_VT + "$CardState", cl);
            Class<?> cAppType = XposedHelpers.findClass(CLS_VT + "$AppType", cl);
            Class<?> cAppState = XposedHelpers.findClass(CLS_VT + "$AppState", cl);
            Class<?> cPerso = XposedHelpers.findClass(CLS_VT + "$PersoSubstate", cl);
            Class<?> cPlatform = XposedHelpers.findClass(CLS_VT + "$PlatformType", cl);

            // ---- AppStatus(USIM / READY) ----
            Object ab = XposedHelpers.callStaticMethod(cApp, "newBuilder");
            Object usim = enumOf(cAppType, "APPTYPE_USIM");
            Object ready = enumOf(cAppState, "APPSTATE_READY");
            Object persoReady = enumOf(cPerso, "PERSO_READY");
            if (usim != null) XposedHelpers.callMethod(ab, "setAppType", usim);
            if (ready != null) XposedHelpers.callMethod(ab, "setAppState", ready);
            if (persoReady != null) XposedHelpers.callMethod(ab, "setPersoSubstate", persoReady);
            XposedHelpers.callMethod(ab, "setPin1Replaced", 0);
            Object app = XposedHelpers.callMethod(ab, "build");

            // ---- V1_0_CardStatus ----
            Object b0 = XposedHelpers.callStaticMethod(cV10, "newBuilder");
            Object present = enumOf(cCardState, "CARD_PRESENT");
            if (present != null) XposedHelpers.callMethod(b0, "setCardState", present);
            XposedHelpers.callMethod(b0, "setGsmUmtsSubscriptionAppIndex", 0);
            XposedHelpers.callMethod(b0, "setCdmaSubscriptionAppIndex", -1);
            XposedHelpers.callMethod(b0, "setImsSubscriptionAppIndex", -1);
            XposedHelpers.callMethod(b0, "addApplications", app);
            Object base = XposedHelpers.callMethod(b0, "build");

            // ---- V1_2_CardStatus ----
            Object b12 = XposedHelpers.callStaticMethod(cV12, "newBuilder");
            XposedHelpers.callMethod(b12, "setBase", base);
            XposedHelpers.callMethod(b12, "setPhysicalSlotId", 0);
            String iccid = readIccid(ctx);
            if (iccid != null && iccid.length() > 0) {
                XposedHelpers.callMethod(b12, "setIccid", iccid);
            }
            Object v12 = XposedHelpers.callMethod(b12, "build");

            // ---- IccCardStatusResponse ----
            Object rb = XposedHelpers.callStaticMethod(cResp, "newBuilder");
            XposedHelpers.callMethod(rb, "setCardStatus", v12);
            XposedHelpers.callMethod(rb, "setSerial", SERIAL.incrementAndGet());
            Object plat = enumOf(cPlatform, "QCOM");
            if (plat != null) XposedHelpers.callMethod(rb, "setPlatform", plat);
            Object resp = XposedHelpers.callMethod(rb, "build");

            byte[] out = (byte[]) XposedHelpers.callMethod(resp, "toByteArray");
            log("buildSimStatusResponse ok: iccid=" + (iccid == null ? "null" : mask(iccid))
                    + " len=" + (out == null ? -1 : out.length));
            return out;
        } catch (Throwable t) {
            log("buildSimStatusResponse FAIL: " + t);
            return null;
        }
    }

    private Object enumOf(Class<?> c, String name) {
        Object[] cs = c.getEnumConstants();
        if (cs == null || cs.length == 0) return null;
        for (Object o : cs) {
            if (o instanceof Enum && ((Enum<?>) o).name().equals(name)) return o;
        }
        log("enum " + c.getSimpleName() + "." + name + " 不存在，用默认值 " + ((Enum<?>) cs[0]).name());
        return cs[0];
    }

    private Context safeContext(Object thisObj) {
        try {
            Object c = XposedHelpers.getObjectField(thisObj, "mContext");
            if (c instanceof Context) return (Context) c;
        } catch (Throwable ignored) {
        }
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Object app = XposedHelpers.callStaticMethod(at, "currentApplication");
            if (app instanceof Context) return (Context) app;
        } catch (Throwable ignored) {
        }
        return null;
    }

    private String readIccid(Context ctx) {
        try {
            if (ctx == null) return "";
            TelephonyManager tm = (TelephonyManager) ctx.getSystemService(Context.TELEPHONY_SERVICE);
            if (tm == null) return "";
            String s = tm.getSimSerialNumber();
            if (s == null || s.length() == 0) {
                log("getSimSerialNumber() 为空（可能缺 READ_PHONE_STATE 或卡未就绪）");
                return "";
            }
            return s;
        } catch (Throwable t) {
            log("readIccid fail: " + t);
            return "";
        }
    }

    // ----------------------------------------------------------------- 杂项

    private boolean respondEnabled() {
        try {
            return !new File(OFF_FLAG).exists();
        } catch (Throwable t) {
            return true;
        }
    }

    private boolean limit(String key) {
        synchronized (COUNTER) {
            Integer n = COUNTER.get(key);
            int v = n == null ? 0 : n;
            if (v >= MAX_LOG_PER_METHOD) return false;
            COUNTER.put(key, v + 1);
            return true;
        }
    }

    private String summary(Object o) {
        if (o == null) return "null";
        if (o instanceof Number || o instanceof Boolean || o instanceof CharSequence) {
            String s = String.valueOf(o);
            return s.length() > 120 ? s.substring(0, 120) + "…" : s;
        }
        if (o instanceof byte[]) return "bytes[" + ((byte[]) o).length + "]{" + hex((byte[]) o, 24) + "}";
        if (o.getClass().getName().startsWith("com.oplus.dmtp.client.DmtpMessageWrap")) {
            try {
                return "wrap{msgId=" + XposedHelpers.getIntField(o, "msgId")
                        + ",len=" + (((byte[]) XposedHelpers.getObjectField(o, "data")) == null ? 0
                        : ((byte[]) XposedHelpers.getObjectField(o, "data")).length) + "}";
            } catch (Throwable ignored) {
            }
        }
        String s = String.valueOf(o);
        if (s.length() > 160) s = s.substring(0, 160) + "…";
        return o.getClass().getSimpleName() + ":" + s;
    }

    private String hex(byte[] b, int max) {
        if (b == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(b.length, max); i++) sb.append(String.format("%02x", b[i]));
        if (b.length > max) sb.append("..");
        return sb.toString();
    }

    private String mask(String s) {
        if (s == null) return "null";
        if (s.length() <= 6) return s;
        return s.substring(0, 4) + "****" + s.substring(s.length() - 2);
    }

    private void log(String msg) {
        try {
            XposedBridge.log(TAG + ": " + msg);
            Log.i(TAG, msg);
        } catch (Throwable ignored) {
        }
    }
}
