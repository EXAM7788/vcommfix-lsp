package com.vcomm.fix;

import android.content.Context;
import android.telephony.TelephonyManager;
import android.util.Log;

import java.io.File;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.HashMap;
import java.util.HashSet;
import java.util.concurrent.atomic.AtomicInteger;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * VCommFix-LSP  (v3: 懒加载 ClassLoader 捕获 + SIM responder)
 *
 * 为什么要 v3：
 *   实机验证发现 com.oplus.virtualcomm 没有独立进程，OplusVirtualComm.apk 的 dex/vdex
 *   是被 com.android.phone(uid 1001) 进程动态加载的（/proc/<pid>/maps 里能看到
 *   OplusVirtualComm.vdex）。所以：
 *     - LSPosed 作用域只需要勾 com.android.phone（system 不用勾）
 *     - v2 用 lp.classLoader 找类全部 "class NOT found"
 *   v3 改为 hook ClassLoader.loadClass，看到 "com.oplus.virtualcomm." 前缀就用那个
 *   ClassLoader 去装 sniffer + responder。
 *
 * 签名来源：设备上 dexdump 反汇编 OplusVirtualComm.apk/classes.dex 实测
 *   DmtpRILMsgId: 3000 ICCIO_REQ / 3001 RSP / 3002 SIM_STATUS_REQ / 3003 RSP
 *                 3004 IMSI_REQ / 3005 RSP
 *   DmtpMessageWrap          字段 msgId:int  data:byte[]
 *   DmtpProviderClient       onMessage(int, wrap)V  onReceive(wrap)V  sendResponse(wrap, byte[])I
 *   OplusTelephonyDmtpClient extends DmtpProviderClient
 *                           字段 mContext:Context  mHalSwitcher:IOplusHalSwitcher
 *   VirtualTelephony$IccCardStatusResponse / $V1_2_CardStatus / $V1_0_CardStatus / $AppStatus
 *   枚举：CardState CARD_PRESENT / AppType APPTYPE_USIM / AppState APPSTATE_READY
 *         PersoSubstate PERSO_READY / PlatformType QCOM
 *
 * 开关：/data/adb/vcommfix_respond_off 存在 -> 只抓包不回包
 */
public class VcommHook implements IXposedHookLoadPackage {

    private static final String TAG = "VCommFix";

    private static final String PKG_PHONE = "com.android.phone";
    private static final String PKG_VC = "com.oplus.virtualcomm";
    private static final String PKG_VC2 = "com.oplus.virtualcomm2";
    private static final String PKG_LINKER = "com.oplus.linker";

    private static final String CLS_VT = "com.oplus.virtualcomm.VirtualTelephony";
    private static final String CLS_PROVIDER = "com.oplus.dmtp.client.DmtpProviderClient";
    private static final String CLS_TEL_DMTP = "com.oplus.virtualcomm.OplusTelephonyDmtpClient";
    private static final String CLS_WRAP = "com.oplus.dmtp.client.DmtpMessageWrap";

    private static final int MSG_ICCID_IO_REQ = 3000;
    private static final int MSG_SIM_STATUS_REQ = 3002;
    private static final int MSG_IMSI_REQ = 3004;

    private static final String OFF_FLAG = "/data/adb/vcommfix_respond_off";

    private static final String[] WATCH_CLASSES = {
            "com.oplus.virtualcomm.OplusTelephonyDmtpClient",
            "com.oplus.virtualcomm.OplusVirtualCommunicator",
            "com.oplus.dmtp.client.DmtpProviderClient",
            "com.oplus.dmtp.client.DmtpChannelClient",
            "com.oplus.dmtp.client.DmtpClient",
            "com.oplus.dmtp.client.DmtpClientMaster",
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

    private static final HashSet<Integer> DONE_LOADERS = new HashSet<>();
    private static final HashSet<Integer> SEEN_WRAPS = new HashSet<>();
    private static final ThreadLocal<Boolean> IN_WATCH = new ThreadLocal<>();
    private static volatile boolean WATCH_INSTALLED = false;

    // =====================================================================

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lp) throws Throwable {
        String p = lp.packageName;
        boolean interesting = PKG_PHONE.equals(p) || PKG_VC.equals(p)
                || PKG_VC2.equals(p) || PKG_LINKER.equals(p);
        if (!interesting) return;
        if (PKG_LINKER.equals(p)) {
            // 设备互联只是顺带看一眼，不装任何 hook
            log("loaded pkg=" + p + "（不挂钩子）");
            return;
        }

        log("==== loaded pkg=" + p + " process=" + lp.processName
                + " respond=" + respondEnabled() + " ====");

        // 1) 直接在当前 ClassLoader 里试（有些版本 / 有些进程能直接找到）
        installFromLoader(lp.classLoader, "direct");

        // 2) 关键：动态加载时抓住那个 ClassLoader
        installClassWatch();
    }

    // -------------------------------------------------- ClassLoader 捕获器

    private void installClassWatch() {
        if (WATCH_INSTALLED) return;
        WATCH_INSTALLED = true;
        try {
            XposedBridge.hookAllMethods(ClassLoader.class, "loadClass", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    try {
                        if (param.getThrowable() != null) return;
                        if (Boolean.TRUE.equals(IN_WATCH.get())) return;
                        Object a0 = param.args[0];
                        if (!(a0 instanceof String)) return;
                        String name = (String) a0;
                        if (!name.startsWith("com.oplus.virtualcomm.")
                                && !name.startsWith("com.oplus.dmtp.")) return;
                        ClassLoader cl = (ClassLoader) param.thisObject;
                        IN_WATCH.set(Boolean.TRUE);
                        try {
                            installFromLoader(cl, "loadClass:" + name);
                        } finally {
                            IN_WATCH.set(Boolean.FALSE);
                        }
                    } catch (Throwable ignored) {
                    }
                }
            });
            log("classwatch: hooked ClassLoader.loadClass");
        } catch (Throwable t) {
            log("classwatch install FAIL: " + t);
        }
    }

    private void installFromLoader(ClassLoader cl, String how) {
        if (cl == null) return;
        int id = System.identityHashCode(cl);
        synchronized (DONE_LOADERS) {
            if (DONE_LOADERS.contains(id)) return;
        }

        Class<?> tel = XposedHelpers.findClassIfExists(CLS_TEL_DMTP, cl);
        if (tel == null) return;

        synchronized (DONE_LOADERS) {
            if (!DONE_LOADERS.add(id)) return;
        }
        log("loader HIT (" + how + "): " + cl + " -> " + tel.getName());
        sniffer(cl);
        responder(cl);
    }

    // ---------------------------------------------------------------- 抓包

    private void sniffer(ClassLoader cl) {
        for (String cn : WATCH_CLASSES) {
            try {
                Class<?> clazz = XposedHelpers.findClassIfExists(cn, cl);
                if (clazz == null) {
                    log("sniff: class NOT found: " + cn);
                    continue;
                }
                log("sniff: hooked " + cn);
                hookClass(clazz);
            } catch (Throwable t) {
                log("sniff fail " + cn + " : " + t);
            }
        }
    }

    private void hookClass(Class<?> clazz) {
        for (Method m : clazz.getDeclaredMethods()) {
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

    private void responder(ClassLoader cl) {
        try {
            Class<?> telCls = XposedHelpers.findClassIfExists(CLS_TEL_DMTP, cl);
            Class<?> provCls = XposedHelpers.findClassIfExists(CLS_PROVIDER, cl);
            Class<?> wrapCls = XposedHelpers.findClassIfExists(CLS_WRAP, cl);
            if (telCls == null || provCls == null || wrapCls == null) {
                log("responder: 类不全 tel=" + (telCls != null) + " prov=" + (provCls != null)
                        + " wrap=" + (wrapCls != null));
                return;
            }

            final ClassLoader loader = cl;

            // 入口1：OplusTelephonyDmtpClient#onReceive(DmtpMessageWrap)
            boolean hooked1 = false;
            for (Method m : telCls.getDeclaredMethods()) {
                if (m.getName().equals("onReceive") && m.getParameterTypes().length == 1) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                onInbound(param, loader, null);
                            } catch (Throwable t) {
                                log("responder1 error: " + t);
                            }
                        }
                    });
                    hooked1 = true;
                    break;
                }
            }

            // 入口2：DmtpProviderClient#onMessage(int, DmtpMessageWrap)
            boolean hooked2 = false;
            for (Method m : provCls.getDeclaredMethods()) {
                if (m.getName().equals("onMessage") && m.getParameterTypes().length == 2) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                if (param.args.length < 2) return;
                                onInbound(param, loader, param.args[1]);
                            } catch (Throwable t) {
                                log("responder2 error: " + t);
                            }
                        }
                    });
                    hooked2 = true;
                    break;
                }
            }

            log("responder: installed onReceive=" + hooked1 + " onMessage=" + hooked2
                    + " providerClass=" + provCls.getName());
        } catch (Throwable t) {
            log("responder install fail: " + t);
        }
    }

    /**
     * @param param       被 hook 的方法参数
     * @param wrapOverride 若入口是 onMessage(int, wrap)，wrap 在 args[1]
     */
    private void onInbound(XC_MethodHook.MethodHookParam param, ClassLoader cl, Object wrapOverride) {
        Object wrap = wrapOverride != null ? wrapOverride
                : (param.args != null && param.args.length > 0 ? param.args[0] : null);
        if (wrap == null) return;

        int msgId;
        byte[] data;
        try {
            msgId = XposedHelpers.getIntField(wrap, "msgId");
            data = (byte[]) XposedHelpers.getObjectField(wrap, "data");
        } catch (Throwable t) {
            return;
        }

        int wh = System.identityHashCode(wrap);
        synchronized (SEEN_WRAPS) {
            if (SEEN_WRAPS.contains(wh)) return;   // 两个入口都会看到同一条，去重
            if (SEEN_WRAPS.size() > 512) SEEN_WRAPS.clear();
            SEEN_WRAPS.add(wh);
        }

        log("[rx] msgId=" + msgId + " len=" + (data == null ? 0 : data.length)
                + " hex=" + hex(data, 40));

        if (!respondEnabled()) return;
        if (msgId != MSG_SIM_STATUS_REQ) {
            if (msgId == MSG_ICCID_IO_REQ) log("[rx] 3000 ICCID IO 请求（暂不代答）");
            if (msgId == MSG_IMSI_REQ) log("[rx] 3004 IMSI 请求（暂不代答）");
            return;
        }

        Context ctx = safeContext(param.thisObject);
        byte[] payload = buildSimStatusResponse(cl, ctx);
        if (payload == null) {
            log("[respond] 3003 build FAILED，保持原行为");
            return;
        }

        // 回包：优先在调用方对象上调 sendResponse(wrap, byte[])
        Object target = param.thisObject;
        try {
            XposedHelpers.callMethod(target, "sendResponse", wrap, payload);
            log("[respond] 3003 ok via " + target.getClass().getSimpleName()
                    + "#sendResponse len=" + payload.length);
            param.setResult(null);
        } catch (Throwable t) {
            log("[respond] sendResponse FAIL: " + t);
        }
    }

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

            Object ab = XposedHelpers.callStaticMethod(cApp, "newBuilder");
            Object usim = enumOf(cAppType, "APPTYPE_USIM");
            Object ready = enumOf(cAppState, "APPSTATE_READY");
            Object persoReady = enumOf(cPerso, "PERSO_READY");
            if (usim != null) XposedHelpers.callMethod(ab, "setAppType", usim);
            if (ready != null) XposedHelpers.callMethod(ab, "setAppState", ready);
            if (persoReady != null) XposedHelpers.callMethod(ab, "setPersoSubstate", persoReady);
            XposedHelpers.callMethod(ab, "setPin1Replaced", 0);
            Object app = XposedHelpers.callMethod(ab, "build");

            Object b0 = XposedHelpers.callStaticMethod(cV10, "newBuilder");
            Object present = enumOf(cCardState, "CARD_PRESENT");
            if (present != null) XposedHelpers.callMethod(b0, "setCardState", present);
            XposedHelpers.callMethod(b0, "setGsmUmtsSubscriptionAppIndex", 0);
            XposedHelpers.callMethod(b0, "setCdmaSubscriptionAppIndex", -1);
            XposedHelpers.callMethod(b0, "setImsSubscriptionAppIndex", -1);
            XposedHelpers.callMethod(b0, "addApplications", app);
            Object base = XposedHelpers.callMethod(b0, "build");

            Object b12 = XposedHelpers.callStaticMethod(cV12, "newBuilder");
            XposedHelpers.callMethod(b12, "setBase", base);
            XposedHelpers.callMethod(b12, "setPhysicalSlotId", 0);
            String iccid = readIccid(ctx);
            if (iccid != null && iccid.length() > 0) {
                XposedHelpers.callMethod(b12, "setIccid", iccid);
            }
            Object v12 = XposedHelpers.callMethod(b12, "build");

            Object rb = XposedHelpers.callStaticMethod(cResp, "newBuilder");
            XposedHelpers.callMethod(rb, "setCardStatus", v12);
            XposedHelpers.callMethod(rb, "setSerial", SERIAL.incrementAndGet());
            Object plat = enumOf(cPlatform, "QCOM");
            if (plat != null) XposedHelpers.callMethod(rb, "setPlatform", plat);
            Object resp = XposedHelpers.callMethod(rb, "build");

            byte[] out = (byte[]) XposedHelpers.callMethod(resp, "toByteArray");
            log("buildSimStatusResponse ok: iccid=" + mask(iccid) + " len=" + (out == null ? -1 : out.length));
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
        log("enum " + c.getSimpleName() + "." + name + " 不存在，用默认 " + ((Enum<?>) cs[0]).name());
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
                log("getSimSerialNumber() 为空（可能缺 READ_PHONE_STATE）");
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
        if (o.getClass().getName().endsWith("DmtpMessageWrap")) {
            try {
                byte[] d = (byte[]) XposedHelpers.getObjectField(o, "data");
                return "wrap{msgId=" + XposedHelpers.getIntField(o, "msgId")
                        + ",len=" + (d == null ? 0 : d.length) + "}";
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