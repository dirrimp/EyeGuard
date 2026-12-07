package com.eyeguard.onn;

import android.app.AppOpsManager;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Process;
import android.os.SystemClock;
import android.provider.Settings;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.json.JSONArray;
import org.json.JSONObject;

/** 0.4.0, docs/ONN-ROOTED-TAMPER-EVIDENCE.md phase A: facts about the box and about this app, READ ONLY, so that a change leaves a
 *  trail. On a rooted box all of it can be faked: this catches careless or partial tampering, it proves nothing. A value that cannot be
 *  read is sent as UNREADABLE, never left out. Only names, states and hashes: no screen content, and never the config file's contents.
 *  Server: supabase/onn_tamper_state.sql. */
final class TamperFacts {
    private TamperFacts() {}

    static final String UNREADABLE = "unreadable";
    static final String MAGISK = "com.topjohnwu.magisk";
    private static final String[] SU_DIRS = {"/system/bin", "/system/xbin", "/sbin", "/vendor/bin", "/product/bin", "/debug_ramdisk"};

    static JSONObject collect(Context c) {
        JSONObject o = new JSONObject();
        put(o, "boot_count", () -> Settings.Global.getInt(c.getContentResolver(), Settings.Global.BOOT_COUNT));
        put(o, "uptime_s", () -> SystemClock.elapsedRealtime() / 1000);
        put(o, "vbstate", () -> prop("ro.boot.verifiedbootstate"));
        put(o, "flash_locked", () -> prop("ro.boot.flash.locked"));
        put(o, "sf_offset", () -> prop("debug.sf.early_gl_phase_offset_ns"));
        put(o, "magisk", () -> magisk(c));
        put(o, "su", () -> su());
        put(o, "apk_sha256", () -> sha256(new File(c.getApplicationInfo().sourceDir)));
        put(o, "config_sha256", () -> sha256(new File(c.getExternalFilesDir(null), Config.FILE)));
        put(o, "adb_enabled", () -> Settings.Global.getInt(c.getContentResolver(), Settings.Global.ADB_ENABLED, 0) != 0);
        put(o, "dev_options", () -> Settings.Global.getInt(c.getContentResolver(), Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) != 0);
        put(o, "private_dns", () -> String.valueOf(Settings.Global.getString(c.getContentResolver(), "private_dns_mode")));
        put(o, "vpn", () -> vpn(c));
        put(o, "a11y", () -> String.valueOf(Settings.Secure.getString(c.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)));
        put(o, "listener_ok", () -> MediaListener.granted(c));
        put(o, "usage_ok", () -> usageOk(c));
        put(o, "packages", () -> packages(c));
        // 0.5.0: the root-side module's report (never read as root by this app). One read, shared by the four keys below.
        RootFacts.Report rf = null;
        try { rf = RootFacts.read(c, System.currentTimeMillis() / 1000); } catch (Throwable ignored) { }
        final RootFacts.Report rr = rf;
        put(o, "root_modules", () -> rr.modules);
        put(o, "root_su", () -> rr.su);
        put(o, "root_vdec", () -> rr.vdec);
        put(o, "root_age_s", () -> rr.ageS);
        return o;
    }

    private interface Read { Object get() throws Exception; }

    private static void put(JSONObject o, String key, Read r) {
        try {
            try { o.put(key, r.get()); }
            catch (Throwable t) { o.put(key, UNREADABLE); }
        } catch (Exception ignored) { }
    }

    /** The one command this app runs: Android's own property reader, with a name fixed above. */
    private static String prop(String name) throws Exception {
        java.lang.Process p = new ProcessBuilder("/system/bin/getprop", name).start();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), "UTF-8"))) {
            String line = r.readLine();
            if (!p.waitFor(5, TimeUnit.SECONDS) || p.exitValue() != 0) throw new IllegalStateException("getprop");
            return line == null ? "" : line.trim();
        } finally {
            p.destroy();
        }
    }

    private static String magisk(Context c) {
        try { return String.valueOf(c.getPackageManager().getPackageInfo(MAGISK, 0).versionName); }
        catch (PackageManager.NameNotFoundException e) { return "absent"; }
    }

    private static String su() {
        for (String d : SU_DIRS) if (new File(d, "su").exists()) return "present";
        return "absent";
    }

    private static String sha256(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] buf = new byte[65536];
        try (InputStream in = new FileInputStream(f)) {
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
        }
        StringBuilder sb = new StringBuilder();
        for (byte b : md.digest()) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    private static boolean vpn(Context c) {
        ConnectivityManager cm = (ConnectivityManager) c.getSystemService(Context.CONNECTIVITY_SERVICE);
        for (Network n : cm.getAllNetworks()) {
            NetworkCapabilities nc = cm.getNetworkCapabilities(n);
            if (nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return true;
        }
        return false;
    }

    private static boolean usageOk(Context c) {
        AppOpsManager a = (AppOpsManager) c.getSystemService(Context.APP_OPS_SERVICE);
        return a.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), c.getPackageName()) == AppOpsManager.MODE_ALLOWED;
    }

    /** Names of the installed, ENABLED packages of this user, sorted. */
    private static JSONArray packages(Context c) {
        List<String> names = new ArrayList<>();
        for (ApplicationInfo a : c.getPackageManager().getInstalledApplications(0)) if (a.enabled) names.add(a.packageName);
        if (names.isEmpty()) throw new IllegalStateException("no packages");
        Collections.sort(names);
        return new JSONArray(names);
    }
}
