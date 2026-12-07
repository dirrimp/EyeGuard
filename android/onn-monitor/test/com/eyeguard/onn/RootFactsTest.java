package com.eyeguard.onn;

import java.nio.charset.StandardCharsets;

/** Plain-JVM test for RootFacts.parse (NOT part of the APK; needs org.json on the classpath and test/android/content/Context.java):
 *    javac --release 11 -cp json.jar -d /tmp/c android/onn-monitor/test/android/content/Context.java android/onn-monitor/src/com/eyeguard/onn/RootFacts.java android/onn-monitor/test/com/eyeguard/onn/RootFactsTest.java
 *    java -cp /tmp/c:json.jar com.eyeguard.onn.RootFactsTest
 *  Synthetic strings only. */
public class RootFactsTest {
    static int fails = 0;
    static void check(String name, boolean ok) { System.out.println("  [" + (ok ? "ok  " : "FAIL") + "] " + name); if (!ok) fails++; }
    static final long NOW = 1_800_000_000L;
    static final String H = "0123456789abcdef";

    static String doc(String modules, String su, String vdec, long gen) {
        return "{\"v\":1,\"generated_at\":" + gen + ",\"modules\":[" + modules + "],\"su\":[" + su + "],\"vdec_margin\":\"" + vdec + "\"}";
    }
    static RootFacts.Report ok(String s) throws Exception { return RootFacts.parse(s.getBytes(StandardCharsets.UTF_8), NOW); }
    static boolean refuses(String s) { try { ok(s); return false; } catch (Throwable t) { return true; } }

    public static void main(String[] a) throws Exception {
        System.out.println("RootFacts.parse");
        RootFacts.Report r = ok(doc("\"onn_usb_host:" + H + "\",\"onn_sf_offset:" + H + ":disabled\"", "\"2000:2\"", "20", NOW - 120));
        check("a good report parses, modules sorted", r.modules.length() == 2 && r.modules.getString(0).startsWith("onn_sf_offset") && r.su.getString(0).equals("2000:2") && r.vdec.equals("20"));
        check("age is now minus generated_at", r.ageS == 120);
        check("an empty vdec value is allowed (property unreadable on the box)", ok(doc("", "", "", NOW)).vdec.isEmpty());
        check("dated slightly ahead gives age 0", ok(doc("", "", "20", NOW + 30)).ageS == 0);
        check("dated more than an hour ahead is refused", refuses(doc("", "", "20", NOW + 7200)));
        check("an old report parses and reports its age (the server decides stale)", ok(doc("", "", "20", NOW - 5000)).ageS == 5000);
        check("wrong version refused", refuses(doc("", "", "20", NOW).replace("\"v\":1", "\"v\":2")));
        check("module without hash refused", refuses(doc("\"onn_usb_host\"", "", "20", NOW)));
        check("module with a short hash refused", refuses(doc("\"onn_usb_host:abc\"", "", "20", NOW)));
        check("module id with a space or quote-breaking char refused", refuses(doc("\"bad id:" + H + "\"", "", "20", NOW)) && refuses(doc("\"a;b:" + H + "\"", "", "20", NOW)));
        check("unknown flag refused", refuses(doc("\"m:" + H + ":evil\"", "", "20", NOW)));
        check("grant not uid:policy refused", refuses(doc("", "\"abc\"", "20", NOW)) && refuses(doc("", "\"2000:2:3\"", "20", NOW)));
        check("vdec with spaces or too long refused", refuses(doc("", "", "20 21", NOW)) && refuses(doc("", "", "x".repeat(33), NOW)));
        check("a non-string item refused", refuses("{\"v\":1,\"generated_at\":" + NOW + ",\"modules\":[1],\"su\":[],\"vdec_margin\":\"20\"}"));
        StringBuilder many = new StringBuilder();
        for (int i = 0; i < 201; i++) many.append(i == 0 ? "" : ",").append("\"m").append(i).append(":").append(H).append("\"");
        check("more than 200 modules refused", refuses(doc(many.toString(), "", "20", NOW)));
        check("not JSON refused", refuses("garbage") && refuses(""));
        check("missing field refused", refuses("{\"v\":1,\"generated_at\":" + NOW + ",\"modules\":[],\"su\":[]}"));
        System.out.println(fails == 0 ? "all passed" : "FAILED " + fails);
        System.exit(fails == 0 ? 0 : 1);
    }
}
