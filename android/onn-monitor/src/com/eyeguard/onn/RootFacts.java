package com.eyeguard.onn;

import android.content.Context;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONObject;

/** 0.5.0, docs/ONN-PHASE-C-ROOT-FACTS.md: reads the ONE small file the root-side Magisk module `onn_report` writes into this app's own
 *  folder (module ids with short hashes, root grants as uid:policy, one decoder property) and hands the checked values to TamperFacts.
 *  This app never runs su and never writes. A missing, oversized or malformed file throws, which TamperFacts reports as "unreadable". */
final class RootFacts {
    private RootFacts() {}

    static final String FILE = "root_facts.json";
    private static final int MAX_BYTES = 16384;
    private static final int MAX_ITEMS = 200;
    private static final Pattern MODULE = Pattern.compile("^[A-Za-z0-9._-]{1,64}:[0-9a-f]{16}(:disabled|:remove|:disabled:remove)?$");
    private static final Pattern GRANT = Pattern.compile("^[0-9]{1,10}:[0-9]{1,2}$");
    private static final Pattern VALUE = Pattern.compile("^[A-Za-z0-9._-]{0,32}$");

    /** Parsed, validated report; fields as the server stores them. */
    static final class Report {
        JSONArray modules; JSONArray su; String vdec; long ageS;
    }

    static Report read(Context c, long nowEpochS) throws Exception {
        return parse(readBytes(new File(c.getExternalFilesDir(null), FILE)), nowEpochS);
    }

    static Report parse(byte[] raw, long nowEpochS) throws Exception {
        JSONObject j = new JSONObject(new String(raw, "UTF-8"));
        if (j.optInt("v", 0) != 1) throw new IllegalStateException("version");
        Report r = new Report();
        r.modules = strings(j.getJSONArray("modules"), MODULE);
        r.su = strings(j.getJSONArray("su"), GRANT);
        r.vdec = j.getString("vdec_margin");
        if (!VALUE.matcher(r.vdec).matches()) throw new IllegalStateException("value");
        long gen = j.getLong("generated_at");
        r.ageS = Math.max(0, nowEpochS - gen);
        if (gen - nowEpochS > 3600) throw new IllegalStateException("clock");   // dated in the future: not a fresh report
        return r;
    }

    private static JSONArray strings(JSONArray in, Pattern p) throws Exception {
        if (in.length() > MAX_ITEMS) throw new IllegalStateException("too many");
        java.util.ArrayList<String> l = new java.util.ArrayList<>();
        for (int i = 0; i < in.length(); i++) {
            Object o = in.get(i);
            if (!(o instanceof String) || !p.matcher((String) o).matches()) throw new IllegalStateException("item");
            l.add((String) o);
        }
        java.util.Collections.sort(l);
        return new JSONArray(l);
    }

    private static byte[] readBytes(File f) throws Exception {
        if (f.length() > MAX_BYTES) throw new IllegalStateException("size");
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        try (InputStream in = new FileInputStream(f)) {
            byte[] buf = new byte[2048];
            int n;
            while ((n = in.read(buf)) > 0) { bo.write(buf, 0, n); if (bo.size() > MAX_BYTES) throw new IllegalStateException("size"); }
        }
        return bo.toByteArray();
    }
}
