package com.eyeguard.onn;

import android.content.Context;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import org.json.JSONObject;

/** Sends TamperFacts to eg_onn_state after each heartbeat. Separate from the heartbeat, so a fault here cannot silence it.
 *  Each report carries a sequence number and the reply code the server gave last time: a replayed report, or a second sender using
 *  the same token, breaks that chain. Memory only. */
final class TamperReport {
    private TamperReport() {}

    static final String PATH = "/rest/v1/rpc/eg_onn_state";
    private static int seq;                  // tamper thread only
    private static String nonce = "";        // tamper thread only

    static void send(Context c, Config cfg) {
        HttpURLConnection h = null;
        try {
            JSONObject info = TamperFacts.collect(c);
            info.put("seq", ++seq);
            info.put("nonce", nonce);
            JSONObject body = new JSONObject();
            body.put("p_token", cfg.token);
            body.put("p_info", info);
            h = (HttpURLConnection) new URL("https", Config.HOST, PATH).openConnection();
            h.setInstanceFollowRedirects(false);
            h.setConnectTimeout(10000);
            h.setReadTimeout(10000);
            h.setRequestMethod("POST");
            h.setRequestProperty("Content-Type", "application/json");
            h.setRequestProperty("apikey", cfg.anonKey);
            h.setRequestProperty("Authorization", "Bearer " + cfg.anonKey);
            h.setDoOutput(true);
            try (OutputStream out = h.getOutputStream()) { out.write(body.toString().getBytes("UTF-8")); }
            if (h.getResponseCode() != 200) return;
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            try (InputStream in = h.getInputStream()) {
                byte[] buf = new byte[512];
                int n;
                while ((n = in.read(buf)) > 0 && bo.size() < 4096) bo.write(buf, 0, n);
            }
            String next = new JSONObject(bo.toString("UTF-8")).optString("nonce", "");
            if (!next.isEmpty() && next.length() <= 64) nonce = next;
        } catch (Throwable ignored) {
        } finally {
            if (h != null) h.disconnect();
        }
    }
}
