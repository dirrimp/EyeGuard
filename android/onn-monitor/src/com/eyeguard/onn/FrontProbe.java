package com.eyeguard.onn;

import android.app.usage.UsageEvents;
import android.app.usage.UsageStatsManager;
import android.content.Context;

/** Asks Android which app is on screen ("usage access", switched on only by the ADB install step). Reads activity events from the last day
 *  in memory and keeps only the answer; the caller compares it with YouTube TV and drops it. Nothing about other apps is stored, sent or
 *  logged. Without usage access Android returns no events, the answer is empty and nothing is excused. Blocking: io thread only. */
final class FrontProbe {
    private FrontProbe() {}

    /** A video left playing longer than this with no app change stops being excused (the safe direction). */
    static final long LOOKBACK_MS = 24L * 3_600_000L;

    static String frontPackage(Context c) {
        try {
            UsageStatsManager m = (UsageStatsManager) c.getSystemService(Context.USAGE_STATS_SERVICE);
            if (m == null) return "";
            long now = System.currentTimeMillis();
            UsageEvents events = m.queryEvents(now - LOOKBACK_MS, now + 1000);
            if (events == null) return "";
            FrontTracker t = new FrontTracker();
            UsageEvents.Event e = new UsageEvents.Event();
            while (events.getNextEvent(e)) {
                int type = e.getEventType();
                if (type == UsageEvents.Event.ACTIVITY_RESUMED) t.resumed(e.getPackageName(), e.getClassName());
                else if (type == UsageEvents.Event.ACTIVITY_PAUSED) t.paused(e.getPackageName(), e.getClassName());
                else if (type == UsageEvents.Event.DEVICE_SHUTDOWN || type == UsageEvents.Event.DEVICE_STARTUP) t.clear();
            }
            return t.front();
        } catch (Throwable t) {
            return "";
        }
    }
}
