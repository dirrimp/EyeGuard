package com.eyeguard.onn;

/** Which app is on screen, worked out from Android's own record of activities coming to the front and leaving it, fed oldest first.
 *  Pure JDK. Starts empty, and empty excuses nothing. Holds one package and class name in memory; nothing is stored or sent. */
final class FrontTracker {
    private String pkg = "", cls = "";

    void resumed(String p, String c) { if (p != null) { pkg = p; cls = String.valueOf(c); } }

    /** An activity paused. Only the one currently in front empties it: a late pause of an older one changes nothing. */
    void paused(String p, String c) { if (pkg.equals(p) && cls.equals(String.valueOf(c))) clear(); }

    /** The box shut down or started: nothing from before still counts. */
    void clear() { pkg = ""; cls = ""; }

    String front() { return pkg; }
}
