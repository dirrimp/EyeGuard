/* vdingrab: THROWAWAY test. Can the Onn's video loopback (vdin1 -> /dev/video12) see hardware-decoded video?
 * Prints NUMBERS ONLY. A frame is read from the driver's buffer, counted, and left there: this program never
 * writes a file, opens a socket or prints pixel data. It changes no setting and installs nothing. Needs root.
 * Capture sequence as in github.com/DenSwitch/aml-hyperion-vpu-grabber (MIT), rewritten; none of its binaries are used.
 *
 *   vdingrab selftest                 no device needed
 *   vdingrab info                     read-only: driver name and video frame map
 *   vdingrab snap   COUNT SECONDS     open, one frame, close, wait (how the monitor would use it)
 *   vdingrab stream COUNT SECONDS     keep open, report one frame every SECONDS
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/videodev2.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#ifndef DEV                    /* overridable only to test against a fake driver */
#define DEV "/dev/video12"
#define SYSNAME "/sys/class/video4linux/video12/name"
#endif
#define PORT_VIDEO_AND_OSD 0x11000001u
#define W 320
#define H 180
#define NBUF 3
#define BLACK_MAX_LUMA 16      /* same threshold as the monitor's FrameStats */
#define MAX_RUN_S 600

static volatile sig_atomic_t stop;
static void on_signal(int s) { (void)s; stop = 1; }

struct stats { double lit_pct, mean; uint64_t hash; };

/* RGB24: 3 bytes per pixel. NV21: the first w*h bytes are luma. stride = bytes per row. */
static int analyse(const uint8_t *p, size_t len, int w, int h, int stride, int rgb, struct stats *s) {
    if (w <= 0 || h <= 0 || stride < w * (rgb ? 3 : 1) || (size_t)stride * (size_t)h > len) return -1;
    uint64_t hash = 1469598103934665603ull, sum = 0, lit = 0;
    for (int y = 0; y < h; y++) {
        const uint8_t *r = p + (size_t)y * (size_t)stride;
        for (int x = 0; x < w; x++) {
            unsigned l = rgb ? (299u * r[3 * x] + 587u * r[3 * x + 1] + 114u * r[3 * x + 2]) / 1000u : r[x];
            sum += l;
            if (l > BLACK_MAX_LUMA) lit++;
            hash = (hash ^ (l >> 2)) * 1099511628211ull;
        }
    }
    double n = (double)w * h;
    s->lit_pct = 100.0 * (double)lit / n; s->mean = (double)sum / n; s->hash = hash;
    return 0;
}

struct cap { int fd, w, h, stride, rgb, on, n; void *map[NBUF]; size_t len[NBUF]; };

static int xioctl(int fd, unsigned long req, void *arg) {
    int r;
    do r = ioctl(fd, req, arg); while (r < 0 && errno == EINTR && !stop);
    return r;
}

static void cap_close(struct cap *c) {
    enum v4l2_buf_type t = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    if (c->fd < 0) return;
    if (c->on) ioctl(c->fd, VIDIOC_STREAMOFF, &t);
    for (int i = 0; i < c->n; i++) if (c->map[i] && c->map[i] != MAP_FAILED) munmap(c->map[i], c->len[i]);
    close(c->fd);
    c->fd = -1;
}

#define FAIL(what) do { printf("FAILED at %s: errno=%d (%s)\n", what, errno, strerror(errno)); cap_close(c); return -1; } while (0)

static int cap_open(struct cap *c) {
    memset(c, 0, sizeof *c);
    c->fd = open(DEV, O_RDWR | O_NONBLOCK);
    if (c->fd < 0) FAIL("open");
    unsigned int port = PORT_VIDEO_AND_OSD;
    if (xioctl(c->fd, VIDIOC_S_INPUT, &port) < 0) FAIL("S_INPUT");

    struct v4l2_format f;
    const uint32_t want[2] = { V4L2_PIX_FMT_RGB24, V4L2_PIX_FMT_NV21 };
    int ok = 0;
    for (int i = 0; i < 2 && !ok; i++) {
        memset(&f, 0, sizeof f);
        f.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        f.fmt.pix.width = W; f.fmt.pix.height = H;
        f.fmt.pix.pixelformat = want[i]; f.fmt.pix.field = V4L2_FIELD_ANY;
        ok = xioctl(c->fd, VIDIOC_S_FMT, &f) == 0;
    }
    if (!ok) FAIL("S_FMT");
    if (xioctl(c->fd, VIDIOC_G_FMT, &f) < 0) FAIL("G_FMT");
    if (f.fmt.pix.pixelformat != V4L2_PIX_FMT_RGB24 && f.fmt.pix.pixelformat != V4L2_PIX_FMT_NV21) { errno = EINVAL; FAIL("format"); }
    c->rgb = f.fmt.pix.pixelformat == V4L2_PIX_FMT_RGB24;
    c->w = (int)f.fmt.pix.width; c->h = (int)f.fmt.pix.height;
    c->stride = (int)f.fmt.pix.bytesperline;
    if (c->stride < c->w * (c->rgb ? 3 : 1)) c->stride = c->w * (c->rgb ? 3 : 1);

    struct v4l2_streamparm sp;                         /* ask for a low rate; the driver may ignore it */
    memset(&sp, 0, sizeof sp);
    sp.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    sp.parm.capture.timeperframe.numerator = 1; sp.parm.capture.timeperframe.denominator = 5;
    xioctl(c->fd, VIDIOC_S_PARM, &sp);

    struct v4l2_requestbuffers rq;
    memset(&rq, 0, sizeof rq);
    rq.count = NBUF; rq.type = V4L2_BUF_TYPE_VIDEO_CAPTURE; rq.memory = V4L2_MEMORY_MMAP;
    if (xioctl(c->fd, VIDIOC_REQBUFS, &rq) < 0 || rq.count == 0) FAIL("REQBUFS");
    c->n = rq.count < NBUF ? (int)rq.count : NBUF;
    for (int i = 0; i < c->n; i++) {
        struct v4l2_buffer b;
        memset(&b, 0, sizeof b);
        b.type = V4L2_BUF_TYPE_VIDEO_CAPTURE; b.memory = V4L2_MEMORY_MMAP; b.index = (unsigned)i;
        if (xioctl(c->fd, VIDIOC_QUERYBUF, &b) < 0) FAIL("QUERYBUF");
        c->len[i] = b.length;
        c->map[i] = mmap(NULL, b.length, PROT_READ | PROT_WRITE, MAP_SHARED, c->fd, b.m.offset); /* the vendor driver rejects read-only (EINVAL) */
        if (c->map[i] == MAP_FAILED) FAIL("mmap");
        if (xioctl(c->fd, VIDIOC_QBUF, &b) < 0) FAIL("QBUF");
    }
    enum v4l2_buf_type t = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    if (xioctl(c->fd, VIDIOC_STREAMON, &t) < 0) FAIL("STREAMON");
    c->on = 1;
    return 0;
}

static double now_s(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

/* Next frame within wait_ms: 1 = analysed into s, 0 = none, -1 = error. s may be NULL (just hand the buffer back). */
static int cap_frame(struct cap *c, int wait_ms, struct stats *s) {
    struct pollfd p = { .fd = c->fd, .events = POLLIN };
    int r = poll(&p, 1, wait_ms);
    if (r <= 0) return (r < 0 && errno != EINTR) ? -1 : 0;
    struct v4l2_buffer b;
    memset(&b, 0, sizeof b);
    b.type = V4L2_BUF_TYPE_VIDEO_CAPTURE; b.memory = V4L2_MEMORY_MMAP;
    if (xioctl(c->fd, VIDIOC_DQBUF, &b) < 0) return errno == EAGAIN ? 0 : -1;
    int rc = 1;
    if (b.index >= (unsigned)c->n) return -1;
    if (s && analyse(c->map[b.index], c->len[b.index], c->w, c->h, c->stride, c->rgb, s) < 0) rc = -1;
    if (xioctl(c->fd, VIDIOC_QBUF, &b) < 0) return -1;
    return rc;
}

static void report(int i, const struct cap *c, const struct stats *s, uint64_t *prev, double took) {
    printf("frame %d: %dx%d %s lit=%.1f%% mean=%.1f changed=%s took=%.2fs\n", i, c->w, c->h, c->rgb ? "rgb" : "nv21",
           s->lit_pct, s->mean, *prev == 0 ? "first" : (*prev != s->hash ? "yes" : "no"), took);
    *prev = s->hash;
    fflush(stdout);
}

static void nap(double seconds) {
    for (double end = now_s() + seconds; !stop && now_s() < end;) usleep(100000);
}

static int run_snap(int count, int every) {
    uint64_t prev = 0;
    int got = 0;
    for (int i = 1; i <= count && !stop; i++) {
        struct cap c;
        struct stats s;
        double t0 = now_s();
        alarm(15);                                     /* a hung driver call ends the program */
        if (cap_open(&c) < 0) return 1;
        int seen = 0;
        while (!stop && seen < 3 && now_s() - t0 < 3.0) { /* the third frame: the first ones can be warm-up */
            int r = cap_frame(&c, 500, &s);
            if (r < 0) { printf("frame %d: read error errno=%d\n", i, errno); break; }
            seen += r;
        }
        if (seen > 0) { report(i, &c, &s, &prev, now_s() - t0); got++; }
        else printf("frame %d: NO FRAME within 3s\n", i);
        fflush(stdout);
        cap_close(&c);
        alarm(0);
        if (i < count) nap(every);
    }
    printf("summary: %d of %d frames\n", got, count);
    return got ? 0 : 1;
}

static int run_stream(int count, int every) {
    struct cap c;
    struct stats s;
    uint64_t prev = 0;
    int got = 0, i = 1;
    alarm((unsigned)(count * every + 30));
    if (cap_open(&c) < 0) return 1;
    double t0 = now_s(), due = t0 + 1.0, last = t0;
    while (!stop && i <= count) {
        int want = now_s() >= due;
        int r = cap_frame(&c, 500, want ? &s : NULL);
        if (r < 0) { printf("read error errno=%d\n", errno); break; }
        if (r > 0) last = now_s();
        if (r > 0 && want) { report(i, &c, &s, &prev, now_s() - t0); got++; i++; due += every; }
        if (now_s() - last > 5.0) { printf("frame %d: STALLED, no frame for 5s\n", i); break; }
    }
    cap_close(&c);
    alarm(0);
    printf("summary: %d of %d frames\n", got, count);
    return got ? 0 : 1;
}

static void show(const char *path, const char *must1, const char *must2) {
    FILE *f = fopen(path, "r");
    if (!f) { printf("%s: errno=%d (%s)\n", path, errno, strerror(errno)); return; }
    char line[512];
    while (fgets(line, sizeof line, f))
        if (!must1 || strstr(line, must1) || strstr(line, must2)) printf("%s: %s", path, line);
    fclose(f);
}

static int driver_is_amlvideo(void) {
    char name[128] = "";
    FILE *f = fopen(SYSNAME, "r");
    if (f) { if (!fgets(name, sizeof name, f)) name[0] = 0; fclose(f); }
    name[strcspn(name, "\n")] = 0;
    printf("driver of " DEV ": '%s'\n", name);
    return strstr(name, "amlvideo") != NULL;
}

static int selftest(void) {
    static uint8_t buf[W * H * 3];
    struct stats a, b;
    int bad = 0;
    memset(buf, 0, sizeof buf);
    bad |= analyse(buf, sizeof buf, W, H, W * 3, 1, &a) != 0 || a.lit_pct != 0.0;
    memset(buf, 16, sizeof buf);                                    /* at the threshold: still black */
    bad |= analyse(buf, sizeof buf, W, H, W * 3, 1, &a) != 0 || a.lit_pct != 0.0;
    memset(buf, 200, sizeof buf);
    bad |= analyse(buf, sizeof buf, W, H, W * 3, 1, &b) != 0 || b.lit_pct != 100.0 || a.hash == b.hash;
    memset(buf, 0, sizeof buf); memset(buf, 200, W * H / 2);         /* NV21: top half of luma lit */
    bad |= analyse(buf, W * H * 3 / 2, W, H, W, 0, &a) != 0 || a.lit_pct != 50.0;
    bad |= analyse(buf, 100, W, H, W * 3, 1, &a) != -1;              /* short buffer refused */
    puts(bad ? "selftest FAILED" : "selftest ok");
    return bad;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "selftest")) return selftest();
    if (argc == 2 && !strcmp(argv[1], "info")) {
        driver_is_amlvideo();
        show("/sys/class/vfm/map", "vdin", "amlvideo2");
        return 0;
    }
    int snap = argc == 4 && !strcmp(argv[1], "snap"), stream = argc == 4 && !strcmp(argv[1], "stream");
    int count = (snap || stream) ? atoi(argv[2]) : 0, every = (snap || stream) ? atoi(argv[3]) : 0;
    if (count < 1 || every < 1 || count > MAX_RUN_S || every > MAX_RUN_S || (long)count * every > MAX_RUN_S) {
        fprintf(stderr, "usage: vdingrab selftest | info | snap COUNT SECONDS | stream COUNT SECONDS  (COUNT*SECONDS <= %d)\n", MAX_RUN_S);
        return 2;
    }
    if (!driver_is_amlvideo()) { puts("refusing: not the expected driver; nothing was opened"); return 1; }
    signal(SIGINT, on_signal); signal(SIGTERM, on_signal); signal(SIGHUP, on_signal); signal(SIGPIPE, on_signal);
    return snap ? run_snap(count, every) : run_stream(count, every);
}
