//go:build isolationsession

package session

/*
#cgo pkg-config: x11 xext xtst
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>
#include <X11/extensions/XShm.h>
#include <X11/extensions/XTest.h>

typedef struct {
	Display *dpy;
	XImage *img;
	XShmSegmentInfo shm;
	int w, h;
} capture;

static capture *cap_open(const char *name) {
	Display *dpy = XOpenDisplay(name);
	if (!dpy) return NULL;
	if (!XShmQueryExtension(dpy)) { XCloseDisplay(dpy); return NULL; }
	capture *c = calloc(1, sizeof(capture));
	int scr = DefaultScreen(dpy);
	c->dpy = dpy;
	c->w = DisplayWidth(dpy, scr);
	c->h = DisplayHeight(dpy, scr);
	c->img = XShmCreateImage(dpy, DefaultVisual(dpy, scr), DefaultDepth(dpy, scr), ZPixmap, NULL, &c->shm, c->w, c->h);
	if (!c->img || c->img->bits_per_pixel != 32) { XCloseDisplay(dpy); free(c); return NULL; }
	c->shm.shmid = shmget(IPC_PRIVATE, c->img->bytes_per_line * c->img->height, IPC_CREAT | 0600);
	if (c->shm.shmid < 0) { XDestroyImage(c->img); XCloseDisplay(dpy); free(c); return NULL; }
	c->shm.shmaddr = c->img->data = shmat(c->shm.shmid, NULL, 0);
	c->shm.readOnly = False;
	XShmAttach(dpy, &c->shm);
	XSync(dpy, False);
	shmctl(c->shm.shmid, IPC_RMID, NULL); // freed once both sides detach
	return c;
}

static void cap_close(capture *c) {
	XShmDetach(c->dpy, &c->shm);
	XDestroyImage(c->img);
	shmdt(c->shm.shmaddr);
	XCloseDisplay(c->dpy);
	free(c);
}

// cap_grab captures the screen into I420 planes y (w*h), u and v ((w/2)*(h/2)); w and h even.
static int cap_grab(capture *c, unsigned char *y, unsigned char *u, unsigned char *v) {
	if (!XShmGetImage(c->dpy, DefaultRootWindow(c->dpy), c->img, 0, 0, AllPlanes)) return -1;
	int w = c->w & ~1, h = c->h & ~1, stride = c->img->bytes_per_line;
	const unsigned char *src = (const unsigned char *)c->img->data;
	for (int j = 0; j < h; j++) {
		const unsigned char *p = src + j * stride;
		unsigned char *yr = y + j * w;
		for (int i = 0; i < w; i++) {
			int b = p[4*i], g = p[4*i+1], r = p[4*i+2];
			yr[i] = (unsigned char)(((66*r + 129*g + 25*b + 128) >> 8) + 16);
		}
	}
	for (int j = 0; j < h / 2; j++) {
		const unsigned char *p0 = src + (2*j) * stride, *p1 = p0 + stride;
		for (int i = 0; i < w / 2; i++) {
			int b = (p0[8*i] + p0[8*i+4] + p1[8*i] + p1[8*i+4]) >> 2;
			int g = (p0[8*i+1] + p0[8*i+5] + p1[8*i+1] + p1[8*i+5]) >> 2;
			int r = (p0[8*i+2] + p0[8*i+6] + p1[8*i+2] + p1[8*i+6]) >> 2;
			u[j*(w/2)+i] = (unsigned char)(((-38*r - 74*g + 112*b + 128) >> 8) + 128);
			v[j*(w/2)+i] = (unsigned char)(((112*r - 94*g - 18*b + 128) >> 8) + 128);
		}
	}
	return 0;
}

static Display *in_open(const char *name) {
	int ev, er, maj, min;
	Display *d = XOpenDisplay(name);
	if (d && !XTestQueryExtension(d, &ev, &er, &maj, &min)) { XCloseDisplay(d); return NULL; }
	return d;
}

static void in_motion(Display *d, int x, int y) { XTestFakeMotionEvent(d, -1, x, y, CurrentTime); XFlush(d); }
static void in_button(Display *d, int b, int down) { XTestFakeButtonEvent(d, b, down, CurrentTime); XFlush(d); }

// in_key presses or releases keysym. A keysym without a keycode is mapped on a spare keycode
// first (the last one of the range), for both levels so no Shift is needed.
static void in_key(Display *d, unsigned long sym, int down) {
	KeyCode kc = XKeysymToKeycode(d, (KeySym)sym);
	if (kc == 0) {
		int lo, hi;
		XDisplayKeycodes(d, &lo, &hi);
		KeySym pair[2] = {(KeySym)sym, (KeySym)sym};
		XChangeKeyboardMapping(d, hi, 2, pair, 1);
		XSync(d, False);
		kc = (KeyCode)hi;
	}
	XTestFakeKeyEvent(d, kc, down, CurrentTime);
	XFlush(d);
}

// in_type types one keysym on the spare keycode (press and release), whatever the layout.
static void in_type(Display *d, unsigned long sym) {
	int lo, hi;
	XDisplayKeycodes(d, &lo, &hi);
	KeySym pair[2] = {(KeySym)sym, (KeySym)sym};
	XChangeKeyboardMapping(d, hi, 2, pair, 1);
	XSync(d, False);
	XTestFakeKeyEvent(d, (KeyCode)hi, True, CurrentTime);
	XTestFakeKeyEvent(d, (KeyCode)hi, False, CurrentTime);
	XSync(d, False);
}
*/
import "C"

import (
	"errors"
	"sync"
	"unsafe"
)

// Screen captures an X display into I420 frames.
type Screen struct {
	c       *C.capture
	W, H    int // even
	y, u, v []byte
}

// OpenScreen attaches to display name (e.g. ":1") with MIT-SHM.
func OpenScreen(name string) (*Screen, error) {
	cn := C.CString(name)
	defer C.free(unsafe.Pointer(cn))
	c := C.cap_open(cn)
	if c == nil {
		return nil, errors.New("session: cannot capture display " + name + " (X11 with MIT-SHM, 32 bpp)")
	}
	w, h := int(c.w)&^1, int(c.h)&^1
	return &Screen{c: c, W: w, H: h, y: make([]byte, w*h), u: make([]byte, w*h/4), v: make([]byte, w*h/4)}, nil
}

// Grab captures one frame; the planes stay valid until the next Grab.
func (s *Screen) Grab() (y, u, v []byte, err error) {
	if C.cap_grab(s.c, (*C.uchar)(&s.y[0]), (*C.uchar)(&s.u[0]), (*C.uchar)(&s.v[0])) != 0 {
		return nil, nil, nil, errors.New("session: screen capture failed")
	}
	return s.y, s.u, s.v, nil
}

// Close releases the capture.
func (s *Screen) Close() {
	if s.c != nil {
		C.cap_close(s.c)
		s.c = nil
	}
}

// Injector sends validated input actions to an X display with XTest.
type Injector struct {
	mu sync.Mutex
	d  *C.Display
}

// OpenInjector connects to display name.
func OpenInjector(name string) (*Injector, error) {
	cn := C.CString(name)
	defer C.free(unsafe.Pointer(cn))
	d := C.in_open(cn)
	if d == nil {
		return nil, errors.New("session: cannot open display " + name + " with XTest")
	}
	return &Injector{d: d}, nil
}

// Do injects one action (Resize is not handled here).
func (in *Injector) Do(a Action) {
	in.mu.Lock()
	defer in.mu.Unlock()
	switch a.Kind {
	case Move:
		C.in_motion(in.d, C.int(a.X), C.int(a.Y))
	case ButtonDown, ButtonUp:
		C.in_motion(in.d, C.int(a.X), C.int(a.Y))
		C.in_button(in.d, C.int(a.Button), boolInt(a.Kind == ButtonDown))
	case Wheel:
		C.in_motion(in.d, C.int(a.X), C.int(a.Y))
		in.clicks(a.ClicksY, 4, 5)
		in.clicks(a.ClicksX, 6, 7)
	case Key:
		C.in_key(in.d, C.ulong(a.Keysym), boolInt(a.Down))
	case Paste:
		for _, r := range a.Text {
			sym, ok := Keysym(string(r), 0)
			switch r {
			case '\n':
				sym, ok = 0xff0d, true
			case '\t':
				sym, ok = 0xff09, true
			}
			if ok {
				C.in_type(in.d, C.ulong(sym))
			}
		}
	}
}

func (in *Injector) clicks(n int, neg, pos C.int) {
	b := pos
	if n < 0 {
		b, n = neg, -n
	}
	for range n {
		C.in_button(in.d, b, 1)
		C.in_button(in.d, b, 0)
	}
}

// Close closes the display connection.
func (in *Injector) Close() {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.d != nil {
		C.XCloseDisplay(in.d)
		in.d = nil
	}
}

func boolInt(b bool) C.int {
	if b {
		return 1
	}
	return 0
}
