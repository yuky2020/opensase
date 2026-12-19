//go:build isolationsession

package session

/*
#cgo pkg-config: vpx
#include <stdlib.h>
#include <string.h>
#include <vpx/vpx_encoder.h>
#include <vpx/vp8cx.h>

typedef struct {
	vpx_codec_ctx_t ctx;
	vpx_image_t img;
	int w, h;
} enc;

static enc *enc_open(int w, int h, int fps, int kbps, int kf) {
	enc *e = calloc(1, sizeof(enc));
	vpx_codec_enc_cfg_t cfg;
	if (vpx_codec_enc_config_default(vpx_codec_vp8_cx(), &cfg, 0)) { free(e); return NULL; }
	cfg.g_w = w;
	cfg.g_h = h;
	cfg.g_timebase.num = 1;
	cfg.g_timebase.den = fps;
	cfg.rc_target_bitrate = kbps;
	cfg.rc_end_usage = VPX_CBR;
	cfg.rc_min_quantizer = 4;
	cfg.rc_max_quantizer = 56;
	cfg.rc_undershoot_pct = 95;
	cfg.rc_buf_sz = 1000;
	cfg.rc_buf_initial_sz = 500;
	cfg.rc_buf_optimal_sz = 600;
	cfg.g_lag_in_frames = 0;
	cfg.g_error_resilient = VPX_ERROR_RESILIENT_DEFAULT;
	cfg.g_threads = 2;
	cfg.kf_mode = VPX_KF_AUTO;
	cfg.kf_max_dist = kf;
	if (vpx_codec_enc_init(&e->ctx, vpx_codec_vp8_cx(), &cfg, 0)) { free(e); return NULL; }
	vpx_codec_control(&e->ctx, VP8E_SET_CPUUSED, 12);
	vpx_codec_control(&e->ctx, VP8E_SET_STATIC_THRESHOLD, 1);
	vpx_codec_control(&e->ctx, VP8E_SET_SCREEN_CONTENT_MODE, 1);
	e->w = w;
	e->h = h;
	return e;
}

static int enc_bitrate(enc *e, int kbps) {
	vpx_codec_enc_cfg_t cfg = *e->ctx.config.enc;
	cfg.rc_target_bitrate = kbps;
	return vpx_codec_enc_config_set(&e->ctx, &cfg);
}

// enc_frame encodes one I420 frame; the compressed frame is copied to out (cap bytes) and its
// size returned, 0 when the encoder dropped the frame, -1 on error.
static int enc_frame(enc *e, unsigned char *y, unsigned char *u, unsigned char *v, long pts, int key, unsigned char *out, int cap, int *iskey) {
	vpx_img_wrap(&e->img, VPX_IMG_FMT_I420, e->w, e->h, 1, y);
	e->img.planes[VPX_PLANE_Y] = y;
	e->img.planes[VPX_PLANE_U] = u;
	e->img.planes[VPX_PLANE_V] = v;
	e->img.stride[VPX_PLANE_Y] = e->w;
	e->img.stride[VPX_PLANE_U] = e->w / 2;
	e->img.stride[VPX_PLANE_V] = e->w / 2;
	if (vpx_codec_encode(&e->ctx, &e->img, pts, 1, key ? VPX_EFLAG_FORCE_KF : 0, VPX_DL_REALTIME)) return -1;
	vpx_codec_iter_t it = NULL;
	const vpx_codec_cx_pkt_t *pkt;
	int n = 0;
	*iskey = 0;
	while ((pkt = vpx_codec_get_cx_data(&e->ctx, &it)) != NULL) {
		if (pkt->kind != VPX_CODEC_CX_FRAME_PKT) continue;
		if (n + (int)pkt->data.frame.sz > cap) return -1;
		memcpy(out + n, pkt->data.frame.buf, pkt->data.frame.sz);
		n += pkt->data.frame.sz;
		if (pkt->data.frame.flags & VPX_FRAME_IS_KEY) *iskey = 1;
	}
	return n;
}

static void enc_close(enc *e) {
	vpx_codec_destroy(&e->ctx);
	free(e);
}
*/
import "C"

import (
	"errors"
	"unsafe"
)

// Encoder is a real-time VP8 encoder.
type Encoder struct {
	e   *C.enc
	p   EncoderParams
	out []byte
	pts int64
}

// NewEncoder opens a VP8 encoder with p.
func NewEncoder(p EncoderParams) (*Encoder, error) {
	e := C.enc_open(C.int(p.Width), C.int(p.Height), C.int(p.FPS), C.int(p.BitrateKbps), C.int(p.KeyframeInterval))
	if e == nil {
		return nil, errors.New("session: VP8 encoder init failed")
	}
	return &Encoder{e: e, p: p, out: make([]byte, p.Width*p.Height*3/2)}, nil
}

// Encode compresses one I420 frame. It returns nil when the encoder dropped the frame. The
// slice is valid until the next call.
func (e *Encoder) Encode(y, u, v []byte, forceKey bool) ([]byte, bool, error) {
	if len(y) < e.p.Width*e.p.Height || len(u) < e.p.Width*e.p.Height/4 || len(v) < len(u) {
		return nil, false, errors.New("session: frame size does not match the encoder")
	}
	var key C.int
	n := C.enc_frame(e.e, (*C.uchar)(unsafe.Pointer(&y[0])), (*C.uchar)(unsafe.Pointer(&u[0])), (*C.uchar)(unsafe.Pointer(&v[0])),
		C.long(e.pts), boolInt(forceKey), (*C.uchar)(unsafe.Pointer(&e.out[0])), C.int(len(e.out)), &key)
	e.pts++
	if n < 0 {
		return nil, false, errors.New("session: VP8 encode failed")
	}
	if n == 0 {
		return nil, false, nil
	}
	return e.out[:n], key != 0, nil
}

// SetBitrate changes the target bitrate (kbit/s), within the limits.
func (e *Encoder) SetBitrate(kbps int) {
	C.enc_bitrate(e.e, C.int(e.p.Adapt(kbps)))
}

// Close frees the encoder.
func (e *Encoder) Close() {
	if e.e != nil {
		C.enc_close(e.e)
		e.e = nil
	}
}
