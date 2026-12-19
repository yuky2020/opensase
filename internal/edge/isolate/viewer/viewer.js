// OpenSASE isolated browsing viewer (ADR-0059). The page runs in a remote browser; this
// script only shows its video and sends input. No third-party code.
(() => {
  'use strict';

  const meta = (name) => {
    const el = document.querySelector('meta[name="' + name + '"]');
    return el ? el.content : '';
  };
  const ticket = meta('opensase-ticket');
  const video = document.getElementById('screen');
  const status = document.getElementById('status');
  const statusText = document.getElementById('status-text');
  const retry = document.getElementById('retry');

  let pc = null;
  let channel = null;
  let session = '';
  let ended = false;

  const show = (text, canRetry) => {
    statusText.textContent = text;
    retry.hidden = !canRetry;
    status.classList.remove('hidden');
  };
  const hide = () => status.classList.add('hidden');

  // A ticket is single use: retrying loads the page again, which issues a new one.
  retry.addEventListener('click', () => location.reload());

  const finish = (text) => {
    if (ended) {
      return;
    }
    ended = true;
    if (pc) {
      pc.close();
    }
    show(text, true);
  };

  const send = (msg) => {
    if (channel && channel.readyState === 'open') {
      channel.send(JSON.stringify(msg));
    }
  };

  // Coordinates are sent as fractions of the video's picture, so the remote browser maps them
  // to its own screen whatever the scaling here.
  const point = (ev) => {
    const r = video.getBoundingClientRect();
    const vw = video.videoWidth || r.width;
    const vh = video.videoHeight || r.height;
    const scale = Math.min(r.width / vw, r.height / vh);
    const w = vw * scale;
    const h = vh * scale;
    const x = (ev.clientX - r.left - (r.width - w) / 2) / w;
    const y = (ev.clientY - r.top - (r.height - h) / 2) / h;
    return { x: Math.min(1, Math.max(0, x)), y: Math.min(1, Math.max(0, y)) };
  };
  const mods = (ev) => (ev.shiftKey ? 1 : 0) | (ev.ctrlKey ? 2 : 0) | (ev.altKey ? 4 : 0) | (ev.metaKey ? 8 : 0);

  const size = () => {
    const r = video.getBoundingClientRect();
    return { w: Math.max(320, Math.round(r.width)), h: Math.max(240, Math.round(r.height)) };
  };

  const wireInput = () => {
    let pending = null;
    video.addEventListener('pointermove', (ev) => {
      const first = pending === null;
      pending = point(ev);
      if (first) {
        requestAnimationFrame(() => {
          send({ t: 'move', x: pending.x, y: pending.y });
          pending = null;
        });
      }
    });
    video.addEventListener('pointerdown', (ev) => {
      video.focus();
      const p = point(ev);
      send({ t: 'down', x: p.x, y: p.y, b: ev.button, m: mods(ev) });
      ev.preventDefault();
    });
    video.addEventListener('pointerup', (ev) => {
      const p = point(ev);
      send({ t: 'up', x: p.x, y: p.y, b: ev.button, m: mods(ev) });
      ev.preventDefault();
    });
    video.addEventListener('contextmenu', (ev) => ev.preventDefault());
    video.addEventListener('wheel', (ev) => {
      const p = point(ev);
      send({ t: 'wheel', x: p.x, y: p.y, dx: Math.round(ev.deltaX), dy: Math.round(ev.deltaY) });
      ev.preventDefault();
    }, { passive: false });
    const key = (down) => (ev) => {
      // Let the local browser keep paste (handled below) and its own shortcuts to leave.
      if ((ev.ctrlKey || ev.metaKey) && (ev.key === 'v' || ev.key === 'V')) {
        return;
      }
      send({ t: 'key', d: down, k: ev.key, c: ev.code, m: mods(ev) });
      ev.preventDefault();
    };
    video.addEventListener('keydown', key(true));
    video.addEventListener('keyup', key(false));
    video.addEventListener('paste', (ev) => {
      const text = ev.clipboardData ? ev.clipboardData.getData('text/plain') : '';
      if (text) {
        send({ t: 'paste', s: text.slice(0, 65536) });
      }
      ev.preventDefault();
    });
    let resizeTimer = 0;
    window.addEventListener('resize', () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        const s = size();
        send({ t: 'size', w: s.w, h: s.h });
      }, 250);
    });
  };

  const gathered = (conn) => new Promise((resolve) => {
    if (conn.iceGatheringState === 'complete') {
      resolve();
      return;
    }
    const done = () => {
      if (conn.iceGatheringState === 'complete') {
        conn.removeEventListener('icegatheringstatechange', done);
        resolve();
      }
    };
    conn.addEventListener('icegatheringstatechange', done);
    setTimeout(resolve, 5000); // use what was gathered so far
  });

  const start = async () => {
    if (!ticket || !window.RTCPeerConnection) {
      finish('This browser cannot show isolated pages.');
      return;
    }
    pc = new RTCPeerConnection({ iceServers: [] });
    pc.addTransceiver('video', { direction: 'recvonly' });
    channel = pc.createDataChannel('input', { ordered: true });
    channel.addEventListener('open', () => {
      const s = size();
      send({ t: 'size', w: s.w, h: s.h });
    });
    pc.addEventListener('track', (ev) => {
      video.srcObject = ev.streams[0] || new MediaStream([ev.track]);
      hide();
      video.focus();
    });
    pc.addEventListener('connectionstatechange', () => {
      if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
        finish('Session ended.');
      }
    });
    channel.addEventListener('close', () => finish('Session ended.'));

    await pc.setLocalDescription(await pc.createOffer());
    await gathered(pc);
    const s = size();
    let resp;
    try {
      resp = await fetch('/.opensase/isolate/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ticket: ticket, offer: pc.localDescription.sdp, width: s.w, height: s.h }),
        credentials: 'omit',
        cache: 'no-store',
      });
    } catch (e) {
      finish('Session ended.');
      return;
    }
    if (resp.status === 503) {
      finish('No isolation capacity right now.');
      return;
    }
    if (resp.status === 429) {
      finish('Too many isolated pages are open on this device. Close one and try again.');
      return;
    }
    if (!resp.ok) {
      finish('Session ended.');
      return;
    }
    const body = await resp.json();
    session = body.session || '';
    await pc.setRemoteDescription({ type: 'answer', sdp: body.answer });
    wireInput();
  };

  window.addEventListener('pagehide', () => {
    if (session && !ended) {
      navigator.sendBeacon('/.opensase/isolate/end', JSON.stringify({ session: session }));
    }
  });

  start().catch(() => finish('Session ended.'));
})();
