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
  const filesList = document.getElementById('files');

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
    filesList.hidden = true;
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

  const post = (path, body) => fetch('/.opensase/isolate/' + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    credentials: 'omit',
    cache: 'no-store',
  });

  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  const copyName = (name) => {
    const s = String(name || '');
    const dot = s.lastIndexOf('.');
    const stem = (dot >= 0 ? s.slice(0, dot) : s).replace(/^[. ]+|[. ]+$/g, '');
    return (stem || 'document') + '.pdf';
  };

  const taken = new Set();
  const take = async (file) => {
    if (!file.ticket || taken.has(file.ticket)) {
      return;
    }
    taken.add(file.ticket);
    try {
      const resp = await post('files/take', { session: session, ticket: file.ticket });
      if (!resp.ok) {
        return;
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = copyName(file.name);
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch (e) {
      // The server lists the file as expired later.
    }
  };

  const refusedText = (reason) => {
    switch (reason) {
      case 'unsupported': return 'Only PDFs and pictures can be copied.';
      case 'too-large': return 'This file is too large for a safe copy.';
      case 'password': return 'This file is protected with a password.';
      case 'unscanned': return 'This file could not be checked for malware.';
      case 'busy': return 'No capacity for safe copies right now. Download it again later.';
      case 'expired': return 'The copy was not downloaded in time. Download it again.';
      default: return 'A safe copy of this file could not be made.';
    }
  };

  const render = (files) => {
    const active = document.activeElement;
    const focusFile = active && filesList.contains(active) && active.tagName === 'BUTTON' ? active.dataset.file : '';
    const focusKind = focusFile ? active.dataset.kind : '';
    filesList.textContent = '';
    if (ended || !Array.isArray(files) || files.length === 0) {
      filesList.hidden = true;
      return;
    }
    let refocus = null;
    const trackFocus = (btn) => {
      if (focusFile && btn.dataset.file === focusFile && btn.dataset.kind === focusKind) {
        refocus = btn;
      }
    };
    for (const file of files) {
      const id = file.id || '';
      const name = file.name || '';
      const row = document.createElement('div');
      row.className = 'file';

      const nameEl = document.createElement('bdi');
      nameEl.className = 'file-name';
      nameEl.textContent = name;
      nameEl.title = name;
      row.appendChild(nameEl);

      const hostEl = document.createElement('span');
      hostEl.className = 'file-host';
      hostEl.textContent = 'from ' + (file.host || '');
      row.appendChild(hostEl);

      const stateEl = document.createElement('span');
      stateEl.className = 'file-state';
      row.appendChild(stateEl);

      if (file.state === 'offered') {
        stateEl.textContent = 'The original stays in the remote browser.';
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = 'Get a safe copy';
        btn.dataset.file = id;
        btn.dataset.kind = 'copy';
        btn.addEventListener('click', async () => {
          btn.disabled = true;
          try {
            const resp = await post('files/copy', { session: session, file: id });
            if (resp.ok) {
              return;
            }
            btn.disabled = false;
            stateEl.textContent = resp.status === 409
              ? 'Another copy is being made. Try again in a moment.'
              : 'Could not start. Try again.';
          } catch (e) {
            btn.disabled = false;
            stateEl.textContent = 'Could not start. Try again.';
          }
        });
        trackFocus(btn);
        row.appendChild(btn);
      } else if (file.state === 'converting') {
        stateEl.textContent = 'Making a safe copy…';
      } else if (file.state === 'ready') {
        stateEl.textContent = 'Downloading the safe copy…';
        take(file);
      } else if (file.state === 'refused') {
        stateEl.textContent = refusedText(file.reason);
      }

      if (file.state !== 'converting' && file.state !== 'ready') {
        const dismiss = document.createElement('button');
        dismiss.type = 'button';
        dismiss.className = 'dismiss';
        dismiss.textContent = 'Dismiss';
        dismiss.setAttribute('aria-label', 'Dismiss ' + name);
        dismiss.dataset.file = id;
        dismiss.dataset.kind = 'dismiss';
        dismiss.addEventListener('click', () => {
          post('files/dismiss', { session: session, file: id }).catch(() => {});
        });
        trackFocus(dismiss);
        row.appendChild(dismiss);
      }

      filesList.appendChild(row);
    }
    filesList.hidden = false;
    if (refocus) {
      refocus.focus();
    }
  };

  const watchFiles = async () => {
    let seen = 0;
    let fails = 0;
    while (!ended) {
      const t0 = performance.now();
      let resp;
      try {
        resp = await post('files', { session: session, seen: seen });
      } catch (e) {
        if (ended || ++fails >= 5) {
          return;
        }
        await sleep(5000);
        continue;
      }
      if (ended) {
        return;
      }
      if (resp.status >= 500) {
        if (++fails >= 5) {
          return;
        }
        await sleep(5000);
        continue;
      }
      if (resp.status !== 200) {
        filesList.hidden = true;
        return;
      }
      let body;
      try {
        body = await resp.json();
      } catch (e) {
        if (ended || ++fails >= 5) {
          return;
        }
        await sleep(5000);
        continue;
      }
      if (ended) {
        return;
      }
      fails = 0;
      const version = body && typeof body.version === 'number' ? body.version : seen;
      const unchanged = version === seen;
      seen = version;
      if (!unchanged) {
        render(body.files);
      } else if (performance.now() - t0 < 200) {
        await sleep(1000);
      }
    }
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
    if (session) {
      watchFiles().catch(() => {});
    }
  };

  window.addEventListener('pagehide', () => {
    if (session && !ended) {
      navigator.sendBeacon('/.opensase/isolate/end', JSON.stringify({ session: session }));
    }
  });

  start().catch(() => finish('Session ended.'));
})();
