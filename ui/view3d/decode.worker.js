// Background decode of one eit-twin-pack-2 chunk (same format as engine/modules/view3d/pack_nwd.py writes, reference
// docs/mockups/twin3d_worker.js): fetch -> gunzip -> undo delta coding -> metres -> vertex normals.
// Returns GLOBAL Uint32 indices (object v0 added) so the page builds one geometry per chunk.
self.onmessage = async ({ data: c }) => {
  try {
    const r = await fetch(c.url);
    if (!r.ok) throw Error(c.url + ' ' + r.status);
    let gz = r.body;
    if (c.key) {                                   // encrypted site: MAGIC 'EITS1' + iv 12 + AES-GCM(ct, aad = file name)
      const b = new Uint8Array(await r.arrayBuffer());
      const raw = Uint8Array.from(atob(c.key), (x) => x.charCodeAt(0));
      const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(5, 17), additionalData: new TextEncoder().encode(c.aad) }, key, b.slice(17));
      gz = new Blob([plain]).stream();
    }
    const buf = await new Response(gz.pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
    const nv = c.nv, wide = c.enc.endsWith('32'), planes = new Uint16Array(buf, 0, nv * 3);
    const pos = new Float32Array(nv * 3);
    for (let k = 0; k < 3; k++) {
      let q = 0; const off = k * nv, lo = c.min[k], s = c.scale[k];
      for (let v = 0; v < nv; v++) { q = (q + planes[off + v]) & 0xffff; pos[v * 3 + k] = lo + q * s; }
    }
    const ioff = Math.ceil(nv * 3 * 2 / 4) * 4;
    const raw = wide ? new Uint32Array(buf, ioff, c.ni) : new Uint16Array(buf, ioff, c.ni);
    const idx = new Uint32Array(c.ni);
    let a = 0;
    if (wide) for (let i = 0; i < c.ni; i++) { a = (a + raw[i]) >>> 0; idx[i] = a; }
    else for (let i = 0; i < c.ni; i++) { a = (a + raw[i]) & 0xffff; idx[i] = a; }
    const nrm = new Float32Array(nv * 3);
    for (const [, line, v0, onv, i0, oni] of c.objs) {
      for (let i = i0; i < i0 + oni; i++) idx[i] += v0;          // local -> global
      if (line) continue;
      for (let i = i0; i < i0 + oni; i += 3) {
        const A = idx[i] * 3, B = idx[i + 1] * 3, C = idx[i + 2] * 3;
        const ux = pos[B] - pos[A], uy = pos[B + 1] - pos[A + 1], uz = pos[B + 2] - pos[A + 2];
        const wx = pos[C] - pos[A], wy = pos[C + 1] - pos[A + 1], wz = pos[C + 2] - pos[A + 2];
        const nx = uy * wz - uz * wy, ny = uz * wx - ux * wz, nz = ux * wy - uy * wx;
        for (const P of [A, B, C]) { nrm[P] += nx; nrm[P + 1] += ny; nrm[P + 2] += nz; }
      }
      for (let P = v0 * 3; P < (v0 + onv) * 3; P += 3) {
        const l = Math.hypot(nrm[P], nrm[P + 1], nrm[P + 2]) || 1; nrm[P] /= l; nrm[P + 1] /= l; nrm[P + 2] /= l;
      }
    }
    self.postMessage({ id: c.id, pos, nrm, idx }, [pos.buffer, nrm.buffer, idx.buffer]);
  } catch (e) { self.postMessage({ id: c.id, error: e.message }); }
};
