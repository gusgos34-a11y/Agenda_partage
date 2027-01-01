// Famille : serveur de notifications (Cloudflare Workers, déclenché chaque minute).
// Ce modèle ne contient aucun secret. L'appli remplit BASE et CODE dans la copie à coller chez Cloudflare :
// cette copie-là ne doit jamais être déposée sur GitHub ni partagée.
const BASE = '__BASE__', CODE = '__CODE__', SITE = '__SITE__';
const COMPLET = 15 * 6e4, AVANCE = 20 * 6e4;

const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const de64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const oct = s => new TextEncoder().encode(s);
const coller = (...l) => { const r = new Uint8Array(l.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of l) { r.set(x, i); i += x.length } return r };

// Zone réservée au serveur, à part des données de la famille
let zone;
const adr = async () => zone ??= hex(await crypto.subtle.digest('SHA-256', oct('push' + CODE)));
async function base(chemin, methode = 'GET', corps) {
  const r = await fetch(`${BASE}/familles/${chemin}.json${methode === 'GET' ? '' : '?print=silent'}`, { method: methode, ...(corps === undefined ? {} : { body: JSON.stringify(corps) }) });
  if (!r.ok) throw new Error('Base Firebase : réponse ' + r.status);
  return methode === 'GET' ? r.json() : null;
}

/* ---------- envoi d'une notification chiffrée (normes RFC 8291 et 8292) ---------- */
async function hkdf(sel, cle, info, n) {
  const k = await crypto.subtle.importKey('raw', cle, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: sel, info }, k, n * 8));
}
async function chiffrer(abo, texte) {
  const EC = { name: 'ECDH', namedCurve: 'P-256' }, dest = de64(abo.keys.p256dh);
  const moi = await crypto.subtle.generateKey(EC, true, ['deriveBits']);
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', moi.publicKey));
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: await crypto.subtle.importKey('raw', dest, EC, false, []) }, moi.privateKey, 256));
  const sel = crypto.getRandomValues(new Uint8Array(16));
  const ikm = await hkdf(de64(abo.keys.auth), secret, coller(oct('WebPush: info\0'), dest, pub), 32);
  const cle = await crypto.subtle.importKey('raw', await hkdf(sel, ikm, oct('Content-Encoding: aes128gcm\0'), 16), 'AES-GCM', false, ['encrypt']);
  const iv = await hkdf(sel, ikm, oct('Content-Encoding: nonce\0'), 12);
  const c = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, cle, coller(oct(texte), new Uint8Array([2]))));
  return coller(sel, new Uint8Array([0, 0, 16, 0, pub.length]), pub, c);
}
async function jeton(cle, origine) {
  const k = await crypto.subtle.importKey('jwk', cle.prive, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const t = b64(oct('{"typ":"JWT","alg":"ES256"}')) + '.' + b64(oct(JSON.stringify({ aud: origine, exp: Math.floor(Date.now() / 1e3) + 43200, sub: SITE })));
  return t + '.' + b64(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k, oct(t)));
}
// Rend false si l'abonnement n'existe plus
async function envoyer(ctx, abo, titre, texte, tag) {
  const u = new URL(abo.endpoint);
  if (u.protocol !== 'https:') return false;
  const j = await (ctx.jetons[u.origin] ??= jeton(ctx.cle, u.origin));
  const r = await fetch(abo.endpoint, { method: 'POST', headers: { 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '43200', Urgency: 'high', Authorization: `vapid t=${j}, k=${ctx.cle.pub}` }, body: await chiffrer(abo, JSON.stringify({ n: titre, x: texte, tag })) });
  if (!r.ok) console.log('Envoi refusé', r.status, (await r.text()).slice(0, 200));
  return r.status !== 404 && r.status !== 410;
}

/* ---------- mêmes règles que dans l'appli ---------- */
const DEF = { c: 3, a: 4, m: 1, r: 2 }, NIV = { c: 'c', e: 'a', r: 'r' };
const valide = x => x && typeof x === 'object' && typeof x.n === 'string' && x.n.trim() !== '' && (x.t !== 'e' && x.t !== 'r' || /^\d{4}-\d\d-\d\d$/.test(x.j));
const suivi = x => x && (x.t === 'c' || x.t === 'e' || x.t === 'r');
const signature = x => (x.t === 'e' ? ['n', 'j', 'j2', 'h', 'h2', 'lieu', 'm', 'rep', 'fin', 'ex'] : x.t === 'c' ? ['n', 'q'] : ['n']).map(k => x[k] ?? '').join('\u0001');
const maj = s => { s = s.trim(); return s.charAt(0).toUpperCase() + s.slice(1) };
const num = k => { const [a, m, j] = k.split('-').map(Number); return Date.UTC(a, m - 1, j) / 864e5 };
const deNum = n => new Date(n * 864e5).toISOString().slice(0, 10);
const long = k => new Date(k + 'T12:00Z').toLocaleDateString('fr-FR', { weekday: 'long', day: 'numeric', month: 'long', timeZone: 'UTC' });
function debute(e, k) {
  if (k < e.j || (e.fin && k > e.fin) || (e.ex || '').includes(k)) return false;
  const q = num(k) - num(e.j);
  switch (e.rep) {
    case 'jour': return true;
    case 'sem': return q % 7 === 0;
    case 'sem2': return q % 14 === 0;
    case 'mois': case 'an': {
      const [a, m, j] = k.split('-').map(Number), o = e.j.split('-').map(Number);
      if (e.rep === 'an' && m !== o[1]) return false;
      return j === Math.min(o[2], new Date(Date.UTC(a, m, 0)).getUTCDate());
    }
    default: return q === 0;
  }
}
// Heures locales de la famille (été et hiver), alors que le serveur vit en temps universel
const fuseaux = {};
function decalage(t, tz) {
  const f = fuseaux[tz] ??= new Intl.DateTimeFormat('en-US', { timeZone: tz, hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric' });
  const p = Object.fromEntries(f.formatToParts(t).map(x => [x.type, +x.value]));
  return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second) - Math.floor(t / 1e3) * 1e3;
}
const jourLocal = (t, tz) => new Date(t + decalage(t, tz)).toISOString().slice(0, 10);
function instant(k, h, tz) { const u = Date.parse(`${k}T${h}:00Z`), t = u - decalage(u, tz); return u - decalage(t, tz) }

function droits(a, tout) {
  const c = a.m ? tout[a.m] : tout.partage;
  if (a.m ? !c || c.d || c.t !== 'm' : !c) return tout.proprio && !tout.proprio.d ? (a.m ? null : { c: 1, a: 1, r: 1 }) : DEF;
  if (c.off || a.m && c.d) return null;
  if (a.m && tout.proprio && !tout.proprio.d && tout.proprio.m === a.m) return DEF;
  return c.p ? { ...c.p, r: c.p.r ?? (c.p.a >= 3 ? 2 : 1) } : DEF;
}
const OU = { c: ['articles aux courses', 'articles des courses', 'articles dans les courses'], e: ['événements à l’agenda', 'événements de l’agenda', 'événements de l’agenda'], r: ['menus', 'menus', 'menus'] };
function phrase(x, g, auj) {
  const n = `« ${maj(x.n)}${x.t === 'c' && x.q ? ' ' + x.q : ''} »`;
  if (g === 1) return x.t === 'c' ? `a retiré ${n} des courses` : `a supprimé ${n} ${x.t === 'e' ? 'de l’agenda' : 'des menus'}`;
  if (x.t === 'c') return g === 2 ? `a modifié ${n} dans les courses` : `a ajouté ${n} aux courses`;
  const j = x.j === auj;
  if (x.t === 'e') return `a ${g === 2 ? 'modifié' : 'ajouté'} ${n}, ${j ? 'aujourd’hui' : long(x.j)}${x.h ? ' à ' + x.h : ''}`;
  return `${g === 2 ? 'a changé un menu : ' + n + ', ' : 'a ajouté ' + n + ' au menu, '}${j ? 'ce' : long(x.j)} ${x.m === 'midi' ? 'midi' : 'soir'}`;
}

/* ---------- passage de chaque minute ---------- */
export async function passage(t = Date.now()) {
  const Z = await adr(), z = await base(Z) || {}, p = z.p || {}, abos = z.abos || {};
  if (!z.cle) return 'Clé absente : reprenez l’installation dans l’appli';
  const ctx = { cle: z.cle, jetons: {} }, file = [], n = Object.keys(abos).length;
  const pour = (id, titre, texte, tag) => file.push([id, titre, texte, tag]);
  const change = (z.cloche ?? 0) !== (p.c ?? 0), complet = change || !p.t || t - p.t >= COMPLET;
  let faits = (p.f || []).filter(k => +k.split('@')[1] > t - 2 * 36e5), prevus = p.r || [], ecrire = {};
  for (const id in z.essai || {}) if (abos[id]) pour(id, 'Essai réussi', 'Les notifications arrivent quand l’appli est fermée.', 'essai');
  if (z.essai) ecrire.essai = null;

  if (complet) {
    const tout = await base(CODE) || {}, E = Z + 'etat', vieux = await base(E), neufs = {}, groupes = new Map();
    const lus = vieux ? JSON.parse(vieux) : null;
    for (const id in tout) {
      const x = tout[id];
      if (!suivi(x)) continue;
      const la = lus && id in lus;
      if (!x.d && valide(x)) neufs[id] = signature(x);
      if (!lus) continue;
      const g = !la && !x.d && !x.ok && valide(x) ? 0 : la && x.d ? 1 : la && valide(x) && lus[id] !== neufs[id] ? 2 : -1;
      if (g < 0) continue;
      const k = [g, x.t, x.par || ''].join('|');
      if (!groupes.has(k)) groupes.set(k, []);
      groupes.get(k).push(g === 1 ? { t: x.t, n: lus[id].split('\u0001')[0], par: x.par } : x);
    }
    const tz = Object.values(abos).find(a => a.tz)?.tz || 'Europe/Paris', auj = jourLocal(t, tz), actifs = {};
    for (const id in abos) { const d = droits(abos[id], tout); if (d) actifs[id] = d; else (ecrire.abos ??= {})[id] = null }
    for (const [k, l] of groupes) {
      const [g, ty, par] = k.split('|'), m = tout[par], nom = m && !m.d && m.n || 'Quelqu’un';
      for (const id in actifs) {
        const a = abos[id];
        if (a.m && a.m === par || !(a.types || 'cer').includes(ty) || !(actifs[id][NIV[ty]] > 0)) continue;
        if (l.length > 2) pour(id, nom, `a ${['ajouté', 'retiré', 'modifié'][g]} ${l.length} ${OU[ty][g]}`);
        else for (const x of l) pour(id, nom, phrase(x, +g, auj));
      }
    }
    // Rappels jusqu'à la prochaine lecture complète, avec un peu d'avance
    prevus = [];
    const de = Math.max(Math.min(p.t || t, t), t - 30 * 6e4), a = t + AVANCE, jours = [...new Set(Object.values(abos).map(x => x.jour || '08:00'))];
    for (const id in tout) {
      const e = tout[id];
      if (e?.t !== 'e' || e.d || e.r == null || !valide(e)) continue;
      const av = +e.r * 6e4, un = num(jourLocal(de + av, tz)), fin = num(jourLocal(a + av, tz));
      for (let q = un; q <= fin; q++) {
        const k = deNum(q);
        if (!debute(e, k)) continue;
        for (const h of e.h ? [e.h] : jours) {
          const d = instant(k, h, tz), r = d - av;
          if (!(r > de && r <= a)) continue;
          const m = tout[e.m];
          prevus.push({ t: r, k: id + '|' + k, ...(e.h ? {} : { h }), n: maj(e.n), x: [maj(long(k)) + (e.h ? ' à ' + e.h : ''), m && !m.d && m.n, e.lieu].filter(Boolean).join(' · '), a: Object.keys(actifs).filter(i => actifs[i].a > 0) });
        }
      }
    }
    Object.assign(ecrire, { p: { t, c: z.cloche ?? 0 } });
    if (!lus || JSON.stringify(lus) !== JSON.stringify(neufs)) await base(E, 'PUT', JSON.stringify(neufs));
  }
  const dus = prevus.filter(r => r.t <= t), reste = prevus.filter(r => r.t > t);
  for (const r of dus) {
    const c = (r.k + (r.h || '')).replace(/@/g, '') + '@' + r.t;
    if (faits.includes(c)) continue;
    faits.push(c);
    for (const id of r.a || []) { const a = abos[id]; if (a && a.rap !== false && (!r.h || r.h === (a.jour || '08:00'))) pour(id, r.n, r.x, r.k) }
  }
  // L'état est enregistré avant l'envoi : en cas de coupure, mieux vaut un message perdu que répété chaque minute
  if (complet || dus.length || z.essai) {
    ecrire.p = { ...(ecrire.p || { t: p.t, c: p.c ?? 0 }), r: reste, f: faits };
    const perdus = ecrire.abos; delete ecrire.abos;
    for (const id in perdus) ecrire['abos/' + id] = null;
    await base(Z, 'PATCH', ecrire);
  }
  const morts = {};
  await Promise.all(file.slice(0, 40).map(async ([id, ...m]) => { try { if (!await envoyer(ctx, abos[id], ...m)) morts['abos/' + id] = null } catch (e) { console.log('Envoi impossible', e.message) } }));
  if (Object.keys(morts).length) await base(Z, 'PATCH', morts);
  return `${n} appareil${n > 1 ? 's' : ''}, ${file.length} envoi${file.length > 1 ? 's' : ''}`;
}

export default {
  async scheduled(e, env, ctx) { ctx.waitUntil(passage().then(r => console.log(r), x => console.log('Erreur', x.message))) },
  // Page de contrôle : ne montre aucune donnée de la famille
  async fetch() {
    let m;
    try { const z = await base(await adr()); m = !z?.cle ? 'Base jointe, mais clé absente : reprenez l’installation dans l’appli.' : !z.p?.t ? 'Serveur installé. Ajoutez maintenant le déclencheur : * * * * *' : 'Serveur en marche. Dernière lecture complète il y a ' + Math.round((Date.now() - z.p.t) / 6e4) + ' min.' }
    catch (e) { m = 'Base Firebase injoignable.' }
    return new Response('Famille. ' + m, { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  },
};
