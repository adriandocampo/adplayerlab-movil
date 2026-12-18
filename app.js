(() => {
  'use strict';

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const MESES = ['ene', 'feb', 'mar', 'abr', 'may', 'jun', 'jul', 'ago', 'sep', 'oct', 'nov', 'dic'];
  const DIAS = ['dom', 'lun', 'mar', 'mié', 'jue', 'vie', 'sáb'];

  const num = (v, dec = 2) => (v == null || Number.isNaN(Number(v)) ? '—' : Number(v).toLocaleString('es-ES', { minimumFractionDigits: dec, maximumFractionDigits: dec }));
  const pct = (v, dec = 0) => (v == null || Number.isNaN(Number(v)) ? '—' : `${(Number(v) * 100).toLocaleString('es-ES', { minimumFractionDigits: dec, maximumFractionDigits: dec })} %`);
  const signo = (v, dec = 2) => `${Number(v) >= 0 ? '+' : '−'}${Math.abs(Number(v)).toLocaleString('es-ES', { minimumFractionDigits: dec, maximumFractionDigits: dec })}`;
  const fechaCorta = (iso) => {
    if (!iso) return '—';
    const [y, m, d] = String(iso).slice(0, 10).split('-');
    return `${d}/${m}/${y}`;
  };
  const fechaDia = (iso) => {
    if (!iso) return '—';
    const [y, m, d] = iso.split('-').map(Number);
    if (!y || !m || !d) return esc(iso);
    const dt = new Date(Date.UTC(y, m - 1, d));
    return `${DIAS[dt.getUTCDay()]} ${d} ${MESES[m - 1]}`;
  };
  const fechaHora = (iso) => {
    if (!iso) return '—';
    try {
      return new Date(iso).toLocaleString('es-ES', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
    } catch { return esc(iso); }
  };

  // ---- Cifrado (AES-256-GCM + PBKDF2-SHA256, compatible con pipeline/publicar_movil.py) ----
  const b64ToBuf = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const bufToB64 = (buf) => {
    const bytes = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  };
  async function derivarClave(password, salt, iter) {
    const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' },
      material,
      { name: 'AES-GCM', length: 256 },
      true,
      ['decrypt'],
    );
  }
  async function importarClave(rawB64) {
    return crypto.subtle.importKey('raw', b64ToBuf(rawB64), { name: 'AES-GCM' }, true, ['decrypt']);
  }
  async function descifrar(clave, blob) {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBuf(blob.iv) }, clave, b64ToBuf(blob.ct));
    return JSON.parse(new TextDecoder().decode(plain));
  }
  async function bajarBlob() {
    const r = await fetch(`./data/privado.json?t=${Date.now()}`, { cache: 'no-store' });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return r.json();
  }
  async function claveConPassword(password, blob) {
    const salt = b64ToBuf(blob.salt);
    return derivarClave(password, salt, Number(blob.iter) || 310000);
  }

  // ---- Estado ----
  let DATA = null;
  let CLAVE = null;
  let tab = 'recomendadas';
  let modo = 'simples';
  let legs = 3;
  let comp = 'laliga';
  let familia = '1x2';
  let minProb = 0;
  let jugadorSort = 'p_gol';
  let partidoAbierto = null;
  let manual = {};
  const LS_KEY = 'pl_k';
  const SS_KEY = 'pl_k';
  const ODDS_KEY = 'pl_odds';
  let toastTimer = null;

  const COMP_LABEL = {
    laliga: 'LaLiga', segunda: 'Hypermotion', 'primera-rfef': '1ª RFEF',
    premier: 'Premier', bundesliga: 'Bundesliga', 'serie-a': 'Serie A',
  };
  const FAMILIAS = [
    ['1x2', '1X2'], ['dc', 'Doble oportunidad'], ['goles', 'Goles'],
    ['goles_eq', 'Goles/equipo'], ['btts', 'Ambos marcan'], ['dnb', 'DNB'],
    ['corners', 'Córners'], ['tarjetas', 'Tarjetas'], ['faltas', 'Faltas'], ['ht', 'Descanso'], ['ah', 'Hándicap'],
  ];

  function toast(texto) {
    const el = $('#toast');
    el.textContent = texto;
    el.classList.add('ver');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('ver'), 2200);
  }

  function mensaje(texto, ok = false) {
    const el = $('#gateMsg');
    el.textContent = texto || '';
    el.classList.toggle('ok', ok);
  }

  function mostrarGate(texto = '') {
    $('#app').hidden = true;
    $('#gate').hidden = false;
    mensaje(texto);
    setTimeout(() => $('#pass')?.focus(), 60);
  }

  function bloqueado(texto = '') {
    if (DATA) localStorage.removeItem(`${ODDS_KEY}:${DATA.datosHasta ?? 'unknown'}`);
    CLAVE = null;
    DATA = null;
    partidoAbierto = null;
    tab = 'recomendadas';
    comp = 'laliga';
    familia = '1x2';
    minProb = 0;
    modo = 'simples';
    legs = 3;
    jugadorSort = 'p_gol';
    manual = {};
    sessionStorage.removeItem(SS_KEY);
    localStorage.removeItem(LS_KEY);
    $('#pass').value = '';
    mostrarGate(texto);
  }

  async function abrirConClave(clave, guardarEn) {
    const blob = await bajarBlob();
    const datos = await descifrar(clave, blob);
    CLAVE = clave;
    DATA = datos;
    try { manual = { ...(DATA.cuotasManual ?? {}), ...JSON.parse(localStorage.getItem(`${ODDS_KEY}:${DATA.datosHasta ?? 'unknown'}`) || '{}') }; }
    catch { manual = { ...(DATA.cuotasManual ?? {}) }; }
    const raw = bufToB64(await crypto.subtle.exportKey('raw', clave));
    sessionStorage.setItem(SS_KEY, raw);
    if (guardarEn === 'local') localStorage.setItem(LS_KEY, raw);
    $('#gate').hidden = true;
    $('#app').hidden = false;
    $('#pass').value = '';
    entrarEnApp();
  }

  function entrarEnApp() {
    pintar();
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('./sw.js').catch(() => {});
    }
  }

  // ---- Render ----
  function statsHTML(items) {
    return `<div class="stats">${items.map(([label, valor, cls = '']) => `<div><span>${esc(label)}</span><b class="${cls}">${valor}</b></div>`).join('')}</div>`;
  }

  function pickCard(x) {
    return `<article class="pick">
      <div class="pick-top"><span class="liga">${esc(x.liga)}</span><span class="match">${esc(x.home)} <i>vs</i> ${esc(x.away)}</span></div>
      <div class="pick-sel"><span class="sel">${esc(x.seleccion)}</span><span class="fam">${esc(x.familiaLabel)}</span></div>
      ${statsHTML([
        ['Prob.', pct(x.prob)],
        ['Cuota', num(x.cuota)],
        ['Kelly', pct(x.kelly), 'gold'],
        ['Por 10 €', `${signo(x.ev * 10)} €`, 'gold'],
      ])}
      <div class="pick-foot"><span class="soporte ${x.sinMedir ? 'sin' : ''}">${esc(x.soporte || 'sin medir')}</span><span>prob. perder ${pct(1 - x.prob)}</span></div>
    </article>`;
  }

  function renderSimples(rec) {
    const simples = rec.simples ?? [];
    if (!simples.length) {
      return `<div class="aviso"><b>Sin recomendaciones ahora mismo.</b> Ninguna selección pasa el filtro. Es lo normal: si el mercado está bien puesto, no hay nada que apostar.</div>`;
    }
    const dias = new Map();
    for (const x of simples) {
      if (!dias.has(x.fecha)) dias.set(x.fecha, []);
      dias.get(x.fecha).push(x);
    }
    let html = `<details class="criterio"><summary>Criterio del filtro</summary><p>${esc(rec.criterio || '')}</p><p>Con este filtro, en 2.000 apuestas históricas el ROI fue −7,6 % (sin filtro, −11,8 %). Una sola selección por partido, ordenadas por fecha y Kelly.</p></details>`;
    html += `<div class="aviso"><b>Lectura honesta:</b> el modelo <b>no bate la cuota de cierre</b> (ROI −7,6 % con filtro Kelly). Sirve para ver dónde discrepa del mercado, no para ganar dinero.</div>`;
    for (const [fecha, lista] of dias) {
      html += `<div class="dia"><div class="dia-head">${fechaDia(fecha)}</div>${lista.map(pickCard).join('')}</div>`;
    }
    const props = rec.props ?? [];
    if (props.length) {
      html += `<h2 class="sec">Props de jugador <small>valor &gt; 3 %</small></h2>`;
      html += props.map((x) => `<article class="prop">
        <div class="prop-top"><span class="prop-match">${esc(x.home)} vs ${esc(x.away)}</span></div>
        <div class="prop-sel">${esc(x.jugador || x.sel)} <small>· ${esc(x.mercado)}</small></div>
        <div class="prop-nums"><span>Cuota <b>${num(x.q)}</b></span><span>Prob. <b>${x.p == null ? '—' : pct(x.p)}</b></span><span>Valor <b class="green">${signo(x.valor * 100, 1)} %</b></span></div>
      </article>`).join('');
    }
    return html;
  }

  function renderCombinadas(rec) {
    const combis = rec.combinadas ?? {};
    let html = `<div class="legs-picker" role="group" aria-label="Número de eventos">${[2, 3, 4].map((n) => `<button type="button" data-legs="${n}" class="${legs === n ? 'activo' : ''}">${n} eventos</button>`).join('')}</div>`;
    const c = combis[String(legs)];
    if (!c || !(c.patas ?? []).length) {
      return html + `<div class="vacio">No hay suficientes selecciones para una combinada de ${legs} eventos.</div>`;
    }
    const ok = !!c.valida;
    html += `<article class="combi ${ok ? 'estado-ok' : 'estado-no'}">
      <div class="combi-estado">${ok ? '● Combinada válida' : '● No recomendable'}</div>
      ${statsHTML([
        ['Prob. ganar', pct(c.prob, 1), ok ? 'green' : ''],
        ['Prob. perder', pct(1 - c.prob, 1), 'muted'],
        ['Cuota', num(c.cuota)],
        ['Kelly', pct(c.kelly, 1), 'gold'],
        ['Por 10 €', `${signo(c.ev * 10)} €`, 'gold'],
      ])}
      <div class="combi-patas">${c.patas.map((x, i) => `<div class="pata">
        <div class="pata-n">${i + 1}</div>
        <div class="pata-body">
          <div class="pata-match">${fechaDia(x.fecha)} · ${esc(x.liga)}</div>
          <div class="pata-sel">${esc(x.home)} - ${esc(x.away)}<br><small>${esc(x.seleccion)} · ${esc(x.familiaLabel)} · ${pct(x.prob)}</small></div>
        </div>
        <div class="pata-nums"><b>${num(x.cuota)}</b>k ${pct(x.kelly)}</div>
      </div>`).join('')}</div>
    </article>
    <p class="nota">${ok ? 'Cada pata pasa el filtro por separado y la conjunta supera el 30 %.' : 'No recomendable: la conjunta baja del 30 % o el valor supera el 25 % (señal de pata mal valorada).'}</p>`;
    return html;
  }

  function renderApuestas(a) {
    if (!a || !Array.isArray(a.bets)) return `<div class="vacio">Todavía no hay apuestas registradas.</div>`;
    const bets = [...a.bets].sort((x, y) => String(x.fecha ?? '').localeCompare(String(y.fecha ?? '')));
    const pendientes = bets.filter((b) => b.estado === 'pendiente');
    const cerradas = bets.filter((b) => b.estado && b.estado !== 'pendiente');
    const jugadoCerradas = cerradas.reduce((s, b) => s + Number(b.stake || 0), 0);
    const devuelto = cerradas.reduce((s, b) => s + Number(b.retorno_real || 0), 0);
    const balance = devuelto - jugadoCerradas;
    const totalApostado = bets.reduce((s, b) => s + Number(b.stake || 0), 0);
    const ganadas = cerradas.filter((b) => b.estado === 'ganada').length;
    const perdidas = cerradas.filter((b) => b.estado === 'perdida').length;
    const retornoEsperado = bets.reduce((s, b) => s + Number(b.stake || 0) * Number(b.prob || 0) * Number(b.cuota || 0), 0);
    const conSigno = (v) => `${v >= 0 ? '+' : '−'}${num(Math.abs(v))} €`;

    let html = `<section class="hero">
      <div class="hero-label">Bankroll disponible</div>
      <div class="hero-val">${num(a.bankroll)}<small>€</small></div>
      <div class="hero-sub"><span>Jornada hasta <b>${fechaCorta(a.cierre)}</b></span><span><b>${pendientes.length}</b> pendientes</span><span><b>${bets.length}</b> apuestas</span></div>
    </section>
    <div class="resumen">
      <div><span>Total apostado</span><b>${num(totalApostado)} €</b></div>
      <div><span>Balance cerrado</span><b class="${balance >= 0 ? 'green' : 'red'}">${conSigno(balance)}</b></div>
      <div><span>Liquidado</span><b>${num(jugadoCerradas)} €</b></div>
      <div><span>Devuelto</span><b class="gold">${num(devuelto)} €</b></div>
    </div>
    ${a.nota ? `<div class="nota-card">${esc(a.nota)}</div>` : ''}`;

    const betCard = (b, abierta) => {
      const stake = Number(b.stake || 0), cuota = Number(b.cuota || 0);
      const retorno = abierta ? stake * cuota : Number(b.retorno_real ?? 0);
      const estado = b.estado || 'pendiente';
      return `<article class="bet">
        <div class="bet-top"><span class="bet-fecha">${fechaCorta(b.fecha)}</span><span class="estado ${esc(estado)}">${esc(estado)}</span></div>
        <div class="bet-match">${esc(b.partido)}</div>
        <div class="bet-sel">${esc(b.seleccion)} <small>· ${esc(b.mercado)}</small></div>
        ${statsHTML([
          ['Cuota', num(cuota)],
          ['Stake', `${num(stake)} €`],
          [abierta ? 'Retorno si gana' : 'Retorno real', `${num(retorno)} €`, abierta ? 'gold' : (estado === 'ganada' ? 'green' : 'muted')],
          ['Prob.', pct(b.prob)],
        ])}
        ${b.resultado ? `<div class="resultado">${esc(b.resultado)}</div>` : ''}
        ${b.por_que ? `<p class="porque">${esc(b.por_que)}</p>` : ''}
      </article>`;
    };

    html += `<h2 class="sec">Pendientes <small>${pendientes.length}</small></h2>`;
    html += pendientes.length ? pendientes.map((b) => betCard(b, true)).join('') : `<div class="vacio">No hay apuestas pendientes.</div>`;
    html += `<h2 class="sec">Historial <small>${ganadas} ganadas · ${perdidas} perdidas</small></h2>`;
    html += cerradas.length ? [...cerradas].reverse().map((b) => betCard(b, false)).join('') : `<div class="vacio">Todavía no hay apuestas cerradas.</div>`;
    html += `<p class="nota">Esto es una prueba, no una recomendación. Si el modelo acierta lo esperado según su probabilidad, el retorno rondaría los ${num(retornoEsperado)} €; el backtest histórico sugiere que en realidad se quedará por debajo.</p>`;
    return html;
  }

  function claveCuota(p, sel, fam) {
    return `${p.comp}|${p.date ?? ''}|${p.home}|${p.away}|${fam}|${sel}`;
  }

  function cuotaMercado(p, sel, fam) {
    const key = claveCuota(p, sel, fam);
    if (manual[key]) return Number(manual[key]);
    const m = p.market ?? {};
    if (fam === '1x2') return m['1X2']?.[sel] ?? null;
    if (fam === 'dc') return m.DC?.[sel] ?? null;
    if (fam === 'dnb') return m.DNB?.[sel] ?? null;
    if (fam === 'btts') return m.BTTS?.[sel === 'Sí' ? 'Yes' : 'No'] ?? null;
    if (fam === 'goles') {
      const under = sel.startsWith('-');
      return m.OU?.[sel.slice(1)]?.[under ? 'Under' : 'Over'] ?? null;
    }
    if (fam === 'corners') {
      const under = sel.startsWith('-');
      return m.Corners?.[sel.slice(1)]?.[under ? 'Under' : 'Over'] ?? null;
    }
    if (fam === 'ht') return m.HT?.[sel] ?? null;
    if (fam === 'tarjetas') {
      const under = sel.startsWith('-');
      return m.Cards?.[sel.slice(1)]?.[under ? 'Under' : 'Over'] ?? null;
    }
    if (fam === 'faltas') {
      const under = sel.startsWith('-');
      return m.Fouls?.[sel.slice(1)]?.[under ? 'Under' : 'Over'] ?? null;
    }
    if (fam === 'goles_eq') {
      const under = sel.includes('-');
      const src = sel[0] === 'L' ? m.OU_home : m.OU_away;
      return src?.[sel.slice(2)]?.[under ? 'Under' : 'Over'] ?? null;
    }
    if (fam === 'ah') {
      const i = sel.lastIndexOf(' ');
      const team = sel.slice(0, i), line = Number(sel.slice(i + 1));
      return (m.AH ?? []).find((x) => x.team === team && Number(x.line) === line)?.q ?? null;
    }
    return null;
  }

  function pickFor(p, fam) {
    const published = (p.mobilePicks ?? []).filter((x) => x.familia === fam);
    if (published.length) return published.reduce((a, b) => Number(b.prob) > Number(a.prob) ? b : a);
    const m = p.markets ?? {};
    const cand = [];
    if (fam === '1x2') cand.push(['1', m['1']], ['X', m.X], ['2', m['2']]);
    if (fam === 'dc') cand.push(['1X', m['1X']], ['12', m['12']], ['X2', m.X2]);
    if (fam === 'btts') cand.push(['Sí', m.btts], ['No', 1 - m.btts]);
    if (fam === 'dnb') cand.push(['1', m.dnb1], ['2', 1 - m.dnb1]);
    if (fam === 'goles') Object.entries(m.over ?? {}).forEach(([ln, v]) => cand.push([`+${ln}`, v], [`-${ln}`, 1 - v]));
    if (fam === 'corners') Object.entries(p.corners?.lines ?? {}).forEach(([ln, v]) => cand.push([`+${ln}`, v.over], [`-${ln}`, v.under]));
    if (fam === 'goles_eq') {
      Object.entries(m.OU_home ?? {}).forEach(([ln, v]) => cand.push([`L+${ln}`, v.Over], [`L-${ln}`, v.Under]));
      Object.entries(m.OU_away ?? {}).forEach(([ln, v]) => cand.push([`V+${ln}`, v.Over], [`V-${ln}`, v.Under]));
    }
    if (fam === 'tarjetas') Object.entries(m.Cards ?? {}).forEach(([ln, v]) => cand.push([`+${ln}`, v.Over], [`-${ln}`, v.Under]));
    if (fam === 'ht' && m.ht) cand.push(['1', m.ht['1']], ['X', m.ht.X], ['2', m.ht['2']]);
    if (fam === 'faltas') Object.entries(m.Fouls ?? {}).forEach(([ln, v]) => cand.push([`+${ln}`, v.Over], [`-${ln}`, v.Under]));
    if (fam === 'ah') (m.AH ?? []).forEach((x) => cand.push([`${x.team} ${x.line}`, x.p]));
    const valid = cand.filter((x) => Number.isFinite(Number(x[1])));
    if (!valid.length) return null;
    const best = valid.reduce((a, b) => Number(b[1]) > Number(a[1]) ? b : a);
    return { sel: best[0], prob: Number(best[1]) };
  }

  function renderPartidos() {
    const matches = (DATA.matches ?? []).filter((p) => p.comp === comp);
    const families = FAMILIAS.map(([k, label]) => `<button class="filter-chip ${familia === k ? 'activo' : ''}" data-fam="${k}">${label}</button>`).join('');
    let html = `<div class="filters"><div class="filter-row">${Object.entries(COMP_LABEL).map(([k, v]) => `<button class="filter-chip ${comp === k ? 'activo' : ''}" data-comp="${k}">${v}</button>`).join('')}</div>
      <div class="filter-row">${families}<label class="prob-filter">prob ≥ <input id="mobileMinProb" type="number" min="0" max="90" step="5" value="${minProb}">%</label></div></div>`;
    html += `<p class="nota">Toca un partido para abrir todos sus mercados, comparar cuotas y ver los parámetros del modelo.</p>`;
    if (!matches.length) return html + `<div class="vacio">No hay partidos de esta competición.</div>`;
    for (const p of matches) {
      const pick = pickFor(p, familia);
      if (!pick || pick.prob * 100 < minProb) continue;
      const q = cuotaMercado(p, pick.sel, familia);
      html += `<article class="match-card" data-match-index="${DATA.matches.indexOf(p)}">
        <div class="match-card-top"><span class="liga">${esc(COMP_LABEL[p.comp] ?? p.comp)}</span><span class="date">${fechaDia(p.date)}</span></div>
        <h3>${esc(p.home)} <i>vs</i> ${esc(p.away)}</h3>
        <div class="pick-sel"><b>${esc(pick.sel)}</b><span>${FAMILIAS.find((x) => x[0] === familia)?.[1] ?? familia}</span></div>
        ${statsHTML([['Prob.', pct(pick.prob)], ['Cuota', q ? num(q) : '—'], ['Justa', num(1 / pick.prob)], ['Valor', q ? signo(pick.prob * q - 1, 2) : '—']])}
      </article>`;
    }
    return html;
  }

  function renderJugadores() {
    const players = (DATA.propsJugadores ?? []).filter((p) => p.liga === comp).sort((a, b) => Number(b[jugadorSort] ?? 0) - Number(a[jugadorSort] ?? 0));
    const cols = [['p_gol', 'P(gol)'], ['p_tiro_puerta', 'P(tiro)'], ['p_tarjeta', 'P(tarjeta)'], ['min_esp', 'Min/partido']];
    return `<div class="filters"><div class="filter-row">${Object.entries(COMP_LABEL).map(([k, v]) => `<button class="filter-chip ${comp === k ? 'activo' : ''}" data-comp="${k}">${v}</button>`).join('')}</div>
      <div class="filter-row">${cols.map(([k, v]) => `<button class="filter-chip ${jugadorSort === k ? 'activo' : ''}" data-sort="${k}">${v}</button>`).join('')}</div></div>
      <p class="nota">Mercados de jugador publicados: probabilidad del modelo, cuota justa y minutos esperados. Ordena tocando una métrica.</p>
      ${players.length ? `<div class="players-list">${players.slice(0, 100).map((p) => {
        return `<article class="player-card"><div><b>${esc(p.name)}</b><small>${esc(p.team)}</small></div>
          <div class="stats"><div><span>Min/partido</span><b>${num(p.min_esp, 0)}</b></div><div><span>P(gol)</span><b>${pct(p.p_gol)}</b></div><div><span>P(tiro)</span><b>${pct(p.p_tiro_puerta)}</b></div><div><span>P tarjeta</span><b>${pct(p.p_tarjeta)}</b></div></div></article>`;
      }).join('')}</div>` : '<div class="vacio">No hay mercados de jugador publicados.</div>'}`;
  }

  function renderSheet(p) {
    const m = p.markets ?? {};
    const rows = (p.mobilePicks ?? []).map((x) => [x.familia, x.sel, x.prob]);
    const add = (family, label, values) => Object.entries(values ?? {}).forEach(([k, v]) => rows.push([family, label ? `${label}${label === '+' ? '' : ' '}${k}` : k, v]));
    if (!rows.length) {
      add('1X2', '', { '1': m['1'], X: m.X, '2': m['2'] });
      add('Doble oportunidad', '', { '1X': m['1X'], '12': m['12'], X2: m.X2 });
    add('DNB', '', { '1': m.dnb1, '2': m.dnb1 == null ? null : 1 - m.dnb1 });
      add('BTTS', '', { Sí: m.btts, No: m.btts == null ? null : 1 - m.btts });
      add('Goles', '+', m.over);
    }
      if (!p.mobilePicks?.length) add('Descanso', '', m.ht);
    const body = rows.filter((x) => x[2] != null).map(([fam, sel, prob]) => {
      const familyKey = ['1x2', 'dc', 'dnb', 'btts', 'goles', 'goles_eq', 'corners', 'tarjetas', 'ht', 'ah'].includes(fam) ? fam
        : fam === 'Goles' ? 'goles' : fam === 'Goles local' ? 'goles_eq'
        : fam === 'Goles visitante' ? 'goles_eq' : fam === 'Córners' ? 'corners'
        : fam === 'Tarjetas' ? 'tarjetas' : fam === 'Faltas' ? 'faltas' : fam === 'Hándicap' ? 'ah' : fam === '1X2' ? '1x2'
        : fam === 'Doble oportunidad' ? 'dc' : fam === 'DNB' ? 'dnb'
        : fam === 'BTTS' ? 'btts' : fam === 'Descanso' ? 'ht' : '';
      const q = cuotaMercado(p, sel, familyKey);
      const key = claveCuota(p, sel, familyKey);
      return `<div class="market-row"><span><b>${esc(fam)}</b><small>${esc(sel)}</small></span><b>${pct(prob)}</b><span>${q ? num(q) : `<input class="odds-input" data-odds="${esc(key)}" type="number" step=".01" min="1" placeholder="cuota">`}</span><span>${q ? signo(prob * q - 1, 2) : '—'}</span></div>`;
    }).join('');
    return `<div class="sheet-backdrop" id="sheet"><section class="sheet"><button class="sheet-close" id="closeSheet">cerrar ✕</button><div class="eyebrow">${esc(COMP_LABEL[p.comp] ?? p.comp)} · ${fechaCorta(p.date)}</div><h2>${esc(p.home)} <i>vs</i> ${esc(p.away)}</h2><p class="nota">Modelo λ ${(p.model?.lh ?? 0).toFixed(2)}–${(p.model?.la ?? 0).toFixed(2)} · ρ ${(p.model?.rho ?? 0).toFixed(2)} · toca una cuota para guardarla solo en este dispositivo.</p><div class="market-table">${body || '<div class="vacio">Sin mercados publicados.</div>'}</div></section></div>`;
  }

  function pintar() {
    if (!DATA) return;
    const rec = DATA.recomendadas ?? {};
    const simples = rec.simples ?? [];
    const a = DATA.misApuestas;
    const pend = (a?.bets ?? []).filter((b) => b.estado === 'pendiente').length;
    $('#badgeRec').textContent = simples.length || '';
    $('#badgeAp').textContent = pend || '';
    $('#badgeSimples').textContent = simples.length || '';
    $('#meta').textContent = `Datos ${fechaCorta(DATA.datosHasta)} · ${DATA.partidos ?? 0} partidos · ${fechaHora(DATA.generado)}`;

    $$('.tabs .tab').forEach((b) => b.classList.toggle('activo', b.dataset.tab === tab));
    $('#vistaRecomendadas').hidden = tab !== 'recomendadas';
    $('#vistaPartidos').hidden = tab !== 'partidos';
    $('#vistaJugadores').hidden = tab !== 'jugadores';
    $('#vistaApuestas').hidden = tab !== 'apuestas';
    $$('.seg [data-modo]').forEach((b) => b.classList.toggle('activo', b.dataset.modo === modo));
    $('.seg').hidden = tab !== 'recomendadas';

    if (tab === 'recomendadas') {
      $('#recContenido').innerHTML = modo === 'simples' ? renderSimples(rec) : renderCombinadas(rec);
    } else if (tab === 'partidos') {
      $('#partidosContenido').innerHTML = renderPartidos();
    } else if (tab === 'jugadores') {
      $('#jugadoresContenido').innerHTML = renderJugadores();
    } else {
      $('#vistaApuestas').innerHTML = renderApuestas(a);
    }
    if (partidoAbierto) $('#sheetRoot').innerHTML = renderSheet(partidoAbierto);
    else $('#sheetRoot').innerHTML = '';

    $('#pie').innerHTML = `<b>El modelo no bate la cuota de cierre</b> (log-loss 1,169 vs 1,153 del mercado en LaLiga y ROI de −15 % apostando al valor; −7,6 % con el filtro Kelly en 2.000 apuestas). No es una herramienta para ganar dinero: sirve para ver dónde el modelo discrepa del mercado.<br>Si falta token de Wyscout o el PC no ha publicado una actualización, los datos son los últimos descargados.<div class="firma">Panel privado · AD PlayerLab</div>`;
  }

  // ---- Eventos ----
  function iniciarEventos() {
    $('#gateForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const pass = $('#pass').value;
      if (!pass) return;
      const boton = $('#entrar');
      boton.disabled = true;
      boton.textContent = 'Abriendo…';
      mensaje('');
      try {
        const blob = await bajarBlob();
        const clave = await claveConPassword(pass, blob);
        await abrirConClave(clave, $('#recordar').checked ? 'local' : 'session');
      } catch (err) {
        if (err && err.name === 'OperationError') mensaje('Contraseña incorrecta.');
        else if (err && err.name === 'NotAllowedError') mensaje('Este navegador no permite descifrar aquí. Prueba con Chrome, Safari o Edge actualizado.');
        else mensaje('No se pudieron cargar los datos. Comprueba la conexión e inténtalo de nuevo.');
      } finally {
        boton.disabled = false;
        boton.textContent = 'Entrar';
      }
    });

    $('#verPass').addEventListener('click', () => {
      const input = $('#pass');
      const ver = input.type === 'password';
      input.type = ver ? 'text' : 'password';
      $('#verPass').textContent = ver ? 'ocultar' : 'ver';
      $('#verPass').setAttribute('aria-label', ver ? 'Ocultar contraseña' : 'Mostrar contraseña');
      input.focus();
    });

    $('#bloquear').addEventListener('click', () => bloqueado('Sesión bloqueada.'));

    $('#refrescar').addEventListener('click', async () => {
      if (!CLAVE) return;
      const btn = $('#refrescar');
      btn.classList.add('girando');
      try {
        const blob = await bajarBlob();
        DATA = await descifrar(CLAVE, blob);
        pintar();
        toast('Datos actualizados');
      } catch {
        toast('No se pudo actualizar');
      } finally {
        btn.classList.remove('girando');
      }
    });

    $$('.tabs .tab').forEach((b) => b.addEventListener('click', () => {
      tab = b.dataset.tab;
      pintar();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }));

    $$('.seg [data-modo]').forEach((b) => b.addEventListener('click', () => {
      modo = b.dataset.modo;
      pintar();
    }));

    $('#recContenido').addEventListener('click', (e) => {
      const b = e.target.closest('[data-legs]');
      if (!b) return;
      legs = Number(b.dataset.legs) || 3;
      pintar();
    });

    document.addEventListener('click', (e) => {
      const compBtn = e.target.closest('[data-comp]');
      if (compBtn) { comp = compBtn.dataset.comp; pintar(); return; }
      const famBtn = e.target.closest('[data-fam]');
      if (famBtn) { familia = famBtn.dataset.fam; pintar(); return; }
      const sortBtn = e.target.closest('[data-sort]');
      if (sortBtn) { jugadorSort = sortBtn.dataset.sort; pintar(); return; }
      const card = e.target.closest('[data-match-index]');
      if (card) { partidoAbierto = DATA.matches[Number(card.dataset.matchIndex)] ?? null; pintar(); return; }
      if (e.target.closest('#closeSheet') || e.target.id === 'sheet') { partidoAbierto = null; pintar(); }
    });
    document.addEventListener('change', (e) => {
      if (e.target.id === 'mobileMinProb') { minProb = Number(e.target.value) || 0; pintar(); return; }
      const input = e.target.closest('[data-odds]');
      if (!input) return;
      const value = Number(input.value);
      if (!value || value < 1) delete manual[input.dataset.odds];
      else manual[input.dataset.odds] = value;
      localStorage.setItem(`${ODDS_KEY}:${DATA.datosHasta ?? 'unknown'}`, JSON.stringify(manual));
      pintar();
    });
  }

  async function autoAbrir() {
    const guardada = sessionStorage.getItem(SS_KEY) || localStorage.getItem(LS_KEY);
    if (!guardada) return false;
    let clave;
    try {
      clave = await importarClave(guardada);
    } catch {
      sessionStorage.removeItem(SS_KEY);
      localStorage.removeItem(LS_KEY);
      return false;
    }
    try {
      await abrirConClave(clave);
      return true;
    } catch (err) {
      if (err && err.name === 'OperationError') {
        sessionStorage.removeItem(SS_KEY);
        localStorage.removeItem(LS_KEY);
        return false;
      }
      // Red caída con clave recordada: no se borra la clave, solo se avisa.
      mostrarGate('No se pudieron cargar los datos. Comprueba la conexión.');
      return true;
    }
  }

  async function iniciar() {
    iniciarEventos();
    if (!(await autoAbrir())) mostrarGate();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', iniciar);
  else iniciar();
})();
