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
  const LS_KEY = 'pl_k';
  const SS_KEY = 'pl_k';
  let toastTimer = null;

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
    CLAVE = null;
    DATA = null;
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
    $('#vistaApuestas').hidden = tab !== 'apuestas';
    $$('.seg [data-modo]').forEach((b) => b.classList.toggle('activo', b.dataset.modo === modo));
    $('.seg').hidden = tab !== 'recomendadas';

    if (tab === 'recomendadas') {
      $('#recContenido').innerHTML = modo === 'simples' ? renderSimples(rec) : renderCombinadas(rec);
    } else {
      $('#vistaApuestas').innerHTML = renderApuestas(a);
    }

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
