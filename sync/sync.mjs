// Robô do Open Finance: busca contas e transações na Pluggy (Meu Pluggy),
// criptografa tudo com a sua senha e grava em dados.json.
// O app no celular baixa esse arquivo e abre com a mesma senha.
//
// Variáveis (Secrets do GitHub):
//   PLUGGY_CLIENT_ID, PLUGGY_CLIENT_SECRET  -> Dashboard da Pluggy, aba Aplicação
//   PLUGGY_ITEM_IDS                         -> IDs das conexões, separados por vírgula
//   CHAVE_DADOS                             -> a senha que você vai digitar no app
//   DIAS (opcional)                         -> quantos dias para trás buscar (padrão 120)
//
// Teste sem Pluggy: node sync/sync.mjs --exemplo arquivo.json  (criptografa um JSON pronto)

import { writeFile, readFile } from 'node:fs/promises';
import { webcrypto as crypto } from 'node:crypto';

const API = 'https://api.pluggy.ai';
const ITER = 310000;

function b64(buf) { return Buffer.from(buf).toString('base64'); }

async function criptografar(obj, senha) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const base = await crypto.subtle.importKey('raw', enc.encode(senha), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return { v: 1, kdf: 'PBKDF2-SHA256', iter: ITER, alg: 'AES-GCM', salt: b64(salt), iv: b64(iv), ct: b64(ct), geradoEm: obj.geradoEm };
}

async function req(path, apiKey, opts = {}) {
  for (let tent = 1; ; tent++) {
    const r = await fetch(API + path, { ...opts, headers: { 'Content-Type': 'application/json', ...(apiKey ? { 'X-API-KEY': apiKey } : {}), ...(opts.headers || {}) } });
    if (r.ok) return r.json();
    const txt = await r.text();
    if ((r.status === 429 || r.status >= 500) && tent < 4) { await new Promise(s => setTimeout(s, 2000 * tent)); continue; }
    throw new Error(`Pluggy respondeu ${r.status} em ${path.split('?')[0]}: ${txt.slice(0, 300)}`);
  }
}

function dataISO(d) { return d.toISOString().slice(0, 10); }

function limpaConta(a) {
  const cd = a.creditData || {};
  return {
    id: a.id, item: a.itemId, tipo: a.type, subtipo: a.subtype,
    nome: a.marketingName || a.name || '', numero: a.number || '',
    dono: a.owner || '', doc: a.taxNumber || '',
    saldo: a.balance ?? null,
    limite: cd.creditLimit ?? null, disponivel: cd.availableCreditLimit ?? null,
    fecha: cd.balanceCloseDate ? String(cd.balanceCloseDate).slice(0, 10) : null,
    vence: cd.balanceDueDate ? String(cd.balanceDueDate).slice(0, 10) : null,
  };
}

function limpaTx(t, conta) {
  const cc = t.creditCardMetadata || {};
  const tipo = t.type === 'CREDIT' ? 'E' : 'S'; // E = entrou, S = saiu
  return {
    id: t.id, conta: conta.id,
    data: String(t.date || '').slice(0, 10),
    desc: t.description || t.descriptionRaw || '',
    bruto: t.descriptionRaw || '',
    valor: Math.round(Math.abs(Number(t.amountInAccountCurrency ?? t.amount ?? 0)) * 100) / 100, // compra no exterior: valor já em reais
    tipo,
    catPluggy: t.category || '',
    status: t.status || '',
    estab: (t.merchant && (t.merchant.name || t.merchant.businessName)) || '',
    parcela: cc.installmentNumber || null, parcelas: cc.totalInstallments || null,
    final: cc.cardNumber ? String(cc.cardNumber).slice(-4) : '',
    bill: cc.billId || '',
    pix: !!(t.paymentData && (t.paymentData.paymentMethod === 'PIX')),
    de: (t.paymentData && t.paymentData.payer && (t.paymentData.payer.name || '')) || '',
    deDoc: (t.paymentData && t.paymentData.payer && t.paymentData.payer.documentNumber && t.paymentData.payer.documentNumber.value) || '',
    paraDoc: (t.paymentData && t.paymentData.receiver && t.paymentData.receiver.documentNumber && t.paymentData.receiver.documentNumber.value) || '',
    para: (t.paymentData && t.paymentData.receiver && (t.paymentData.receiver.name || '')) || '',
  };
}

async function buscarTudo() {
  const { PLUGGY_CLIENT_ID: id, PLUGGY_CLIENT_SECRET: sec, PLUGGY_ITEM_IDS: itens } = process.env;
  if (!id || !sec || !itens) throw new Error('Faltam os Secrets PLUGGY_CLIENT_ID, PLUGGY_CLIENT_SECRET ou PLUGGY_ITEM_IDS no GitHub.');
  const { apiKey } = await req('/auth', null, { method: 'POST', body: JSON.stringify({ clientId: id.trim(), clientSecret: sec.trim() }) });
  const dias = Number(process.env.DIAS || 120);
  const desde = dataISO(new Date(Date.now() - dias * 864e5));
  const contas = [], transacoes = [], avisos = [];
  for (const item of itens.split(/[,\s]+/).filter(Boolean)) {
    let accs;
    try { accs = await req(`/accounts?itemId=${encodeURIComponent(item)}&pageSize=500`, apiKey); }
    catch (e) { avisos.push(`Conexão ${item.slice(0, 8)}…: ${e.message}`); continue; }
    // pede ao banco uma atualização nova; o resultado chega na próxima rodada do robô
    try { await req(`/items/${encodeURIComponent(item)}`, apiKey, { method: 'PATCH', body: '{}' }); }
    catch (e) { console.log('Atualização forçada não aceita:', String(e.message).slice(0, 120)); }
    try {
      const it = await req(`/items/${encodeURIComponent(item)}`, apiKey);
      if (it && it.status && it.status !== 'UPDATED') avisos.push(`Conexão ${it.connector?.name || item.slice(0, 8)} está como ${it.status}${it.executionStatus ? ' (' + it.executionStatus + ')' : ''}.`);
    } catch { /* só informativo */ }
    const nomeBanco = ((accs.results || []).find(x => x.type === 'BANK') || {}).name || '';
    for (const a of accs.results || []) {
      const conta = limpaConta(a); conta.banco = nomeBanco; contas.push(conta);
      if (a.type === 'CREDIT') {
        try {
          const b = await req(`/bills?accountId=${a.id}&pageSize=500`, apiKey);
          conta.faturas = (b.results || []).map(x => ({ id: x.id, venc: String(x.dueDate || '').slice(0, 10), fecha: x.billClosingDate ? String(x.billClosingDate).slice(0, 10) : null, total: x.totalAmount ?? null, minimo: x.minimumPaymentAmount ?? null }));
        } catch (e) { avisos.push(`Faturas de ${conta.nome}: ${e.message}`); }
      }
      let q = `?accountId=${a.id}&dateFrom=${desde}`;
      for (let pag = 0; pag < 50; pag++) {
        const r = await req('/v2/transactions' + q, apiKey);
        for (const t of r.results || []) transacoes.push(limpaTx(t, conta));
        if (!r.next) break;
        const after = new URLSearchParams(r.next.replace(/^[^?]*\?/, '')).get('after');
        if (!after) break;
        q = `?accountId=${a.id}&dateFrom=${desde}&after=${encodeURIComponent(after)}`;
      }
    }
  }
  return { geradoEm: new Date().toISOString(), desde, contas, transacoes, avisos };
}

const senha = process.env.CHAVE_DADOS;
if (!senha || senha.length < 12) { console.error('Falta o Secret CHAVE_DADOS (mínimo 12 caracteres).'); process.exit(1); }

const i = process.argv.indexOf('--exemplo');
const dados = i > 0 ? JSON.parse(await readFile(process.argv[i + 1], 'utf8')) : await buscarTudo();
dados.geradoEm ||= new Date().toISOString();
await writeFile('dados.json', JSON.stringify(await criptografar(dados, senha)));
console.log(`OK: ${dados.contas.length} contas, ${dados.transacoes.length} transações desde ${dados.desde || '?'}.`);
for (const a of dados.avisos || []) console.log('Aviso:', a);
