// server.mjs — Racines (corrigé)
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'change-moi-en-production';

// Les écritures vont dans $DATA_DIR (seul répertoire accessible en écriture
// sur l'hébergement) ; repli sur __dirname en exécution locale.
const DATA_DIR = process.env.DATA_DIR || __dirname;
const DATA_FILE = path.join(DATA_DIR, 'demandes.json');
fs.mkdirSync(DATA_DIR, { recursive: true });

// Le proxy frontal ajoute X-Forwarded-* : on s'en sert pour voir le vrai IP visiteur.
app.set('trust proxy', true);
app.use(express.json({ limit: '100kb' }));

// --- Anti-spam : honeypot + limite mémoire par IP ---
const HONEYPOT_FIELD = 'site_web';
const RATE_MAX = 5;
const RATE_WINDOW_MS = 60 * 60 * 1000;
const rateMap = new Map();
function tropDeDemandes(ip) {
  const now = Date.now();
  const arr = (rateMap.get(ip) || []).filter(t => now - t < RATE_WINDOW_MS);
  if (arr.length >= RATE_MAX) { rateMap.set(ip, arr); return true; }
  arr.push(now);
  rateMap.set(ip, arr);
  return false;
}

// --- Helpers stockage ---
function lireDemandes() {
  try {
    return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch {
    return [];
  }
}
function ecrireDemandes(liste) {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(liste, null, 2), 'utf8');
  fs.renameSync(tmp, DATA_FILE);
}
function nouvelleReference() {
  return 'RAC-' + new Date().getFullYear() + '-' +
    crypto.randomBytes(3).toString('hex').toUpperCase();
}

// --- Protection admin (Basic Auth, comparaison à temps constant) ---
function authAdmin(req, res, next) {
  const header = req.headers.authorization || '';
  const [type, value] = header.split(' ');
  if (type !== 'Basic' || !value) {
    res.set('WWW-Authenticate', 'Basic realm="Admin Racines"');
    return res.status(401).send('Authentification requise');
  }
  const pass = Buffer.from(value, 'base64').toString().split(':')[1] || '';
  // On compare des empreintes SHA-256 : longueurs identiques, pas d'exception.
  const h1 = crypto.createHash('sha256').update(pass).digest();
  const h2 = crypto.createHash('sha256').update(ADMIN_PASSWORD).digest();
  const ok = crypto.timingSafeEqual(h1, h2);
  if (!ok) {
    res.set('WWW-Authenticate', 'Basic realm="Admin Racines"');
    return res.status(401).send('Mot de passe incorrect');
  }
  next();
}

// --- Validation d'une demande ---
function validerDemande(d) {
  const erreurs = [];
  if (!d.nom || typeof d.nom !== 'string' || d.nom.trim().length < 2 || d.nom.trim().length > 80) {
    erreurs.push('nom');
  }
  if (!d.email || typeof d.email !== 'string' ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(d.email.trim())) {
    erreurs.push('email');
  }
  if (d.type !== 'Don' && d.type !== 'Prêt') {
    erreurs.push('type');
  }
  const bornes = d.type === 'Don' ? [1000, 3000] : d.type === 'Prêt' ? [3000, 13000] : null;
  const montant = Number(d.montant);
  if (!bornes || !Number.isInteger(montant) || montant < bornes[0] || montant > bornes[1]) {
    erreurs.push('montant');
  }
  if (!d.raison || typeof d.raison !== 'string' || d.raison.trim().length < 30 || d.raison.trim().length > 1500) {
    erreurs.push('raison');
  }
  if (d.consent !== true) {
    erreurs.push('consent');
  }
  return erreurs;
}

// --- API : enregistrer une demande ---
// La page appelle /api/demande ; on garde aussi /api/demandes pour compatibilité.
app.post(['/api/demande', '/api/demandes'], (req, res) => {
  const d = req.body || {};

  // Honeypot rempli = robot : on répond succès sans rien enregistrer.
  if (d[HONEYPOT_FIELD]) {
    return res.json({ ok: true, ref: nouvelleReference(), message: 'Demande enregistrée.' });
  }

  if (tropDeDemandes(req.ip)) {
    return res.status(429).json({
      ok: false, error: 'rate_limited',
      message: 'Trop de demandes envoyées depuis cette connexion. Réessayez plus tard.'
    });
  }

  const champs = validerDemande(d);
  if (champs.length) {
    return res.status(400).json({
      ok: false, error: 'validation', fields: champs,
      message: 'Certaines informations sont invalides.'
    });
  }

  const ref = nouvelleReference();
  const liste = lireDemandes();
  liste.push({
    id: crypto.randomUUID(),
    ref,
    recuLe: new Date().toISOString(),
    nom: d.nom.trim(),
    prenoms: (d.prenoms || '').trim(),
    email: d.email.trim(),
    type: d.type,
    montant: Number(d.montant),
    raison: d.raison.trim()
  });
  ecrireDemandes(liste);
  res.json({
    ok: true, ref,
    message: 'Demande enregistrée. Nous vous répondrons sous 15 jours après l\'entretien.'
  });
});

// --- API : lister les demandes (protégé) ---
app.get('/api/admin/demandes', authAdmin, (req, res) => {
  res.json(lireDemandes());
});

// --- Page admin minimaliste ---
app.get('/admin', authAdmin, (req, res) => {
  res.type('html').send(`<!doctype html><html lang="fr"><meta charset="utf-8">
<title>Admin Racines</title>
<style>body{font-family:system-ui;padding:24px;max-width:900px;margin:auto}pre{background:#f3ebdd;padding:16px;border-radius:8px;overflow:auto}</style>
<h1>Demandes reçues</h1><div id="c">Chargement…</div>
<script>
fetch('/api/admin/demandes').then(r=>r.json()).then(l=>{
  document.getElementById('c').innerHTML = l.length
    ? '<pre>'+JSON.stringify(l,null,2)+'</pre>'
    : '<p>Aucune demande pour le moment.</p>';
});
</script></html>`);
});

// --- Fichiers statiques (index.html et le reste) ---
// On interdit d'abord le serveur lui-même, sa config et les données stockées :
// sinon express.static rendrait demandes.json (données personnelles) public.
app.use((req, res, next) => {
  const p = req.path;
  if (p === '/start.sh' || p === '/package.json' || p === '/server.mjs' ||
      p === '/demandes.json' || p.startsWith('/data/') || p.startsWith('/node_modules/')) {
    return res.status(404).end();
  }
  next();
});
app.use(express.static(__dirname, { index: 'index.html' }));

// --- Démarrage ---
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Racines démarré sur le port ${PORT} (données : ${DATA_FILE})`);
});
