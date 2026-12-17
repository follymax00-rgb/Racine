// server.mjs — Racines
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'change-moi-en-production';
const DATA_FILE = path.join(__dirname, 'demandes.json');

app.use(express.json({ limit: '100kb' }));

// --- Helpers stockage ---
function lireDemandes() {
  try {
    return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch {
    return [];
  }
}
function ecrireDemandes(liste) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(liste, null, 2), 'utf8');
}

// --- Protection admin simple (Basic Auth) ---
function authAdmin(req, res, next) {
  const header = req.headers.authorization || '';
  const [type, value] = header.split(' ');
  if (type !== 'Basic' || !value) {
    res.set('WWW-Authenticate', 'Basic realm="Admin Racines"');
    return res.status(401).send('Authentification requise');
  }
  const [, pass] = Buffer.from(value, 'base64').toString().split(':');
  const ok = crypto.timingSafeEqual(
    Buffer.from(pass || ''),
    Buffer.from(ADMIN_PASSWORD)
  );
  if (!ok) {
    res.set('WWW-Authenticate', 'Basic realm="Admin Racines"');
    return res.status(401).send('Mot de passe incorrect');
  }
  next();
}

// --- API : enregistrer une demande ---
app.post('/api/demandes', (req, res) => {
  const d = req.body || {};
  if (!d.nom || !d.email) {
    return res.status(400).json({ ok: false, erreur: 'Nom et email requis.' });
  }
  const liste = lireDemandes();
  liste.push({
    id: crypto.randomUUID(),
    recuLe: new Date().toISOString(),
    ...d
  });
  ecrireDemandes(liste);
  res.json({ ok: true, message: 'Demande enregistrée. Nous vous répondrons sous 5 jours ouvrés.' });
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

// --- Fichiers statiques (votre index.html et le reste) ---
app.use(express.static(__dirname, { index: 'index.html' }));

// --- Démarrage ---
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Racines démarré sur le port ${PORT}`);
});
