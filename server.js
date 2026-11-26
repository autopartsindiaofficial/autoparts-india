import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

app.disable('x-powered-by');

app.use('/assets', express.static(path.join(__dirname, 'assets')));

app.get('/assets/accident-damage.png', (_req, res) => {
  res.sendFile(path.join(__dirname, 'accident-damage.png'));
});

app.get('/favicon.ico', (_req, res) => {
  res.sendFile(path.join(__dirname, 'favicon.ico'));
});

app.get('/accident-damage.png', (_req, res) => {
  res.sendFile(path.join(__dirname, 'accident-damage.png'));
});

// Normalize repository path casing variations to canonical URL path
app.use((req, res, next) => {
  if (req.method === 'GET' && /^\/auto-parts-india(\/|$)/i.test(req.path) && !req.path.startsWith('/Auto-parts-india/')) {
    const normalized = req.path.replace(/^\/auto-parts-india\/?/i, '/Auto-parts-india/');
    const queryIndex = req.originalUrl.indexOf('?');
    const query = queryIndex >= 0 ? req.originalUrl.slice(queryIndex) : '';
    return res.redirect(301, normalized + query);
  }
  return next();
});

app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, HOST, () => {
  console.log(`AutoParts India running on http://${HOST}:${PORT}`);
});
