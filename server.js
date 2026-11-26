import crypto from 'crypto';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

app.disable('x-powered-by');

// Server-side authoritative catalog (amounts in INR)
const SERVICE_PLANS = Object.freeze({
  inquiry_booking: {
    id: 'inquiry_booking',
    name: 'Parts & Salvage Inquiry Booking',
    nameHi: 'पार्ट्स और वाहन जांच बुकिंग',
    amountInr: 99,
    description: 'Priority dealer callback and verified parts availability check across India.',
  },
  dealer_pass: {
    id: 'dealer_pass',
    name: 'Dealer Access Pass',
    nameHi: 'डीलर एक्सेस पास',
    amountInr: 199,
    description: 'Direct access to total-loss, flood, and accident vehicle salvage alerts.',
  },
  dealer_pro_299: {
    id: 'dealer_pro_299',
    name: 'Annual Pro Dealer Pass',
    nameHi: 'वार्षिक प्रो डीलर पास',
    amountInr: 299,
    description: 'Full 1-year priority access to total-loss vehicles, salvage leads, and verified spare parts dealers.',
  },
  featured_listing: {
    id: 'featured_listing',
    name: 'Featured Vehicle / Parts Listing',
    nameHi: 'फीचर्ड वाहन / पार्ट्स लिस्टिंग',
    amountInr: 499,
    description: 'Promote your vehicle or spare parts listing to verified buyers across India.',
  },
});

const MAX_CUSTOM_AMOUNT_INR = 500000;
const MIN_CUSTOM_AMOUNT_INR = 1;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const PHONE_REGEX = /^[0-9]{10}$/;
const RZP_ORDER_ID_REGEX = /^order_[A-Za-z0-9]{6,40}$/;
const RZP_PAYMENT_ID_REGEX = /^pay_[A-Za-z0-9]{6,40}$/;
const HEX_SIGNATURE_REGEX = /^[a-f0-9]{64}$/i;

// Bounded in-memory log of orders created in this server process for verification lookup
const orderStore = new Map();
const MAX_STORED_ORDERS = 500;

function getRazorpayCredentials() {
  const keyId = (process.env.RAZORPAY_KEY_ID || '').trim();
  const keySecret = (process.env.RAZORPAY_KEY_SECRET || '').trim();
  const webhookSecret = (process.env.RAZORPAY_WEBHOOK_SECRET || '').trim();
  return {
    keyId,
    keySecret,
    webhookSecret,
    configured: Boolean(keyId && keySecret),
  };
}

function storeOrderRecord(orderId, record) {
  if (orderStore.size >= MAX_STORED_ORDERS) {
    const oldestKey = orderStore.keys().next().value;
    if (oldestKey) orderStore.delete(oldestKey);
  }
  orderStore.set(orderId, record);
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a.toLowerCase(), 'utf8');
  const bufB = Buffer.from(b.toLowerCase(), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// Webhook endpoint uses raw body for signature verification
app.post(
  '/api/razorpay/webhook',
  express.raw({ type: 'application/json', limit: '64kb' }),
  (req, res) => {
    const { webhookSecret } = getRazorpayCredentials();
    if (!webhookSecret) {
      return res.status(503).json({ error: 'Webhook is not configured' });
    }

    const receivedSignature = req.get('x-razorpay-signature') || '';
    if (!HEX_SIGNATURE_REGEX.test(receivedSignature)) {
      return res.status(400).json({ error: 'Invalid webhook signature format' });
    }

    const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from('');
    const expectedSignature = crypto
      .createHmac('sha256', webhookSecret)
      .update(rawBody)
      .digest('hex');

    if (!timingSafeHexEqual(expectedSignature, receivedSignature)) {
      return res.status(401).json({ error: 'Invalid webhook signature' });
    }

    try {
      const event = JSON.parse(rawBody.toString('utf8'));
      const orderId = event?.payload?.payment?.entity?.order_id;
      if (orderId && orderStore.has(orderId) && event?.event === 'payment.captured') {
        const existing = orderStore.get(orderId);
        orderStore.set(orderId, { ...existing, status: 'captured', updatedAt: new Date().toISOString() });
      }
    } catch {
      return res.status(400).json({ error: 'Invalid JSON payload' });
    }

    return res.json({ status: 'ok' });
  }
);

app.use(express.json({ limit: '16kb' }));

const GITHUB_PAGES_ORIGIN_REGEX = /^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.github\.io$/i;
const DEFAULT_ALLOWED_ORIGINS = new Set(['https://autoparts-india.ai.studio']);

function isAllowedCorsOrigin(origin) {
  if (!origin || typeof origin !== 'string') return false;
  if (GITHUB_PAGES_ORIGIN_REGEX.test(origin) || DEFAULT_ALLOWED_ORIGINS.has(origin)) return true;
  const configuredOrigins = (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  return configuredOrigins.includes(origin);
}

app.use('/api/razorpay', (req, res, next) => {
  const origin = req.get('origin');
  if (origin && isAllowedCorsOrigin(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  }
  if (req.method === 'OPTIONS') {
    return res.sendStatus(204);
  }
  return next();
});

// Public catalog & configuration status (never exposes RAZORPAY_KEY_SECRET)
app.get('/api/razorpay/plans', (_req, res) => {
  res.json({ plans: Object.values(SERVICE_PLANS) });
});

app.get('/api/razorpay/config', (_req, res) => {
  const { keyId, configured } = getRazorpayCredentials();
  res.json({
    configured,
    keyId: configured ? keyId : null,
  });
});

// Create a Razorpay order strictly on the server
app.post('/api/razorpay/create-order', async (req, res) => {
  const { keyId, keySecret, configured } = getRazorpayCredentials();
  if (!configured) {
    return res.status(503).json({
      error: 'Online payment gateway is being activated. Please try again shortly or contact autopartsindia7@gmail.com.',
    });
  }

  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const planId = typeof body.planId === 'string' ? body.planId.trim() : '';
  const customerName = typeof body.name === 'string' ? body.name.trim().slice(0, 80) : '';
  const customerEmail = typeof body.email === 'string' ? body.email.trim().slice(0, 120) : '';
  const customerPhone = typeof body.phone === 'string' ? body.phone.replace(/\D/g, '').slice(-10) : '';
  const noteText = typeof body.note === 'string' ? body.note.trim().slice(0, 140) : '';

  if (customerName.length < 2) {
    return res.status(400).json({ error: 'Please enter your full name.' });
  }
  if (!EMAIL_REGEX.test(customerEmail)) {
    return res.status(400).json({ error: 'Please enter a valid email address.' });
  }
  if (!PHONE_REGEX.test(customerPhone)) {
    return res.status(400).json({ error: 'Please enter a valid 10-digit Indian mobile number.' });
  }

  let amountInr = 0;
  let planName = '';

  if (planId === 'custom') {
    const parsed = Number(body.customAmount);
    if (
      !Number.isFinite(parsed) ||
      !Number.isInteger(parsed) ||
      parsed < MIN_CUSTOM_AMOUNT_INR ||
      parsed > MAX_CUSTOM_AMOUNT_INR
    ) {
      return res.status(400).json({
        error: `Please enter a whole rupee amount between ₹${MIN_CUSTOM_AMOUNT_INR} and ₹${MAX_CUSTOM_AMOUNT_INR.toLocaleString('en-IN')}.`,
      });
    }
    amountInr = parsed;
    planName = 'AutoParts India Custom Payment';
  } else if (Object.prototype.hasOwnProperty.call(SERVICE_PLANS, planId)) {
    const plan = SERVICE_PLANS[planId];
    amountInr = plan.amountInr;
    planName = plan.name;
  } else {
    return res.status(400).json({ error: 'Please select a valid payment option.' });
  }

  const amountPaise = amountInr * 100;
  const receipt = `api_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;

  try {
    const authToken = Buffer.from(`${keyId}:${keySecret}`, 'utf8').toString('base64');
    const rzpResponse = await fetch('https://api.razorpay.com/v1/orders', {
      method: 'POST',
      headers: {
        Authorization: `Basic ${authToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        amount: amountPaise,
        currency: 'INR',
        receipt,
        notes: {
          service: planName,
          customer_name: customerName,
          customer_email: customerEmail,
          customer_phone: customerPhone,
          reference: noteText || 'website-checkout',
        },
      }),
    });

    const rzpData = await rzpResponse.json().catch(() => null);

    if (!rzpResponse.ok || !rzpData || !rzpData.id) {
      console.error('Razorpay order creation failed with status:', rzpResponse.status);
      return res.status(502).json({
        error: 'Unable to initialize payment right now. Please verify Razorpay account keys or try again.',
      });
    }

    storeOrderRecord(rzpData.id, {
      orderId: rzpData.id,
      receipt,
      amountInr,
      amountPaise,
      planName,
      customerName,
      customerEmail,
      status: 'created',
      createdAt: new Date().toISOString(),
    });

    return res.json({
      orderId: rzpData.id,
      amount: rzpData.amount,
      currency: rzpData.currency || 'INR',
      keyId,
      planName,
      receipt,
    });
  } catch (err) {
    console.error('Error creating Razorpay order:', err instanceof Error ? err.message : 'Unknown error');
    return res.status(502).json({
      error: 'Could not reach Razorpay payment service. Please try again.',
    });
  }
});

// Verify Razorpay payment signature strictly on the server via HMAC-SHA256
app.post('/api/razorpay/verify-payment', (req, res) => {
  const { keySecret, configured } = getRazorpayCredentials();
  if (!configured) {
    return res.status(503).json({ error: 'Payment verification is unavailable.' });
  }

  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const orderId = typeof body.razorpay_order_id === 'string' ? body.razorpay_order_id.trim() : '';
  const paymentId = typeof body.razorpay_payment_id === 'string' ? body.razorpay_payment_id.trim() : '';
  const signature = typeof body.razorpay_signature === 'string' ? body.razorpay_signature.trim() : '';

  if (
    !RZP_ORDER_ID_REGEX.test(orderId) ||
    !RZP_PAYMENT_ID_REGEX.test(paymentId) ||
    !HEX_SIGNATURE_REGEX.test(signature)
  ) {
    return res.status(400).json({ error: 'Invalid payment verification parameters.' });
  }

  const expectedSignature = crypto
    .createHmac('sha256', keySecret)
    .update(`${orderId}|${paymentId}`)
    .digest('hex');

  if (!timingSafeHexEqual(expectedSignature, signature)) {
    return res.status(400).json({ verified: false, error: 'Payment signature verification failed.' });
  }

  const existing = orderStore.get(orderId);
  const verifiedAt = new Date().toISOString();
  if (existing) {
    orderStore.set(orderId, {
      ...existing,
      paymentId,
      status: 'verified',
      verifiedAt,
    });
  }

  return res.json({
    verified: true,
    orderId,
    paymentId,
    planName: existing?.planName || 'AutoParts India Payment',
    amountInr: existing?.amountInr || null,
    receipt: existing?.receipt || null,
    verifiedAt,
  });
});

// Return JSON 404 for unknown API paths
app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'API route not found' });
});

// Serve static assets securely
app.use('/assets', express.static(path.join(__dirname, 'assets')));

// Fallback for root-level image referenced under assets/ in index.html
app.get('/assets/accident-damage.png', (_req, res) => {
  res.sendFile(path.join(__dirname, 'accident-damage.png'));
});

app.get('/favicon.ico', (_req, res) => {
  res.sendFile(path.join(__dirname, 'favicon.ico'));
});

app.get('/accident-damage.png', (_req, res) => {
  res.sendFile(path.join(__dirname, 'accident-damage.png'));
});

// Normalize repository path casing variations to match the canonical Razorpay-registered URL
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
