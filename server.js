/** 
 * KanBooster Secure API Server
 * All sensitive keys stay here — never exposed to browser
 */

require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');
const ws = require('ws');

const app = express();
app.set('trust proxy', 1);
const PORT = process.env.PORT || 3000;

// ============================================
// SUPABASE (server-side only)
// ============================================
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY,
  {
    realtime: { transport: ws }
  }
);
// ============================================
// SECURITY MIDDLEWARE
// ============================================

// Helmet — sets secure HTTP headers
app.use(helmet({
  contentSecurityPolicy: {
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: [
      "'self'",
      "'unsafe-inline'",
      "https://checkout.flutterwave.com",
      "https://cdn.jsdelivr.net",
      "https://fonts.googleapis.com",
      "https://js.paystack.co",
    ],
    scriptSrcAttr: ["'unsafe-inline'"],
    styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
    fontSrc: ["'self'", "https://fonts.gstatic.com"],
    frameSrc: [
      "https://checkout.flutterwave.com",
      "https://checkout-v3-ui-prod.f4b-flutterwave.com",
      "https://www.youtube.com",
      "https://www.youtube-nocookie.com",
      "https://drive.google.com",
      "https://js.paystack.co",
      "https://checkout.paystack.com",
    ],
connectSrc: [
  "'self'",
  "https://checkout.flutterwave.com",
  "https://api.flutterwave.com",
  "https://api.ravepay.co",
  "https://api.paystack.co",
  "https://js.paystack.co",
],
    imgSrc: ["'self'", "data:", "https:"],
  }
  }
}));

// CORS — only allow your domain
const allowedOrigins = [
  `http://localhost:${PORT}`,
  `https://localhost:${PORT}`,
  'https://www.kanbooster.website',
  'https://kanbooster.website',
  'http://www.kanbooster.website',
  'http://kanbooster.website',
].filter(Boolean);

app.use(cors({
  origin: function(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else if (/^http:\/\/192\.168\.\d+\.\d+(:\d+)?$/.test(origin)) {
      // Allow requests from the local Omada portal page (any 192.168.x.x address)
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true
}));

app.use(express.json({
  limit: '10kb',
  verify: (req, res, buf) => { req.rawBody = buf; },
})); // limit body size
app.use(express.urlencoded({ extended: true, limit: '10kb' }));

// ============================================
// RATE LIMITING
// ============================================

// General API limiter
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 300,
  message: { error: 'Too many requests. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// Strict limiter for purchase flow
const purchaseLimiter = rateLimit({
  windowMs: 10 * 60 * 1000, // 10 minutes
  max: 10,
  message: { error: 'Too many purchase attempts. Please wait 10 minutes.' },
  keyGenerator: (req) => req.ip + (req.body?.phone || ''),
});

// Admin login limiter — very strict
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: { error: 'Too many login attempts. Try again in 15 minutes.' },
  skipSuccessfulRequests: true,
});

app.use('/api/', apiLimiter);

// ============================================
// SERVE STATIC FILES
// ============================================
app.use(express.static(path.join(__dirname), {
  index: false,
  setHeaders: (res, filePath) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    if (filePath.endsWith('.mp4')) {
      res.setHeader('Content-Type', 'video/mp4');
      res.setHeader('Accept-Ranges', 'bytes');
      // Don't block video from being used in same-origin page
    } else {
      res.setHeader('X-Frame-Options', 'DENY');
    }
  }
}));

// ============================================
// INPUT VALIDATION HELPERS
// ============================================


function normalizeSiteName(s) {
  return (s || '').toLowerCase().replace(/\s+/g, '');
}


function sanitizeString(str, maxLen = 200) {
  if (!str || typeof str !== 'string') return '';
  return str.trim().substring(0, maxLen).replace(/[<>\"']/g, '');
}

function isValidPhone(phone) {
  return /^(0|234|\+234)[789][01]\d{8}$/.test(phone.replace(/[\s\-().]/g, ''));
}

function isValidIdentifier(code) {
  return /^[A-Za-z0-9_-]{10,30}$/.test(code);
}

// ============================================
// PUBLIC API ROUTES
// ============================================


app.get('/api/faqs', async (req, res) => {
  try {
    const { data, error } = await supabase.from('faqs')
      .select('s_n, faq, answer, link')
      .order('s_n', { ascending: true });
    if (error) throw error;
    res.json({ faqs: data || [] });
  } catch(e) {
    res.status(500).json({ faqs: [] });
  }
});


// Get active products + site prices
app.get('/api/products', async (req, res) => {
  try {
    const siteName = sanitizeString(req.query.site || '', 50);
    if (!siteName) return res.json({ products: [], requires_site: true });

    const { data, error } = await supabase
  .from('site_prices')
  .select('id, product_id, site_name, price, name, status')
  .ilike('site_name', siteName)
  .eq('status', 'active')
  .order('price', { ascending: true });

    if (error) throw error;

    const result = (data || []).map(p => ({
      product_id: p.product_id,
      name: p.name,
      price: p.price,
      effective_price: p.price,
      status: p.status
    }));

    res.json({ products: result });
  } catch(e) {
    console.error('GET /api/products error:', e);
    res.status(500).json({ error: 'Failed to load products' });
  }
});



// ============================================
// VOUCHER BALANCE LINK TRACKING
// ============================================
app.options('/api/save-balance-link', (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.sendStatus(204);
});

app.post('/api/save-balance-link', async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  try {
    const voucherCode = sanitizeString(req.body.voucher_code || '', 30);
    const balancePath = sanitizeString(req.body.balance_url || '', 500);
    const siteName = normalizeSiteName(sanitizeString(req.body.site_name || '', 50));
    if (!voucherCode || !balancePath) {
      return res.status(400).json({ error: 'Missing fields' });
    }

      // must be a path on the site itself (starts with one "/", no "@", no backslash, no spaces)
    if (balancePath.charAt(0) !== '/' || balancePath.charAt(1) === '/' || /[@\\\s]/.test(balancePath)) {
      return res.status(400).json({ error: 'Invalid balance path' });
    }
    await supabase.from('voucher_balance_links').insert({
      voucher_code: voucherCode,
      balance_url: balancePath,
      site_name: siteName,
      updated_at: new Date().toISOString(),
    });
    res.json({ success: true });
  } catch(e) {
    console.error('save-balance-link error:', e);
    res.status(500).json({ error: 'Failed to save' });
  }
});

app.post('/api/get-balance-link', async (req, res) => {
  try {
    const voucherCode = sanitizeString(req.body.voucher_code || '', 30);
    const confirmedSite = normalizeSiteName(sanitizeString(req.body.site_name || '', 50));
    if (!voucherCode) return res.status(400).json({ error: 'Voucher code required' });
    if (!confirmedSite) return res.json({ found: false, error: 'site_required' });

    const { data: links } = await supabase.from('voucher_balance_links')
      .select('balance_url, updated_at')
      .eq('voucher_code', voucherCode)
      .order('updated_at', { ascending: false })
      .limit(1);

    const link = links && links[0];
    if (!link) return res.json({ found: false });

    const { data: config } = await supabase.from('site_balance_config')
      .select('balance_url')
      .eq('site_name', confirmedSite)
      .single();

    if (!config) return res.json({ found: false, error: 'site_config_missing' });

    if (!link.balance_url) {
      return res.json({ found: false, error: 'no_balance_url' });
    }
    const fullUrl = config.balance_url.replace(/\/$/, '') + link.balance_url;
    res.json({ found: true, balance_url: fullUrl, updated_at: link.updated_at });
  } catch(e) {
    res.json({ found: false });
  }
});


app.post('/api/get-balance-links', async (req, res) => {
  try {
    const voucherCode = sanitizeString(req.body.voucher_code || '', 30);
    const confirmedSite = normalizeSiteName(sanitizeString(req.body.site_name || '', 50));
    if (!voucherCode) return res.status(400).json({ error: 'Voucher code required' });
    if (!confirmedSite) return res.json({ found: false, error: 'site_required' });

    const { data: links } = await supabase.from('voucher_balance_links')
      .select('balance_url, updated_at')
      .eq('voucher_code', voucherCode)
      .order('updated_at', { ascending: false });

    if (!links || !links.length) return res.json({ found: false });

    const { data: config } = await supabase.from('site_balance_config')
      .select('balance_url')
      .eq('site_name', confirmedSite)
      .single();

    if (!config) return res.json({ found: false, error: 'site_config_missing' });

    const entries = links
      .filter(l => l.balance_url)
      .map(l => ({
        updated_at: l.updated_at,
        balance_url: config.balance_url.replace(/\/$/, '') + l.balance_url,
      }));

    res.json({ found: entries.length > 0, entries });
  } catch(e) {
    res.json({ found: false });
  }
});


// Validate site name
app.post('/api/validate-site', async (req, res) => {
  try {
    const siteName = sanitizeString(req.body.site_name || '', 50);
    if (!siteName) return res.json({ valid: false });

    const { data } = await supabase
      .from('settings')
      .select('setting_value')
      .eq('setting_name', 'site_names')
      .single();

    const validSites = data
      ? data.setting_value.split(',').map(s => s.trim().toLowerCase().replace(/\s+/g, ''))
      : [];

    const siteClean = siteName.toLowerCase().replace(/\s+/g, '');
    res.json({ valid: validSites.includes(siteClean) });
  } catch(e) {
  console.error('validate-site error:', e);
  res.status(500).json({ error: e.message });
}
});


// Lodge list for the dropdowns. Setting "site_lodges" looks like:
//   site1:Sunset Lodge,site1:Palm Lodge,site2:Hill Lodge
// Every lodge must point at a site that exists in "site_names".
async function loadLodgeList() {
  const { data: sitesRow } = await supabase.from('settings')
    .select('setting_value').eq('setting_name', 'site_names').single();
  const { data: lodgeRow } = await supabase.from('settings')
    .select('setting_value').eq('setting_name', 'site_lodges').single();
  if (!sitesRow || !lodgeRow || !lodgeRow.setting_value) return [];

  const validSites = new Map(
    sitesRow.setting_value.split(',').map(x => x.trim()).filter(Boolean)
      .map(x => [x.toLowerCase().replace(/\s+/g, ''), x])
  );
  const out = [];
  for (const entry of lodgeRow.setting_value.split(/[,\n]/)) {
    const i = entry.indexOf(':');
    if (i < 1) continue;
    const site  = sanitizeString(entry.slice(0, i), 50);
    const lodge = sanitizeString(entry.slice(i + 1), 100);
    if (!site || !lodge) continue;
    const real = validSites.get(site.toLowerCase().replace(/\s+/g, ''));
    if (!real) continue; // ignore lodges that point at an unknown site
    out.push({ site: real, lodge, label: real + ': ' + lodge });
  }
  return out;
}

app.get('/api/lodges', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    res.json({ lodges: await loadLodgeList() });
  } catch (e) {
    res.json({ lodges: [] }); // pages fall back to the old site name box
  }
});

// Get list of valid site names
app.get('/api/sites', async (req, res) => {
  try {
    const { data } = await supabase
      .from('settings')
      .select('setting_value')
      .eq('setting_name', 'site_names')
      .single();

    const sites = data
      ? data.setting_value.split(',').map(s => s.trim()).filter(Boolean)
      : [];

    res.json({ sites });
  } catch(e) {
    res.status(500).json({ error: 'Could not load sites' });
  }
});



// Check stock
app.post('/api/check-stock', async (req, res) => {
  try {
    const productId = parseInt(req.body.product_id);
    const siteName = sanitizeString(req.body.site_name || '', 50).replace(/\s+/g, '');

    if (!productId || !siteName) return res.json({ in_stock: false });

    const { count } = await supabase
      .from('codes')
      .select('*', { count: 'exact', head: true })
      .eq('product_id', String(productId))
      .eq('status', 'unused')
      .ilike('site_name', siteName);

    res.json({ in_stock: (count || 0) > 0, count: count || 0 });
  } catch(e) {
    res.status(500).json({ error: 'Stock check failed' });
  }
});


app.post('/api/check-customer', purchaseLimiter, async (req, res) => {
  try {
    const phone = sanitizeString(req.body.phone || '', 15);
    const siteName = sanitizeString(req.body.site_name || '', 50).replace(/\s+/g,'').toLowerCase();
    if (!isValidPhone(phone)) return res.status(400).json({ error: 'Invalid phone number' });

    const { data: existing } = await supabase
      .from('customer_register').select('id').eq('phone', phone).single();

    if (existing) return res.json({ is_new: false });

    // New customer — caller must collect lodge_name next, then call /api/register-customer
    return res.json({ is_new: true });
  } catch(e) {
    res.status(500).json({ error: 'Check failed' });
  }
});

app.post('/api/register-customer', purchaseLimiter, async (req, res) => {
  try {
    const phone = sanitizeString(req.body.phone || '', 15);
    const siteName = sanitizeString(req.body.site_name || '', 50).replace(/\s+/g,'').toLowerCase();
    const lodgeName = sanitizeString(req.body.lodge_name || '', 100);
    if (!isValidPhone(phone)) return res.status(400).json({ error: 'Invalid phone number' });
    if (!lodgeName) return res.status(400).json({ error: 'Lodge name required' });

    await supabase.from('customer_register').upsert({
      phone, site_name: siteName, lodge_name: lodgeName,
      source: 'auto', updated_at: new Date().toISOString(),
    }, { onConflict: 'phone' });

    res.json({ success: true });
  } catch(e) {
    res.status(500).json({ error: 'Registration failed' });
  }
});


// Pre-fetch: generate a bank account speculatively at site validation time.
// The identifier is reserved here; /api/create-transaction will link phone+product later.
app.post('/api/create-transaction-prefetch', async (req, res) => {
  try {
    const siteName = sanitizeString(req.body.site_name || '', 50).replace(/\s+/g, '').toLowerCase();
    const prefetchId = sanitizeString(req.body.prefetch_id || '', 30);

    if (!siteName || !isValidIdentifier(prefetchId)) {
      return res.status(400).json({ error: 'Invalid prefetch params' });
    }

    // Use a placeholder phone/amount — the real values come later at create-transaction
    // We just want Flutterwave to warm up the account
    const PLACEHOLDER_PHONE = '08000000000';
    const PLACEHOLDER_AMOUNT = 500; // smallest typical amount; will be replaced

    const https = require('https');
    const payload = JSON.stringify({
      tx_ref: prefetchId,
      amount: PLACEHOLDER_AMOUNT,
      currency: 'NGN',
      email: 'customer@kanbooster.website',
      phone_number: PLACEHOLDER_PHONE,
      fullname: 'KanBooster Customer',
      is_permanent: false,
    });

    const bankAccount = await new Promise((resolve, reject) => {
      const options = {
        hostname: 'api.flutterwave.com',
        path: '/v3/charges?type=bank_transfer',
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${process.env.FLW_SECRET_KEY}`,
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
        },
      };
      const r = https.request(options, (response) => {
        let data = '';
        response.on('data', chunk => data += chunk);
        response.on('end', () => {
          try { resolve(JSON.parse(data)); }
          catch(e) { reject(new Error('Invalid FLW response')); }
        });
      });
      r.on('error', reject);
      r.write(payload);
      r.end();
    });

    if (bankAccount.status !== 'success') {
      return res.status(400).json({ error: bankAccount.message || 'Prefetch failed' });
    }

const meta = bankAccount.meta?.authorization;
    console.log('FLW FULL META:', JSON.stringify(bankAccount.meta, null, 2));
    res.json({
      success: true,
      bank_name: meta?.transfer_bank || meta?.bank_name || '',
      account_number: meta?.transfer_account || '',
      account_name: meta?.account_name || 'KanBooster Payment',
      amount: meta?.transfer_amount || PLACEHOLDER_AMOUNT,
      note: meta?.transfer_note || '',
      expires_at: meta?.transfer_expires_at || '',
    });

  } catch(e) {
    console.error('prefetch error:', e);
    res.status(500).json({ error: e.message });
  }
});

// Create transaction (purchase initiation)
app.post('/api/create-transaction', purchaseLimiter, async (req, res) => {
  try {
    const phone = sanitizeString(req.body.phone || '', 15);
    const siteName = sanitizeString(req.body.site_name || '', 50).replace(/\s+/g, '').toLowerCase();
    const productId = parseInt(req.body.product_id);
    const identifierCode = sanitizeString(req.body.identifier_code || '', 30);
    const lodgeAsked = sanitizeString(req.body.lodge_name || '', 100);

    // Validate inputs
    if (!isValidPhone(phone)) return res.status(400).json({ error: 'Invalid phone number' });
    if (!productId) return res.status(400).json({ error: 'Invalid product' });
    if (!isValidIdentifier(identifierCode)) return res.status(400).json({ error: 'Invalid identifier' });

    // Validate site
    const { data: sitesSetting } = await supabase
      .from('settings').select('setting_value').eq('setting_name', 'site_names').single();
    const validSites = sitesSetting
      ? sitesSetting.setting_value.split(',').map(s => s.trim().toLowerCase().replace(/\s+/g,''))
      : [];
    if (!validSites.includes(siteName)) return res.status(400).json({ error: 'Invalid site name' });

    // Check stock
    const { count } = await supabase.from('codes')
      .select('*', { count: 'exact', head: true })
      .eq('product_id', String(productId))
      .eq('status', 'unused')
      .ilike('site_name', siteName);
    if (!count || count === 0) return res.status(400).json({ error: 'Out of stock' });

    // Get price
    const { data: spProduct } = await supabase
  .from('site_prices')
  .select('price, name')
  .eq('product_id', String(productId))
  .ilike('site_name', siteName)
  .eq('status', 'active')
  .single();
if (!spProduct) return res.status(400).json({ error: 'Product not found for this site' });

const finalPrice = parseInt(spProduct.price);
const product = { name: spProduct.name, price: finalPrice };

    // Check for duplicate identifier
    const { data: existing } = await supabase
      .from('web_transactions').select('id').eq('payment_code', identifierCode).single();
    if (existing) return res.status(400).json({ error: 'Identifier already used' });


    // Lodge for THIS purchase: the one picked in the dropdown (it must really belong to this site),
    // otherwise the lodge the customer was registered with.
    let lodgeName = '';
    try {
      if (lodgeAsked) {
        const lodges = await loadLodgeList();
        const hit = lodges.find(l => l.lodge === lodgeAsked && l.site.toLowerCase().replace(/\s+/g, '') === siteName);
        if (hit) lodgeName = hit.lodge;
      }
      if (!lodgeName) {
        const { data: reg } = await supabase.from('customer_register')
          .select('lodge_name').eq('phone', phone).single();
        if (reg && reg.lodge_name) lodgeName = reg.lodge_name;
      }
    } catch (e) { /* the lodge is optional; never block a purchase because of it */ }
    
    // Insert transaction
    const { data, error } = await supabase.from('web_transactions').insert({
      timestamp: new Date().toISOString(),
      product_id: String(productId),
      amount: String(finalPrice),
      payment_code: identifierCode,
      status: 'pending',
      site_name: siteName,
      lodge_name: lodgeName,
      voucher_code: '',
      sent: 'undelivered',
      check_count: 0,
      phone: phone,
      recipient_phone: phone,
      device_id: sanitizeString(req.body.device_id || '', 100),
      delivery_method: 'web',
      browser_name: sanitizeString(req.body.browser_name || '', 40),
      product_name: product.name,
    }).select().single();

    if (error) throw error;

    res.json({
      success: true,
      identifier: identifierCode,
      amount: finalPrice,
      product_name: product.name,
      flw_public_key: process.env.FLW_PUBLIC_KEY,
      pstk_public_key: process.env.PAYSTACK_PUBLIC_KEY,
    });
  } catch(e) {
    console.error('create-transaction error:', e);
    res.status(500).json({ error: 'Failed to create transaction' });
  }
});


// Get Flutterwave temp bank account for direct bank transfer
app.post('/api/get-bank-account', async (req, res) => {
  try {
    const identifierCode = sanitizeString(req.body.identifier_code || '', 30);
    const phone = sanitizeString(req.body.phone || '', 15);
    const amount = parseInt(req.body.amount);
    const email = 'customer@kanbooster.website';

    if (!identifierCode || !phone || !amount) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    // Respect the on/off switch in Settings (missing row = on)
    const { data: flwFlag } = await supabase.from('settings')
      .select('setting_value').eq('setting_name', 'flutterwave_enabled').single();
    if (flwFlag && String(flwFlag.setting_value).trim().toLowerCase() === 'off') {
      return res.status(400).json({ error: 'Flutterwave is currently unavailable' });
    }
    const https = require('https');
    const payload = JSON.stringify({
      tx_ref: identifierCode,
      amount: amount,
      currency: 'NGN',
      email: email,
      phone_number: phone,
      fullname: 'KanBooster Customer',
      is_permanent: false,
    });

    const bankAccount = await new Promise((resolve, reject) => {
      const options = {
        hostname: 'api.flutterwave.com',
        path: '/v3/charges?type=bank_transfer',
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${process.env.FLW_SECRET_KEY}`,
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
        },
      };

      const r = https.request(options, (response) => {
        let data = '';
        response.on('data', chunk => data += chunk);
        response.on('end', () => {
          try { resolve(JSON.parse(data)); }
          catch(e) { reject(new Error('Invalid response from Flutterwave')); }
        });
      });
      r.on('error', reject);
      r.write(payload);
      r.end();
    });

    if (bankAccount.status !== 'success') {
      console.error('FLW bank account error:', bankAccount);
      return res.status(400).json({ error: bankAccount.message || 'Could not generate bank account' });
    }

    const meta = bankAccount.meta?.authorization;
res.json({
  success: true,
  bank_name: meta?.transfer_bank || '',
  account_number: meta?.transfer_account || '',
  account_name: meta?.transfer_note || 'KanBooster Payment',
  amount: parseFloat(meta?.transfer_amount || amount).toFixed(2),
  note: meta?.transfer_note || '',
  expires_at: meta?.account_expiration || '',
});
  } catch(e) {
    console.error('get-bank-account error:', e);
    res.status(500).json({ error: e.message });
  }
});

// ============================================
// BACHS (hosted checkout, bank transfer)
// ============================================

// Customer taps "Bachs" tab -> we create a Bachs payment page and hand back its link
// remembers each purchase's Bachs account so reopening the tab doesn't create a second one
const bachsAccountCache = new Map();
app.post('/api/get-bachs-checkout', async (req, res) => {
  try {
    const https = require('https');
    const identifierCode = sanitizeString(req.body.identifier_code || '', 30);
    if (!isValidIdentifier(identifierCode)) return res.status(400).json({ error: 'Invalid identifier' });

    const secretKey = process.env.BACHS_SECRET_KEY;
    if (!secretKey) return res.status(500).json({ error: 'Bachs is not configured' });

    // On/off switch (Admin -> Settings -> bachs_enabled)
    const { data: flag } = await supabase.from('settings')
      .select('setting_value').eq('setting_name', 'bachs_enabled').single();
    if (!flag || String(flag.setting_value).trim().toLowerCase() !== 'on') {
      return res.status(400).json({ error: 'Bachs payments are currently unavailable' });
    }

    // The amount always comes from our database, never from the browser
    const { data: txn } = await supabase.from('web_transactions')
      .select('amount, status').eq('payment_code', identifierCode).single();
    if (!txn) return res.status(404).json({ error: 'Transaction not found' });
    if (!['pending', 'confirmed'].includes(txn.status)) {
      return res.status(400).json({ error: 'This transaction can no longer be paid' });
    }

    // Same purchase opened twice (tab switch, reload): reuse the account we already have
    if (bachsAccountCache.has(identifierCode)) {
      return res.json({ success: true, ...bachsAccountCache.get(identifierCode) });
    }

    const host = secretKey.startsWith('sk_live_') ? 'api.bachs.io' : 'sandbox-api.bachs.io';
    const bachsCall = (method, apiPath, bodyObj, idemKey) => new Promise((resolve, reject) => {
      const payload = bodyObj ? JSON.stringify(bodyObj) : null;
      const headers = { 'Authorization': `Bearer ${secretKey}`, 'Content-Type': 'application/json' };
      if (payload) headers['Content-Length'] = Buffer.byteLength(payload);
      if (idemKey) headers['Idempotency-Key'] = idemKey;
      const r = https.request({ hostname: host, path: apiPath, method, headers }, (response) => {
        let d = '';
        response.on('data', c => d += c);
        response.on('end', () => {
          try { resolve({ status: response.statusCode, body: JSON.parse(d) }); }
          catch (e) { reject(new Error('Invalid response from Bachs')); }
        });
      });
      r.setTimeout(15000, () => r.destroy(new Error('Bachs request timed out')));
      r.on('error', reject);
      if (payload) r.write(payload);
      r.end();
    });

    // 1) create the session (custom mode = we show the account ourselves)
    const created = await bachsCall('POST', '/v1/checkout-sessions', {
      ui_mode: 'custom',
      pricing: { currency: 'NGN', amount: Number(txn.amount).toFixed(2) },
      reference: identifierCode,
      customer: { email: identifierCode.toLowerCase() + '@kanbooster.website', name: 'KanBooster Customer' },
      metadata: { identifier: identifierCode },
      payment_method_types: ['NGN_BANK_TRANSFER'],
      expires_in_minutes: 30,
    }, `checkout-${identifierCode}`);
    const sessionId = created.body && (created.body.checkout_id || created.body.id);
    if (!sessionId) {
      console.error('Bachs create error:', created.status, JSON.stringify(created.body));
      return res.status(400).json({ error: 'Could not create Bachs account. Try another tab.' });
    }

    // 2) confirm with bank transfer -> Bachs returns the account to pay into
    const confirmed = await bachsCall('POST', `/v1/checkout-sessions/${encodeURIComponent(sessionId)}/confirm`,
      { payment_method: 'NGN_BANK_TRANSFER', currency: 'NGN' }, `confirm-${identifierCode}`);
    const ns = confirmed.body && confirmed.body.next_step;
    const acct = ns && ns.bank_account;
    if (!acct || !acct.account_number) {
      console.error('Bachs confirm error:', confirmed.status, JSON.stringify(confirmed.body));
      return res.status(400).json({ error: 'Could not get Bachs account. Try another tab.' });
    }

    const out = {
      bank_name: acct.bank_name,
      account_number: acct.account_number,
      account_name: acct.account_name,
      amount: Number(txn.amount),
      expires_at: acct.expires_at || null,
    };
    // remember which Bachs session belongs to this purchase, so retrieve / admin poll can check it later
    await supabase.from('web_transactions').update({ flw_ref: 'BACHS:' + sessionId })
      .eq('payment_code', identifierCode).in('status', ['pending', 'confirmed']);
    bachsAccountCache.set(identifierCode, out);
    res.json({ success: true, ...out });
  } catch (e) {
    console.error('get-bachs-checkout error:', e);
    res.status(500).json({ error: 'Could not start Bachs payment' });
  }
});

// Checks the X-Bachs-Signature-V2 header: t=<timestamp>,v1=<hmac of "timestamp.rawBody">
function verifyBachsSignature(header, rawBody, secret) {
  const crypto = require('crypto');
  if (!header || !rawBody || !secret) return false;
  let ts = null;
  const sigs = [];
  for (const part of String(header).split(',')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k === 't') ts = v;
    if (k === 'v1') sigs.push(v);
  }
  if (!ts || Math.abs(Date.now() / 1000 - parseInt(ts, 10)) > 300) return false;
  const expected = crypto.createHmac('sha256', secret).update(`${ts}.`).update(rawBody).digest('hex');
  return sigs.some(s => s.length === expected.length &&
    crypto.timingSafeEqual(Buffer.from(s), Buffer.from(expected)));
}

// Bachs tells us a payment succeeded -> deliver the voucher
app.post('/api/bachs-webhook', async (req, res) => {
  try {
    if (!verifyBachsSignature(req.headers['x-bachs-signature-v2'], req.rawBody, process.env.BACHS_WEBHOOK_SECRET)) {
      console.warn('Bachs webhook: invalid signature');
      return res.status(401).end();
    }

    const event = req.body || {};
    const d = event.data || {};

    // Only successful payments matter; acknowledge everything else
    if (event.type !== 'collection.succeeded' || d.status !== 'SUCCEEDED') {
      return res.status(200).json({ received: true });
    }

    const identifierCode = d.reference || (d.metadata && d.metadata.identifier);
    if (!identifierCode || !isValidIdentifier(identifierCode)) {
      return res.status(200).json({ received: true }); // e.g. a plain deposit, not one of our checkouts
    }

    const { data: txn } = await supabase.from('web_transactions')
      .select('*').eq('payment_code', identifierCode).single();
    if (!txn) return res.status(200).json({ received: true });

    // Already delivered, or another request is delivering it right now
    if (txn.status === 'completed' && txn.voucher_code) return res.status(200).json({ received: true });
    if (!['pending', 'confirmed'].includes(txn.status)) return res.status(200).json({ received: true });

    const chargeId = String(d.charge_id || '');
    const paid = parseFloat(d.amount);
    const expected = parseFloat(txn.amount);

    if (d.currency !== 'NGN' || !(paid >= expected - 0.01)) {
      await supabase.from('web_transactions')
        .update({ status: 'underpaid', flw_ref: chargeId, payment_provider: 'Bachs' })
        .eq('payment_code', identifierCode);
      return res.status(200).json({ received: true });
    }

    // Only one delivery at a time, even if Bachs sends the same event twice
    const claimed = await claimTransactionForVerification(identifierCode, txn.status);
    if (!claimed) return res.status(200).json({ received: true });

    const voucher = await assignVoucher(txn.product_id, txn.site_name);
    if (!voucher) {
      await supabase.from('web_transactions')
        .update({ status: 'out_of_stock', flw_ref: chargeId, payment_provider: 'Bachs' })
        .eq('payment_code', identifierCode);
      return res.status(200).json({ received: true });
    }

    await supabase.from('web_transactions').update({
      status: 'completed',
      voucher_code: voucher,
      sent: 'delivered',
      delivery_method: 'web',
      flw_ref: chargeId,
      payment_provider: 'Bachs',
      delivered_at: new Date().toISOString(),
    }).eq('payment_code', identifierCode);

    res.status(200).json({ received: true });
  } catch (e) {
    console.error('Bachs webhook error:', e);
    if (!res.headersSent) res.status(500).end(); // non-200 makes Bachs retry
  }
});

// Asks Bachs whether this purchase's session was paid (used by retrieve-voucher and admin poll)
async function checkBachsPaid(txn) {
  try {
    const key = process.env.BACHS_SECRET_KEY;
    const ref = String(txn.flw_ref || '');
    if (!key || !ref.startsWith('BACHS:')) return null;
    const host = key.startsWith('sk_live_') ? 'api.bachs.io' : 'sandbox-api.bachs.io';
    const r = await fetch('https://' + host + '/v1/checkout-sessions/' + encodeURIComponent(ref.slice(6)), {
      headers: { Authorization: 'Bearer ' + key },
    });
    if (!r.ok) return null;
    const s = await r.json();
    const ch = s && s.charge;
    if (!ch || String(ch.reference || s.reference) !== txn.payment_code) return null;
    if (ch.currency !== 'NGN') return null;
    if (parseFloat(ch.amount_paid) >= parseFloat(txn.amount) - 0.01) return String(ch.payment_id || 'BACHS');
  } catch (e) { console.error('Bachs check error:', e.message); }
  return null;
}


// ============================================
// MONNIFY (bank transfer account shown on our site)
// ============================================

const MONNIFY_BASE = (process.env.MONNIFY_BASE_URL || 'https://api.monnify.com').replace(/\/+$/, '');
let monnifyTokenCache = { token: null, expires: 0 };

function monnifyCallOnce(method, pathAndQuery, bodyObj, token, basicAuth) {
  const https = require('https');
  const u = new URL(MONNIFY_BASE + pathAndQuery);
  const payload = bodyObj ? JSON.stringify(bodyObj) : null;
  const headers = { 'Content-Type': 'application/json' };
  if (basicAuth) headers['Authorization'] = 'Basic ' + basicAuth;
  if (token) headers['Authorization'] = 'Bearer ' + token;
  if (payload) headers['Content-Length'] = Buffer.byteLength(payload);
  return new Promise((resolve, reject) => {
    const r = https.request({ hostname: u.hostname, path: u.pathname + u.search, method, headers }, (response) => {
      let d = '';
      response.on('data', c => d += c);
      response.on('end', () => {
        try { resolve({ status: response.statusCode, body: JSON.parse(d) }); }
        catch (e) { reject(new Error('Invalid response from Monnify')); }
      });
    });
    r.setTimeout(15000, () => r.destroy(new Error('Monnify request timed out')));
    r.on('error', reject);
    if (payload) r.write(payload);
    r.end();
  });
}

// Same as monnifyCall, but if Monnify says the token expired, get a fresh one and try once more
async function monnifyCall(method, pathAndQuery, bodyObj, token, basicAuth) {
  const r = await monnifyCallOnce(method, pathAndQuery, bodyObj, token, basicAuth);
  if (r.status === 401 && token && !basicAuth) {
    monnifyTokenCache = { token: null, expires: 0 };
    const fresh = await getMonnifyToken();
    return monnifyCallOnce(method, pathAndQuery, bodyObj, fresh, null);
  }
  return r;
}

async function checkMonnifyPaid(txn) {
  try {
    const token = await getMonnifyToken();
    const q = await monnifyCall('GET', '/api/v2/merchant/transactions/query?paymentReference=' + encodeURIComponent(txn.payment_code), null, token);
    const m = q.body && q.body.responseBody;
    if (m && String(m.paymentStatus).toUpperCase() === 'PAID' && parseFloat(m.amountPaid) >= parseFloat(txn.amount) - 0.01) {
      return String(m.transactionReference || 'MNFY');
    }
  } catch (e) { console.error('Monnify check error:', e.message); }
  return null;
}

async function getMonnifyToken() {
  if (monnifyTokenCache.token && Date.now() < monnifyTokenCache.expires) return monnifyTokenCache.token;
  const key = process.env.MONNIFY_API_KEY, secret = process.env.MONNIFY_SECRET_KEY;
  if (!key || !secret) throw new Error('Monnify is not configured');
  const basic = Buffer.from(`${key}:${secret}`).toString('base64');
  const r = await monnifyCall('POST', '/api/v1/auth/login', null, null, basic);
  const token = r.body && r.body.responseBody && r.body.responseBody.accessToken;
  if (!token) throw new Error('Monnify login failed');
  const life = parseInt(r.body.responseBody.expiresIn, 10) || 600;
  monnifyTokenCache = { token, expires: Date.now() + Math.max(life - 60, 30) * 1000 };
  return token;
}

// Customer taps the Monnify tab -> we make an account number for this purchase only
app.post('/api/get-monnify-account', async (req, res) => {
  try {
    const identifierCode = sanitizeString(req.body.identifier_code || '', 30);
    if (!isValidIdentifier(identifierCode)) return res.status(400).json({ error: 'Invalid identifier' });
    if (!process.env.MONNIFY_CONTRACT_CODE) return res.status(500).json({ error: 'Monnify is not configured' });

    // On/off switch (Admin -> Settings -> monnify_enabled)
    const { data: flag } = await supabase.from('settings')
      .select('setting_value').eq('setting_name', 'monnify_enabled').single();
    if (!flag || String(flag.setting_value).trim().toLowerCase() !== 'on') {
      return res.status(400).json({ error: 'Monnify payments are currently unavailable' });
    }

    // The amount always comes from our database, never from the browser
    const { data: txn } = await supabase.from('web_transactions')
      .select('amount, status').eq('payment_code', identifierCode).single();
    if (!txn) return res.status(404).json({ error: 'Transaction not found' });
    if (!['pending', 'confirmed'].includes(txn.status)) {
      return res.status(400).json({ error: 'This transaction can no longer be paid' });
    }

    const token = await getMonnifyToken();


    
    // 1) Start the transaction (our identifier is the payment reference)
    let ref = null;
    const init = await monnifyCall('POST', '/api/v1/merchant/transactions/init-transaction', {
      amount: Number(txn.amount),
      customerName: 'KanBooster Customer',
      customerEmail: identifierCode.toLowerCase() + '@kanbooster.website',
      paymentReference: identifierCode,
      paymentDescription: 'WiFi voucher',
      currencyCode: 'NGN',
      contractCode: process.env.MONNIFY_CONTRACT_CODE,
      paymentMethods: ['ACCOUNT_TRANSFER'],
    }, token);
    ref = init.body && init.body.responseBody && init.body.responseBody.transactionReference;

    // Same purchase opened twice (reload, switching tabs): reuse the existing one
    if (!ref) {
      const q = await monnifyCall('GET', '/api/v2/merchant/transactions/query?paymentReference=' + encodeURIComponent(identifierCode), null, token);
      ref = q.body && q.body.responseBody && q.body.responseBody.transactionReference;
    }
    if (!ref) {
      console.error('Monnify init error:', init.status, JSON.stringify(init.body));
      return res.status(400).json({ error: 'Could not create Monnify account. Try another tab.' });
    }

    // 2) Ask for the bank transfer account for that transaction
    const pay = await monnifyCall('POST', '/api/v1/merchant/bank-transfer/init-payment', { transactionReference: ref }, token);
    const a = pay.body && pay.body.responseBody;
    if (!a || !a.accountNumber) {
      console.error('Monnify account error:', pay.status, JSON.stringify(pay.body));
      return res.status(400).json({ error: 'Could not get Monnify account. Try another tab.' });
    }

    const secs = parseInt(a.accountDurationSeconds, 10);
    res.json({
      success: true,
      bank_name: a.bankName,
      account_number: a.accountNumber,
      account_name: a.accountName,
      amount: Number(a.totalPayable || a.amount || txn.amount),
      expires_at: secs > 0 ? new Date(Date.now() + secs * 1000).toISOString() : null,
    });
  } catch (e) {
    console.error('get-monnify-account error:', e);
    res.status(500).json({ error: 'Could not start Monnify payment' });
  }
});

// Asks Monnify directly whether this purchase was paid. If yes -> deliver the voucher (only once).
async function monnifyVerifyAndDeliver(identifierCode) {
  const { data: txn } = await supabase.from('web_transactions')
    .select('*').eq('payment_code', identifierCode).single();
  if (!txn) return 'not_found';
  if (txn.status === 'completed' && txn.voucher_code) return 'completed';
  if (!['pending', 'confirmed'].includes(txn.status)) return txn.status;

  const token = await getMonnifyToken();
  const q = await monnifyCall('GET', '/api/v2/merchant/transactions/query?paymentReference=' + encodeURIComponent(identifierCode), null, token);
  const m = q.body && q.body.responseBody;
  if (!m || String(m.paymentStatus).toUpperCase() !== 'PAID') return 'pending';

  const paid = parseFloat(m.amountPaid);
  const expected = parseFloat(txn.amount);
  const ref = String(m.transactionReference || '');

  if (!(paid >= expected - 0.01)) {
    await supabase.from('web_transactions')
      .update({ status: 'underpaid', flw_ref: ref, payment_provider: 'Monnify' })
      .eq('payment_code', identifierCode);
    return 'underpaid';
  }

  // Only one delivery at a time, even if webhook and "I've Paid" arrive together
  const claimed = await claimTransactionForVerification(identifierCode, txn.status);
  if (!claimed) return 'pending';

  const voucher = await assignVoucher(txn.product_id, txn.site_name);
  if (!voucher) {
    await supabase.from('web_transactions')
      .update({ status: 'out_of_stock', flw_ref: ref, payment_provider: 'Monnify' })
      .eq('payment_code', identifierCode);
    return 'out_of_stock';
  }

  await supabase.from('web_transactions').update({
    status: 'completed',
    voucher_code: voucher,
    sent: 'delivered',
    delivery_method: 'web',
    flw_ref: ref,
    payment_provider: 'Monnify',
    delivered_at: new Date().toISOString(),
  }).eq('payment_code', identifierCode);
  return 'completed';
}

// Monnify tells us something was paid. We do not trust the message itself:
// we take only the reference from it and confirm with Monnify directly.
app.post('/api/monnify-webhook', async (req, res) => {
  try {
    const crypto = require('crypto');
    const secret = process.env.MONNIFY_SECRET_KEY;
    const sig = String(req.headers['monnify-signature'] || '');
    if (secret && req.rawBody) {
      const expectedSig = crypto.createHmac('sha512', secret).update(req.rawBody).digest('hex');
      if (sig !== expectedSig) console.warn('Monnify webhook: signature did not match (continuing, payment is verified with Monnify)');
    }

    const body = req.body || {};
    const d = body.eventData || body;
    const identifierCode = d.paymentReference;
    if (!identifierCode || !isValidIdentifier(identifierCode)) return res.status(200).json({ received: true });

    await monnifyVerifyAndDeliver(identifierCode);
    res.status(200).json({ received: true });
  } catch (e) {
    console.error('Monnify webhook error:', e);
    if (!res.headersSent) res.status(500).end(); // non-200 makes Monnify retry
  }
});

// "I've Paid" button on the Monnify tab
app.post('/api/monnify-verify', async (req, res) => {
  try {
    const identifierCode = sanitizeString(req.body.identifier_code || '', 30);
    if (!isValidIdentifier(identifierCode)) return res.status(400).json({ error: 'Invalid identifier' });
    const state = await monnifyVerifyAndDeliver(identifierCode);
    res.json({ state });
  } catch (e) {
    console.error('monnify-verify error:', e);
    res.status(500).json({ error: 'Could not check payment' });
  }
});


app.post('/api/get-paystack-bank-account', async (req, res) => {
  try {
    const identifierCode = sanitizeString(req.body.identifier_code || '', 30);
    const phone          = sanitizeString(req.body.phone || '', 15);
    const amount         = parseInt(req.body.amount);

    if (!identifierCode || !phone || !amount) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const totalAmount  = amount;
const amountKobo   = totalAmount * 100;

    const https = require('https');
    const payload = JSON.stringify({
      email: `${phone}@gmail.com`,
      amount:        amountKobo,
      currency:      'NGN',
      reference: identifierCode,
      bank_transfer: {
        account_expires_at: new Date(Date.now() + 30 * 60 * 1000).toISOString(),
      },
      metadata: {
        phone: phone,
        custom_fields: [{ display_name: 'Phone', variable_name: 'phone', value: phone }],
      },
    });

    const charge = await new Promise((resolve, reject) => {
      const options = {
        hostname: 'api.paystack.co',
        path: '/charge',
        method:   'POST',
        headers: {
          'Authorization':  `Bearer ${process.env.PAYSTACK_SECRET_KEY}`,
          'Content-Type':   'application/json',
          'Content-Length': Buffer.byteLength(payload),
        },
      };
      const r = https.request(options, (response) => {
        let data = '';
        response.on('data', chunk => data += chunk);
        response.on('end', () => { try { resolve(JSON.parse(data)); } catch(e) { reject(new Error('Invalid Paystack response')); } });
      });
      r.on('error', reject);
      r.write(payload);
      r.end();
    });

    if (!charge.status) {
      console.error('Paystack charge error:', charge);
      return res.status(400).json({ error: charge.message || 'Could not generate Paystack account' });
    }

    console.log('Paystack charge response:', JSON.stringify(charge.data, null, 2));
    const acct = charge.data;
    res.json({
  success:        true,
  bank_name:      acct.bank?.name || acct.bank || 'Paystack Transfer',
  account_number: acct.account_number || '',
  account_name:   acct.account_name || 'Afri EO Ltd',
  amount: charge.data?.amount ? (charge.data.amount / 100).toFixed(2) : totalAmount.toFixed(2),
  expires_at:     acct.account_expires_at || '',
});

  } catch(e) {
    console.error('get-paystack-bank-account error:', e);
    res.status(500).json({ error: e.message });
  }
});

// ============================================
// FLUTTERWAVE WEBHOOK
// ============================================
app.post('/api/flw-webhook', async (req, res) => {
  try {
    // Verify the request actually came from Flutterwave
    const signature = req.headers['verif-hash'];
    if (!signature || signature !== process.env.FLW_SECRET_HASH) {
      console.warn('Webhook: invalid signature');
      return res.status(401).end();
    }

    const payload = req.body;
    const txRef = payload?.data?.tx_ref;
    const flwStatus = payload?.data?.status;
    const paidAmount = parseFloat(payload?.data?.amount);
    const flwRef = String(payload?.data?.id || '');

    // Acknowledge immediately — Flutterwave just wants a fast 200
    res.status(200).json({ received: true });

    if (!txRef || flwStatus !== 'successful') return;

    const identifierCode = txRef;

    const { data: txn } = await supabase
      .from('web_transactions').select('*').eq('payment_code', identifierCode).single();
    if (!txn) return;

    // Already completed — nothing to do
    if (txn.status === 'completed' && txn.voucher_code) return;
    if (!['pending', 'confirmed'].includes(txn.status)) return;

    const expectedAmount = parseFloat(txn.amount);
    if (!(paidAmount >= expectedAmount - 0.01)) {
      await supabase.from('web_transactions')
        .update({ status: 'underpaid', flw_ref: flwRef, payment_provider: 'Flutterwave' })
        .eq('payment_code', identifierCode);
      return;
    }

    // Only one delivery at a time, even if Flutterwave sends this twice
    const claimed = await claimTransactionForVerification(identifierCode, txn.status);
    if (!claimed) return;

    const voucher = await assignVoucher(txn.product_id, txn.site_name);
    if (!voucher) {
      await supabase.from('web_transactions').update({ status: 'out_of_stock', flw_ref: flwRef })
        .eq('payment_code', identifierCode);
      return;
    }

    await supabase.from('web_transactions').update({
      status: 'completed',
      voucher_code: voucher,
      sent: 'delivered',
      flw_ref: flwRef,
      payment_provider: 'Flutterwave',
      delivered_at: new Date().toISOString(),
    }).eq('payment_code', identifierCode);

  } catch(e) {
    console.error('webhook error:', e);
    // Already responded 200 above, so just log
  }
});



// ============================================
// PAYSTACK WEBHOOK
// ============================================
app.post('/api/paystack-webhook', async (req, res) => {
  try {
    const crypto = require('crypto');
    const hash = crypto.createHmac('sha512', process.env.PAYSTACK_SECRET_KEY)
      .update(req.rawBody || JSON.stringify(req.body)).digest('hex');

    if (hash !== req.headers['x-paystack-signature']) {
      console.warn('Paystack webhook: invalid signature');
      return res.status(401).end();
    }

    res.status(200).json({ received: true }); // acknowledge immediately

    const event = req.body;
    if (event.event !== 'charge.success') return;

    const identifierCode = event.data?.reference;
    const paidAmount     = parseFloat(event.data?.amount) / 100; // Paystack sends kobo
    const pstkRef        = String(event.data?.id || '');

    if (!identifierCode) return;

    const { data: txn } = await supabase
      .from('web_transactions').select('*').eq('payment_code', identifierCode).single();
    if (!txn) return;

    if (txn.status === 'completed' && txn.voucher_code) return;
    if (!['pending', 'confirmed'].includes(txn.status)) return;

    const expectedAmount = parseFloat(txn.amount);
    if (!(paidAmount >= expectedAmount - 0.01)) {
      await supabase.from('web_transactions')
        .update({ status: 'underpaid', flw_ref: pstkRef, payment_provider: 'Paystack' })
        .eq('payment_code', identifierCode);
      return;
    }

    // Only one delivery at a time, even if Paystack sends this twice
    const claimed = await claimTransactionForVerification(identifierCode, txn.status);
    if (!claimed) return;

    const voucher = await assignVoucher(txn.product_id, txn.site_name);
    if (!voucher) {
      await supabase.from('web_transactions').update({ status: 'out_of_stock', flw_ref: pstkRef })
        .eq('payment_code', identifierCode);
      return;
    }

    await supabase.from('web_transactions').update({
      status: 'completed',
      voucher_code: voucher,
      sent: 'delivered',
      flw_ref: pstkRef,
      payment_provider: 'Paystack',
      delivered_at: new Date().toISOString(),
    }).eq('payment_code', identifierCode);

  } catch(e) {
    console.error('Paystack webhook error:', e);
  }
});

// Confirm payment (called by the "I've Paid" button when status is already 'confirmed').
// It NEVER trusts the browser: it only hands out a voucher for a purchase that the
// payment provider has already verified (webhook / status check set it to 'confirmed').
app.post('/api/confirm-payment', purchaseLimiter, async (req, res) => {
  try {
    const identifierCode = sanitizeString(req.body.identifier_code || '', 30);
    if (!isValidIdentifier(identifierCode)) return res.status(400).json({ error: 'Invalid identifier' });

    const { data: txn } = await supabase
      .from('web_transactions').select('*').eq('payment_code', identifierCode).single();
    if (!txn) return res.status(404).json({ error: 'Transaction not found' });

    if (txn.status === 'completed' && txn.voucher_code) {
      return res.json({ success: true, voucher: txn.voucher_code });
    }
    if (txn.status !== 'confirmed') {
      return res.status(400).json({ error: 'Payment not verified yet' });
    }

    // only one delivery at a time
    const claimed = await claimTransactionForVerification(identifierCode, 'confirmed');
    if (!claimed) return res.status(409).json({ error: 'Delivery in progress, try again' });

    const voucher = await assignVoucher(txn.product_id, txn.site_name);
    if (!voucher) {
      await supabase.from('web_transactions').update({ status: 'out_of_stock' }).eq('payment_code', identifierCode);
      return res.status(400).json({ error: 'out_of_stock' });
    }

    await supabase.from('web_transactions').update({
      status: 'completed',
      voucher_code: voucher,
      sent: 'delivered',
      delivered_at: new Date().toISOString(),
    }).eq('payment_code', identifierCode);

    res.json({ success: true, voucher });
  } catch(e) {
    console.error('confirm-payment error:', e);
    res.status(500).json({ error: 'Payment confirmation failed' });
  }
});

app.get('/api/admin/customer-register', verifyAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('customer_register').select('*').order('created_at', { ascending: false }).limit(500);
    if (error) throw error;
    res.json({ customers: data || [] });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/admin/upload-register', verifyAdmin, async (req, res) => {
  try {
    const rows = req.body.rows;
    if (!Array.isArray(rows) || rows.length === 0) return res.status(400).json({ error: 'No rows provided' });

    const batch = rows.map(r => ({
      phone: sanitizeString(r.phone, 15),
      site_name: sanitizeString(r.site_name || '', 50).replace(/\s+/g,'').toLowerCase(),
      lodge_name: sanitizeString(r.lodge_name || '', 100),
      source: 'admin_upload',
      updated_at: new Date().toISOString(),
    })).filter(r => isValidPhone(r.phone));

    const { error } = await supabase.from('customer_register')
      .upsert(batch, { onConflict: 'phone' });   // <-- updates existing row if phone exists
    if (error) throw error;

    res.json({ success: true, uploaded: batch.length });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});


// Admin: bulk-assign lodge name to selected phones (marks source as admin_upload)
app.post('/api/admin/bulk-update-lodge', verifyAdmin, async (req, res) => {
  try {
    const { phones, lodge_name } = req.body;
    if (!Array.isArray(phones) || phones.length === 0) return res.status(400).json({ error: 'No phones selected' });
    const lodgeName = sanitizeString(lodge_name || '', 100);
    if (!lodgeName) return res.status(400).json({ error: 'Lodge name required' });

    const { error } = await supabase.from('customer_register')
      .update({ lodge_name: lodgeName, source: 'admin_upload', updated_at: new Date().toISOString() })
      .in('phone', phones);
    if (error) throw error;

    res.json({ success: true, updated: phones.length });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});


app.post('/api/voucher-seen', async (req, res) => {
  try {
    const code = sanitizeString(req.body.identifier_code || '', 30);
    const via = sanitizeString(req.body.via || 'page', 20);
    if (!isValidIdentifier(code)) return res.status(400).json({ error: 'Invalid code' });
    await supabase.from('web_transactions')
      .update({ voucher_seen_at: new Date().toISOString(), voucher_seen_via: via })
      .eq('payment_code', code)
      .eq('status', 'completed')
      .is('voucher_seen_at', null);
    res.json({ ok: true });
  } catch (e) { res.json({ ok: false }); }
});

// Check transaction status (polling)
// Check transaction status (polling) — also auto-verifies pending payments via FLW
app.get('/api/transaction-status', async (req, res) => {
  try {
    const identifierCode = sanitizeString(req.query.code || '', 30);
    if (!isValidIdentifier(identifierCode)) return res.status(400).json({ error: 'Invalid code' });

    const { data: txn } = await supabase.from('web_transactions')
      .select('status, voucher_code, sent, check_count, flw_ref, amount, product_id, site_name')
      .eq('payment_code', identifierCode)
      .single();

    if (!txn) return res.status(404).json({ error: 'Not found' });

    // Always increment check_count
    await supabase.from('web_transactions')
      .update({ check_count: (txn.check_count || 0) + 1 })
      .eq('payment_code', identifierCode);

    // Already done — return immediately
    if (txn.status === 'completed' && txn.voucher_code) {
      const { data: spName } = await supabase
  .from('site_prices')
  .select('name')
  .eq('product_id', txn.product_id)
  .ilike('site_name', txn.site_name)
  .single();
await supabase.from('web_transactions').update({ voucher_seen_at: new Date().toISOString(), voucher_seen_via: 'page' }).eq('payment_code', identifierCode).is('voucher_seen_at', null);
return res.json({ status: 'completed', voucher: txn.voucher_code, product_name: spName?.name || '' });
    }

    // If still pending, search FLW for a matching payment by tx_ref
    if (txn.status === 'pending' || txn.status === 'confirmed') {
      try {
        const https = require('https');

        // Search FLW transactions by tx_ref (the identifierCode)
        const flwSearch = await new Promise((resolve, reject) => {
          const options = {
            hostname: 'api.flutterwave.com',
            path: `/v3/transactions?tx_ref=${encodeURIComponent(identifierCode)}`,
            method: 'GET',
            headers: {
              'Authorization': `Bearer ${process.env.FLW_SECRET_KEY}`,
              'Content-Type': 'application/json',
              'User-Agent': 'Mozilla/5.0 (compatible; KanBooster/1.0)',
            }
          };
          const req2 = https.request(options, (resp) => {
            let d = '';
            resp.on('data', chunk => d += chunk);
            resp.on('end', () => { try { resolve(JSON.parse(d)); } catch(e) { reject(e); } });
          });
          req2.on('error', reject);
          req2.end();
        });

        console.log(`[status-poll] FLW search for ${identifierCode}:`, JSON.stringify(flwSearch?.data?.length), 'results');

        if (flwSearch.status === 'success' && flwSearch.data && flwSearch.data.length > 0) {
          const flwTxn = flwSearch.data[0];
          const paidAmount = parseFloat(flwTxn.amount);
          const expectedAmount = parseFloat(txn.amount);
          const flwRef = String(flwTxn.id);

          if (flwTxn.status === 'successful') {
            if (paidAmount < expectedAmount) {
              await supabase.from('web_transactions')
                .update({ status: 'underpaid', flw_ref: flwRef })
                .eq('payment_code', identifierCode);
              return res.json({ status: 'underpaid', voucher: null });
            }

            if (paidAmount > expectedAmount) {
              await supabase.from('web_transactions')
                .update({ status: 'overpaid', flw_ref: flwRef })
                .eq('payment_code', identifierCode);
              return res.json({ status: 'overpaid', voucher: null });
            }

            // Exact match — only one delivery at a time
            const claimedNow = await claimTransactionForVerification(identifierCode, txn.status);
            if (!claimedNow) return res.json({ status: txn.status, voucher: null });
            const voucher = await assignVoucher(txn.product_id, txn.site_name);
            if (!voucher) {
              await supabase.from('web_transactions')
                .update({ status: 'out_of_stock', flw_ref: flwRef })
                .eq('payment_code', identifierCode);
              return res.json({ status: 'out_of_stock', voucher: null });
            }

            await supabase.from('web_transactions').update({
              status: 'completed',
              voucher_code: voucher,
              sent: 'delivered',
              flw_ref: flwRef,
              payment_provider: 'Flutterwave',
              delivered_at: new Date().toISOString(),
            }).eq('payment_code', identifierCode);
            await supabase.from('web_transactions').update({ voucher_seen_at: new Date().toISOString(), voucher_seen_via: 'page' }).eq('payment_code', identifierCode).is('voucher_seen_at', null);
            return res.json({ status: 'completed', voucher });
          }
        }
      } catch(e) {
        console.error('[status-poll] FLW lookup error:', e.message);
        // Fall through — return current status without delivery
      }
    }

    res.json({ status: txn.status, voucher: null });
  } catch(e) {
    res.status(500).json({ error: 'Status check failed' });
  }
});

// Retrieve voucher (device-verified)
app.post('/api/retrieve-voucher', async (req, res) => {
  try {
    const phone = sanitizeString(req.body.phone || '', 15);
    const deviceId = sanitizeString(req.body.device_id || '', 100);

    if (!isValidPhone(phone)) return res.status(400).json({ error: 'Invalid phone' });
    if (!deviceId) return res.status(400).json({ error: 'Missing device ID' });

    const cutoff = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString(); // 30 days
    const pendingCutoff = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString(); // 24hrs — pending FLW check

    // First check for already-completed transactions
    let { data } = await supabase.from('web_transactions')
      .select('payment_code, voucher_code, amount, timestamp, site_name, lodge_name, device_id, browser_name, voucher_seen_at, product_id, product_name')
      .eq('phone', phone)
      .eq('status', 'completed')
      .gte('timestamp', cutoff)
      .order('timestamp', { ascending: false })
      .limit(3);

    // Also check for pending transactions — user may have paid after closing browser
    const { data: pending } = await supabase.from('web_transactions')
      .select('*')
      .eq('phone', phone)
      .in('status', ['pending', 'confirmed'])
      .gte('timestamp', pendingCutoff)
      .order('timestamp', { ascending: false })
      .limit(3);

    // For each pending/confirmed transaction, check FLW then Paystack and complete on the spot
    if (pending && pending.length > 0) {
      const https = require('https');
      for (const txn of pending) {
        let paid = txn.status === 'confirmed'; // payment already verified, just needs a voucher
        let ref  = txn.flw_ref || '';
        let provider = txn.payment_provider || '';

        // Claim this transaction so admin poll / another retrieve request can't
        // double-verify and double-assign it at the same time.
        const claimed = await claimTransactionForVerification(txn.payment_code, txn.status);
        if (!claimed) {
          // Someone else (e.g. admin poll) is already handling this one —
          // check if they already finished it a moment ago.
          const { data: fresh } = await supabase.from('web_transactions')
            .select('status, voucher_code').eq('payment_code', txn.payment_code).single();
          if (fresh?.status === 'completed' && fresh.voucher_code) {
            if (!data) data = [];
            data.push({ ...txn, voucher_code: fresh.voucher_code, status: 'completed' });
          }
          continue;
        }

        // Check Flutterwave first
        try {
          const flwSearch = await new Promise((resolve, reject) => {
            const options = {
              hostname: 'api.flutterwave.com',
              path: `/v3/transactions?tx_ref=${encodeURIComponent(txn.payment_code)}`,
              method: 'GET',
              headers: { 'Authorization': `Bearer ${process.env.FLW_SECRET_KEY}` },
            };
            const r = https.request(options, (response) => {
              let d = '';
              response.on('data', chunk => d += chunk);
              response.on('end', () => { try { resolve(JSON.parse(d)); } catch(e) { reject(e); } });
            });
            r.on('error', reject);
            r.end();
          });
          const flwTxn = flwSearch?.data?.[0];
          if (flwTxn && flwTxn.status === 'successful' && parseFloat(flwTxn.amount) >= parseFloat(txn.amount) - 0.01) {
            paid = true;
            provider = 'Flutterwave';
            ref  = flwTxn.flw_ref || '';
          }
        } catch(e) {
          console.error('retrieve: FLW check error:', e.message);
        }

        // If not found on FLW, check Paystack
        if (!paid) {
          try {
            const pstkVerify = await new Promise((resolve, reject) => {
              const options = {
                hostname: 'api.paystack.co',
                path: `/transaction/verify/${encodeURIComponent(txn.payment_code)}`,
                method: 'GET',
                headers: { 'Authorization': `Bearer ${process.env.PAYSTACK_SECRET_KEY}` },
              };
              const r = https.request(options, (response) => {
                let d = '';
                response.on('data', chunk => d += chunk);
                response.on('end', () => { try { resolve(JSON.parse(d)); } catch(e) { reject(e); } });
              });
              r.on('error', reject);
              r.end();
            });
            if (pstkVerify?.data?.status === 'success' && parseFloat(pstkVerify.data.amount) / 100 >= parseFloat(txn.amount) - 0.01) {
              paid = true;
              provider = 'Paystack';
              ref  = String(pstkVerify.data.id || '');
            }
          } catch(e) {
            console.error('retrieve: Paystack check error:', e.message);
          }
        }
        if (!paid && process.env.MONNIFY_API_KEY) {
          const mn = await checkMonnifyPaid(txn);
          if (mn) { paid = true; provider = 'Monnify'; ref = mn; }
        }
        if (!paid) {
          const bc = await checkBachsPaid(txn);
          if (bc) { paid = true; provider = 'Bachs'; ref = bc; }
        }
        
        if (paid) {
          const voucherCode = await assignVoucher(txn.product_id, txn.site_name);
          if (voucherCode) {
            await supabase.from('web_transactions').update({
              status: 'completed',
              voucher_code: voucherCode,
              sent: 'delivered',
              delivery_method: 'web',
              flw_ref: ref,
              payment_provider: provider || txn.payment_provider || '',
              delivered_at: new Date().toISOString(),
            }).eq('payment_code', txn.payment_code);
            if (!data) data = [];
            data.push({ ...txn, voucher_code: voucherCode, status: 'completed' });
          } else {
            await releaseTransactionClaim(txn.payment_code, txn.status);
          }
        } else {
          await releaseTransactionClaim(txn.payment_code, txn.status);
        }
      }
    }

    if (!data || data.length === 0) {
      return res.json({ found: false });
    }
    // Device must always match — no exceptions
    const matching = data.filter(t => t.device_id === deviceId);

    if (matching.length === 0) {
      const other = data.slice().sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))[0];
      return res.json({
        found: false,
        device_mismatch: true,
        other_browser: other.browser_name || '',
        other_time: other.timestamp,
      });
    }

    for (const t of matching) {
      if (t.payment_code) await supabase.from('web_transactions').update({ voucher_seen_at: new Date().toISOString(), voucher_seen_via: 'retrieve' }).eq('payment_code', t.payment_code).is('voucher_seen_at', null);
    }

    for (const t of matching) {
      if (!t.product_name && t.product_id) {
        const { data: sp } = await supabase.from('site_prices').select('name')
          .eq('product_id', String(t.product_id)).ilike('site_name', t.site_name || '').single();
        t.product_name = (sp && sp.name) || '';
      }
    }
    
    res.json({
      found: true,
      vouchers: matching.map(t => ({
        payment_code: t.payment_code,
        voucher_code: t.voucher_code,
        amount: t.amount,
        timestamp: t.timestamp,
        site_name: t.site_name,
        lodge_name: t.lodge_name || '',
        product_name: t.product_name || '',
      }))
    });
  } catch(e) {
    console.error('retrieve-voucher error:', e);
    res.status(500).json({ error: e.message });
  }
});

// Get settings (only safe public ones)
app.get('/api/public-settings', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store'); // phones/proxies must never reuse old settings
  try {
    const SAFE_SETTINGS = ['support_phone', 'terms_link', 'tutorial_link', 'auto_check_interval', 'review_link', 'Max_no_id', 'flutterwave_enabled', 'paystack_enabled', 'bachs_enabled', 'monnify_enabled', 'paystack_order', 'monnify_order', 'bachs_order', 'flutterwave_order'];
    const { data } = await supabase.from('settings').select('*').in('setting_name', SAFE_SETTINGS);
    const result = {};
    if (data) data.forEach(s => { result[s.setting_name] = s.setting_value; });
    res.json(result);
  } catch(e) {
    res.status(500).json({ error: 'Settings error' });
  }
});

// ============================================
// ADMIN API ROUTES (protected by admin token)
// ============================================

async function verifyAdmin(req, res, next) {
  const token = req.headers['x-admin-token'];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });

  const { data } = await supabase.from('admin_sessions')
    .select('username, expires_at')
    .eq('token', token)
    .single();

  if (!data || new Date(data.expires_at) < new Date()) {
    return res.status(401).json({ error: 'Session expired. Please login again.' });
  }
  req.adminUser = data.username;
  next();
}

// Admin login
// Admin login
app.post('/api/admin/login', loginLimiter, async (req, res) => {
  try {
    // Strip ALL whitespace and special chars from username, just trim password
    const username = (req.body.username || '').replace(/\s+/g, '').substring(0, 50);
    const password = (req.body.password || '').trim().substring(0, 100);

    if (!username || !password) {
      return res.status(400).json({ error: 'Missing credentials' });
    }


    // Fetch by username only, then check password manually (case insensitive username)
    const { data: users } = await supabase
      .from('admin_users')
      .select('*')
      .ilike('username', username)
      .eq('active', true);

    const user = users && users.find(u => u.password === password);

    if (!user) {
      console.warn(`Failed login — username: "${username}" from ${req.ip}`);
      return res.status(401).json({ error: 'Invalid username or password' });
    }

    const crypto = require('crypto');
    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + 8 * 60 * 60 * 1000);

    await supabase.from('admin_sessions').insert({
      token,
      username: user.username,
      created_at: new Date().toISOString(),
      expires_at: expiresAt.toISOString(),
    });

    try {
      await supabase.from('admin_logins').insert({
        username: user.username,
        logged_in_at: new Date().toISOString(),
        ip: req.ip
      });
    } catch(e) {}

    res.json({ success: true, token, username: user.username });
  } catch(e) {
    console.error('Admin login error:', e);
    res.status(500).json({ error: 'Login failed: ' + e.message });
  }
});

// Admin logout
app.post('/api/admin/logout', verifyAdmin, async (req, res) => {
  const token = req.headers['x-admin-token'];
  await supabase.from('admin_sessions').delete().eq('token', token);
  res.json({ success: true });
});

const OTHERS_KEY = '__OTHERS__';

function buildGroupFilter(col, selected, known) {
  const q = s => '"' + String(s).replace(/(["\\])/g, '\\$1') + '"';
  const picked = selected.filter(x => x !== OTHERS_KEY);
  const parts = [];
  if (picked.length) parts.push(`${col}.in.(${picked.map(q).join(',')})`);
  if (selected.includes(OTHERS_KEY)) {
    if (!known.length) return '';
    parts.push(`${col}.is.null`);
    parts.push(`${col}.not.in.(${known.map(q).join(',')})`);
  }
  return parts.join(',');
}

async function knownLodgeNames() {
  const list = await loadLodgeList();
  return [...new Set(list.map(l => l.lodge).filter(Boolean))];
}

async function knownPlanNames() {
  const { data } = await supabase.from('site_prices').select('name');
  return [...new Set((data || []).map(r => r.name).filter(Boolean))];
}

// Admin: get transactions
app.get('/api/admin/transactions', verifyAdmin, async (req, res) => {
  try {
    const { from, to, status, search, site, lodge, plan, page = 1 } = req.query;
    const pageSize = 50;

    let query = supabase.from('web_transactions').select('*', { count: 'exact' });
    if (from) query = query.gte('timestamp', from + 'T00:00:00');
    if (to) query = query.lte('timestamp', to + 'T23:59:59');
    if (status) query = query.eq('status', status);
    if (site) query = query.ilike('site_name', site.replace(/\s+/g, ''));
    if (lodge) {
      const lodges = String(lodge).split('|').map(l => l.trim().substring(0, 100)).filter(Boolean);
      const f = buildGroupFilter('lodge_name', lodges, lodges.includes(OTHERS_KEY) ? await knownLodgeNames() : []);
      if (f) query = query.or(f);
    }
    if (plan) {
      const plans = String(plan).split('|').map(p => p.trim().substring(0, 100)).filter(Boolean);
      const f = buildGroupFilter('product_name', plans, plans.includes(OTHERS_KEY) ? await knownPlanNames() : []);
      if (f) query = query.or(f);
    }
    if (search) query = query.or(`phone.ilike.%${search}%,payment_code.ilike.%${search}%,voucher_code.ilike.%${search}%`);
    query = query.order('timestamp', { ascending: false })
      .range((page - 1) * pageSize, page * pageSize - 1);

    const { data, count } = await query;

    const phones = [...new Set((data || []).map(t => t.phone).filter(Boolean))];
    let lodgeMap = {};
    if (phones.length > 0) {
      const { data: regs } = await supabase
        .from('customer_register').select('phone, lodge_name').in('phone', phones);
      (regs || []).forEach(r => { lodgeMap[r.phone] = r.lodge_name; });
    }
    const enriched = (data || []).map(t => ({ ...t, lodge_name: t.lodge_name || lodgeMap[t.phone] || '' }));

    res.json({ data: enriched, count });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});
// Admin: get dashboard stats
app.get('/api/admin/stats', verifyAdmin, async (req, res) => {
  try {
    const { from, to } = req.query;
    let data = [];
    let batchFrom = 0;
    const batchSize = 1000;
    while (true) {
      let query = supabase.from('web_transactions').select('status, amount, site_name, lodge_name, phone, payment_provider')
        .range(batchFrom, batchFrom + batchSize - 1);
      if (from) query = query.gte('timestamp', from + 'T00:00:00');
      if (to) query = query.lte('timestamp', to + 'T23:59:59');
      const { data: batch, error: batchError } = await query;
      if (batchError) throw batchError;
      data = data.concat(batch || []);
      if (!batch || batch.length < batchSize) break;
      batchFrom += batchSize;
    }

    // Enrich with lodge_name from customer_register
    const phones = [...new Set((data || []).map(t => t.phone).filter(Boolean))];
    let lodgeMap = {};
    if (phones.length > 0) {
      const { data: regs } = await supabase
        .from('customer_register').select('phone, lodge_name').in('phone', phones);
      (regs || []).forEach(r => { lodgeMap[r.phone] = r.lodge_name; });
    }
    const enriched = (data || []).map(t => ({ ...t, lodge_name: t.lodge_name || lodgeMap[t.phone] || '' }));

    res.json({ data: enriched });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// Admin: get stock
app.get('/api/admin/stock', verifyAdmin, async (req, res) => {
  try {
    const { data: productsRaw } = await supabase.from('site_prices').select('*').order('product_id');
    const { data: sitesSetting } = await supabase.from('settings').select('setting_value').eq('setting_name','site_names').single();
    const sites = sitesSetting ? sitesSetting.setting_value.split(',').map(s => s.trim()) : [];

    // Deduplicate products by product_id — site_prices may have one row per site per product
    const seen = new Set();
    const products = (productsRaw || []).filter(p => {
      if (seen.has(p.product_id)) return false;
      seen.add(p.product_id);
      return true;
    });

    const stock = [];
    for (const p of products) {
      for (const site of sites) {
        const siteClean = site.toLowerCase().replace(/\s+/g,'');
        const { count: unused } = await supabase.from('codes').select('*', { count:'exact', head:true })
          .eq('product_id', String(p.product_id)).eq('status','unused').ilike('site_name', siteClean);
        const { count: used } = await supabase.from('codes').select('*', { count:'exact', head:true })
          .eq('product_id', String(p.product_id)).eq('status','used').ilike('site_name', siteClean);
        stock.push({ product_id: p.product_id, product_name: p.name, site, unused: unused||0, used: used||0 });
      }
    }
    res.json({ stock });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// Admin: upload codes
app.post('/api/admin/upload-codes', verifyAdmin, async (req, res) => {
  try {
    const codes = req.body.codes;
    if (!Array.isArray(codes) || codes.length === 0) return res.status(400).json({ error: 'No codes provided' });

    const batchSize = 500;
    let total = 0;
    for (let i = 0; i < codes.length; i += batchSize) {
      const batch = codes.slice(i, i + batchSize).map(c => ({
        voucher_code: sanitizeString(c.voucher_code, 100),
        product_id: String(parseInt(c.product_id)),
        site_name: sanitizeString(c.site_name, 50),
        status: 'unused'
      }));
      const { error } = await supabase.from('codes').insert(batch);
      if (error) throw error;
      total += batch.length;
    }
    res.json({ success: true, uploaded: total });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// Admin: get settings
app.get('/api/admin/settings', verifyAdmin, async (req, res) => {
  try {
    const { data } = await supabase.from('settings').select('*').order('setting_name');
    res.json({ data });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// Admin: update setting
app.post('/api/admin/settings', verifyAdmin, async (req, res) => {
  try {
    const name = sanitizeString(req.body.name, 50);
    const value = sanitizeString(req.body.value, 500);
    await supabase.from('settings').update({ setting_value: value }).eq('setting_name', name);
    res.json({ success: true });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// Admin: get products
app.get('/api/admin/products', verifyAdmin, async (req, res) => {
  try {
    const { data } = await supabase.from('site_prices').select('*').order('site_name').order('product_id');
res.json({ products: data, site_prices: data });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// Admin: save product
app.post('/api/admin/products', verifyAdmin, async (req, res) => {
  try {
    const { id, product_id, site_name, name, price, status } = req.body;
    if (id) {
      // Edit existing row
      await supabase.from('site_prices')
        .update({ name, price: parseInt(price), status, site_name })
        .eq('id', parseInt(id));
    } else {
      // New row
      await supabase.from('site_prices').insert({
        product_id: parseInt(product_id),
        site_name: sanitizeString(site_name, 50),
        name: sanitizeString(name, 100),
        price: parseInt(price),
        status: status || 'active'
      });
    }
    res.json({ success: true });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// Admin: get site-specific products
app.get('/api/admin/site-products', verifyAdmin, async (req, res) => {
  try {
    const siteName = sanitizeString(req.query.site || '', 50);
    if (!siteName) return res.json({ products: [] });

    const { data, error } = await supabase
      .from('site_prices')
      .select('*')
      .ilike('site_name', siteName)
      .order('product_id');

    if (error) throw error;
    res.json({ products: data || [] });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});


// ============================================
// MANUAL DELIVER
// ============================================

// Admin: get pending/issues
app.get('/api/admin/pending', verifyAdmin, async (req, res) => {
  try {
    const { data: confirmed } = await supabase.from('web_transactions').select('*')
      .in('status', ['confirmed']).eq('sent', 'undelivered').order('timestamp', { ascending: false }).limit(50);
    const { data: issues } = await supabase.from('web_transactions').select('*')
      .in('status', ['underpaid','overpaid','out_of_stock']).order('timestamp', { ascending: false }).limit(50);
    res.json({ confirmed: confirmed || [], issues: issues || [] });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});


// Admin: customer ranking
app.get('/api/admin/customer-ranking', verifyAdmin, async (req, res) => {
  try {
    const { from, to, site } = req.query;
    let data = [];
    let batchFrom = 0;
    const batchSize = 1000;
    while (true) {
      let query = supabase
        .from('web_transactions')
        .select('phone, amount, site_name, timestamp')
        .eq('status', 'completed')
        .range(batchFrom, batchFrom + batchSize - 1);
      if (from) query = query.gte('timestamp', from + 'T00:00:00');
      if (to)   query = query.lte('timestamp', to + 'T23:59:59');
      if (site) query = query.ilike('site_name', site);
      const { data: batch, error: batchError } = await query;
      if (batchError) throw batchError;
      data = data.concat(batch || []);
      if (!batch || batch.length < batchSize) break;
      batchFrom += batchSize;
    }
    // Aggregate by phone
    const map = {};
for (const t of data || []) {
  const ph = t.phone || 'unknown';
  if (!map[ph]) map[ph] = { phone: ph, purchases: 0, total_spent: 0, sites: new Set() };
  map[ph].purchases++;
  map[ph].total_spent += parseFloat(t.amount || 0);
  if (t.site_name) map[ph].sites.add(t.site_name);
}
    const ranked = Object.values(map)
  .sort((a, b) => b.total_spent - a.total_spent)
  .map((c, i) => ({ rank: i + 1, ...c, sites: [...c.sites].join(', ') }));

    const rankedPhones = ranked.map(c => c.phone).filter(Boolean);
    let crLodgeMap = {};
    if (rankedPhones.length > 0) {
      const { data: regs } = await supabase
        .from('customer_register').select('phone, lodge_name').in('phone', rankedPhones);
      (regs || []).forEach(r => { crLodgeMap[r.phone] = r.lodge_name; });
    }
    const enrichedRanked = ranked.map(c => ({ ...c, lodge_name: crLodgeMap[c.phone] || '' }));

    res.json({ customers: enrichedRanked });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// Admin: new customers (first-time buyers in date range)
app.get('/api/admin/new-customers', verifyAdmin, async (req, res) => {
  try {
    const { from, to, site } = req.query;

    // Get all completed transactions ever (to find each phone's first purchase)
    // Paginated because Supabase caps a single query at 1000 rows
    let allData = [];
    let batchFrom = 0;
    const batchSize = 1000;
    while (true) {
      const { data: batch, error: batchError } = await supabase
        .from('web_transactions')
        .select('phone, site_name, timestamp, amount, product_id')
        .eq('status', 'completed')
        .order('timestamp', { ascending: true })
        .range(batchFrom, batchFrom + batchSize - 1);
      if (batchError) throw batchError;
      allData = allData.concat(batch || []);
      if (!batch || batch.length < batchSize) break;
      batchFrom += batchSize;
    }

    // Find first purchase date per phone
    const firstPurchase = {};
    for (const t of allData || []) {
      if (!firstPurchase[t.phone]) firstPurchase[t.phone] = t;
    }

    // Filter: first purchase fell within date range (and site if given)
    const fromDt = from ? new Date(from + 'T00:00:00') : null;
    const toDt   = to   ? new Date(to   + 'T23:59:59') : null;

    const newCustomers = Object.values(firstPurchase).filter(t => {
      const d = new Date(t.timestamp);
      if (fromDt && d < fromDt) return false;
      if (toDt   && d > toDt)   return false;
      if (site && !t.site_name?.toLowerCase().includes(site.toLowerCase())) return false;
      return true;
    });

    const ncPhones = [...new Set(newCustomers.map(c => c.phone).filter(Boolean))];
    let ncLodgeMap = {};
    if (ncPhones.length > 0) {
      const { data: regs } = await supabase
        .from('customer_register').select('phone, lodge_name').in('phone', ncPhones);
      (regs || []).forEach(r => { ncLodgeMap[r.phone] = r.lodge_name; });
    }
    const enrichedNew = newCustomers.map(c => ({ ...c, lodge_name: ncLodgeMap[c.phone] || '' }));

    enrichedNew.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
res.json({ customers: enrichedNew });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});


// Admin: manual deliver
app.post('/api/admin/deliver', verifyAdmin, async (req, res) => {
  try {
    const { product_id, site_name, phone, amount_paid, lodge_name } = req.body;

    if (!product_id || !site_name || !phone || !amount_paid) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const { data: sp } = await supabase
      .from('site_prices')
      .select('name, price')
      .eq('product_id', String(product_id))
      .ilike('site_name', site_name.replace(/\s+/g, ''))
      .single();

    if (!sp) return res.status(404).json({ error: 'Product not found for this site' });

    const voucherCode = await assignVoucher(product_id, site_name);
    if (!voucherCode) return res.status(404).json({ error: 'No voucher codes available for this product' });

    const paymentCode = 'MANUAL-' + Date.now();
    const nowIso = new Date().toISOString();
    let manualLodge = sanitizeString(lodge_name || '', 100);
    if (!manualLodge) {
      try {
        const { data: reg } = await supabase.from('customer_register')
          .select('lodge_name').eq('phone', sanitizeString(phone, 15)).single();
        if (reg && reg.lodge_name) manualLodge = reg.lodge_name;
      } catch (e) {}
    }
    await supabase.from('web_transactions').insert({
      phone: sanitizeString(phone, 15),
      site_name: normalizeSiteName(sanitizeString(site_name, 50)),
      lodge_name: manualLodge,
      product_id: String(product_id),
      product_name: sp.name,
      amount: parseFloat(amount_paid),
      status: 'completed',
      voucher_code: voucherCode,
      payment_code: paymentCode,
      delivery_method: 'manual',
      payment_provider: 'Manual',
      sent: 'delivered',
      timestamp: nowIso,
      delivered_at: nowIso,
      voucher_seen_at: nowIso,
      voucher_seen_via: 'admin',
    });

    res.json({
      success: true,
      voucher: voucherCode,
      product_name: sp.name,
      phone: sanitizeString(phone, 15),
      amount: parseFloat(amount_paid),
      site_name: sanitizeString(site_name, 50),
      payment_code: paymentCode,
    });
  } catch(e) {
    console.error('Manual deliver error:', e);
    res.status(500).json({ error: e.message });
  }
});


// Poll all pending/confirmed transactions for a phone number in a date range,
// verify each against Flutterwave then Paystack, and auto-deliver if paid.
app.post('/api/admin/poll-payments', verifyAdmin, async (req, res) => {
  try {
    const phone = sanitizeString(req.body.phone || '', 15);
    const fromDate = req.body.from_date;
    const toDate = req.body.to_date;

    if (!isValidPhone(phone)) return res.status(400).json({ error: 'Invalid phone' });
    if (!fromDate || !toDate) return res.status(400).json({ error: 'Date range required' });

    const fromIso = new Date(fromDate + 'T00:00:00').toISOString();
    const toIso = new Date(toDate + 'T23:59:59').toISOString();

    const { data: pending } = await supabase.from('web_transactions')
      .select('*')
      .eq('phone', phone)
      .in('status', ['pending', 'confirmed'])
      .gte('timestamp', fromIso)
      .lte('timestamp', toIso)
      .order('timestamp', { ascending: false });

    if (!pending || pending.length === 0) {
      return res.json({ results: [] });
    }

    const https = require('https');
    const results = [];

    for (const txn of pending) {
      // Claim first — if a customer's own retrieve-code hits this same
      // transaction at the same moment, only one of us proceeds.
      const claimed = await claimTransactionForVerification(txn.payment_code, txn.status);
      if (!claimed) {
        results.push({ payment_code: txn.payment_code, amount: txn.amount, timestamp: txn.timestamp, outcome: 'skipped_in_progress' });
        continue;
      }

      let paid = false;
      let ref = txn.flw_ref || '';
      let provider = txn.payment_provider || '';

      try {
        const flwSearch = await new Promise((resolve, reject) => {
          const options = {
            hostname: 'api.flutterwave.com',
            path: `/v3/transactions?tx_ref=${encodeURIComponent(txn.payment_code)}`,
            method: 'GET',
            headers: { 'Authorization': `Bearer ${process.env.FLW_SECRET_KEY}` },
          };
          const r = https.request(options, (response) => {
            let d = '';
            response.on('data', chunk => d += chunk);
            response.on('end', () => { try { resolve(JSON.parse(d)); } catch(e) { reject(e); } });
          });
          r.on('error', reject);
          r.end();
        });
        const flwTxn = flwSearch?.data?.[0];
        if (flwTxn && flwTxn.status === 'successful' && parseFloat(flwTxn.amount) >= parseFloat(txn.amount) - 0.01) {
          paid = true;
          provider = 'Flutterwave';
          ref = flwTxn.flw_ref || '';
        }
      } catch(e) {
        console.error('admin poll: FLW check error:', e.message);
      }
      if (!paid && process.env.MONNIFY_API_KEY) {
        const mn = await checkMonnifyPaid(txn);
        if (mn) { paid = true; provider = 'Monnify'; ref = mn; }
      }
      if (!paid) {
        const bc = await checkBachsPaid(txn);
        if (bc) { paid = true; provider = 'Bachs'; ref = bc; }
      }
      
      if (!paid) {
        try {
          const pstkVerify = await new Promise((resolve, reject) => {
            const options = {
              hostname: 'api.paystack.co',
              path: `/transaction/verify/${encodeURIComponent(txn.payment_code)}`,
              method: 'GET',
              headers: { 'Authorization': `Bearer ${process.env.PAYSTACK_SECRET_KEY}` },
            };
            const r = https.request(options, (response) => {
              let d = '';
              response.on('data', chunk => d += chunk);
              response.on('end', () => { try { resolve(JSON.parse(d)); } catch(e) { reject(e); } });
            });
            r.on('error', reject);
            r.end();
          });
          if (pstkVerify?.data?.status === 'success' && parseFloat(pstkVerify.data.amount) / 100 >= parseFloat(txn.amount) - 0.01) {
            paid = true;
            provider = 'Paystack';
            ref = String(pstkVerify.data.id || '');
          }
        } catch(e) {
          console.error('admin poll: Paystack check error:', e.message);
        }
      }

      if (paid) {
        const voucherCode = await assignVoucher(txn.product_id, txn.site_name);
        if (voucherCode) {
          await supabase.from('web_transactions').update({
            status: 'completed',
            voucher_code: voucherCode,
            sent: 'delivered',
            delivery_method: 'admin_poll',
            payment_provider: provider,
            flw_ref: ref,
            delivered_at: new Date().toISOString(),
          }).eq('payment_code', txn.payment_code);
          results.push({ payment_code: txn.payment_code, amount: txn.amount, timestamp: txn.timestamp, site_name: txn.site_name, voucher_code: voucherCode, outcome: 'delivered' });
        } else {
          await releaseTransactionClaim(txn.payment_code, txn.status);
          results.push({ payment_code: txn.payment_code, amount: txn.amount, timestamp: txn.timestamp, outcome: 'out_of_stock' });
        }
      } else {
        await releaseTransactionClaim(txn.payment_code, txn.status);
        results.push({ payment_code: txn.payment_code, amount: txn.amount, timestamp: txn.timestamp, outcome: 'not_found' });
      }
    }

    res.json({ results });
  } catch(e) {
    console.error('admin poll-payments error:', e);
    res.status(500).json({ error: e.message });
  }
});

// ============================================
// VOUCHER ASSIGNMENT (server-side)
// ============================================

// Atomically claim a pending/confirmed transaction so only one process
// (retrieve-voucher, admin poll, etc.) can verify+deliver it at a time.
async function claimTransactionForVerification(paymentCode, currentStatus) {
  const { data } = await supabase.from('web_transactions')
    .update({ status: 'verifying' })
    .eq('payment_code', paymentCode)
    .eq('status', currentStatus)
    .select();
  return data && data.length > 0;
}

// Release a claim back to its original status if verification found nothing.
async function releaseTransactionClaim(paymentCode, revertStatus) {
  await supabase.from('web_transactions')
    .update({ status: revertStatus })
    .eq('payment_code', paymentCode)
    .eq('status', 'verifying');
}


async function assignVoucher(productId, siteName) {
  const siteClean = String(siteName || '').replace(/\s+/g, '').toLowerCase();

  const { data: vouchers } = await supabase.from('codes')
    .select('*').eq('product_id', String(productId)).eq('status', 'unused')
    .ilike('site_name', siteClean).limit(1);

  if (!vouchers || vouchers.length === 0) return null;

  const voucher = vouchers[0];
  const { data: updated } = await supabase.from('codes')
    .update({ status: 'used', used_timestamp: new Date().toISOString() })
    .eq('id', voucher.id).eq('status', 'unused').select();

  if (!updated || updated.length === 0) {
    // Race condition — retry once with different voucher
    const { data: retry } = await supabase.from('codes')
      .select('*').eq('product_id', String(productId)).eq('status', 'unused')
      .ilike('site_name', siteClean).neq('id', voucher.id).limit(1);

    if (!retry || retry.length === 0) return null;

    const { data: updated2 } = await supabase.from('codes')
      .update({ status: 'used', used_timestamp: new Date().toISOString() })
      .eq('id', retry[0].id).eq('status', 'unused').select();

    return updated2 && updated2.length > 0 ? retry[0].voucher_code : null;
  }

  return voucher.voucher_code;
}

// ============================================
// PAGE ROUTES
// ============================================
app.get('/', (req, res) => {
  res.setHeader('Cache-Control', 'no-cache, must-revalidate');
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'admin.html'));
});

// 404
app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// Global error handler
app.use((err, req, res, next) => {
  console.error('Server error:', err);
  res.status(500).json({ error: 'Internal server error' });
});

// ============================================
// START SERVER
// ============================================
app.listen(PORT, () => {
  console.log(`✅ KanBooster server running on port ${PORT}`);
  console.log(`🌐 Site: http://localhost:${PORT}`);
  console.log(`🔐 Admin: http://localhost:${PORT}/admin`);
  // Any purchase left half-way ('verifying') by a restart or crash goes back to pending so it can be re-checked
  supabase.from('web_transactions').update({ status: 'pending' }).eq('status', 'verifying')
    .then(() => console.log('Reset stuck verifying purchases'), e => console.error('verifying reset error:', e.message));
});
