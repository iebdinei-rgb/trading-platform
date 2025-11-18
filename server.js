import express from 'express';
import cors from 'cors';
import sqlite3 from 'sqlite3';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { v4 as uuidv4 } from 'uuid';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = 3001;
const JWT_SECRET = 'abu-masoud-secret-key-2024';

// Middleware
app.use(cors());
app.use(express.json());

// إنشاء قاعدة البيانات
const dbPath = path.join(__dirname, 'trading.db');
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) console.error('Database error:', err);
  else console.log('✅ قاعدة البيانات متصلة');
});

// Helper functions
const dbRun = (sql, params = []) => {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function(err) {
      if (err) reject(err);
      else resolve(this);
    });
  });
};

const dbGet = (sql, params = []) => {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) reject(err);
      else resolve(row);
    });
  });
};

const dbAll = (sql, params = []) => {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) reject(err);
      else resolve(rows || []);
    });
  });
};

// إنشاء حساب الإدمن الافتراضي
async function createAdminAccount() {
  try {
    const adminExists = await dbGet('SELECT id FROM users WHERE email = ?', ['badhr5@gmail.com']);
    if (!adminExists) {
      const adminPassword = '$2a$10$X4VZKXoGHXJgV8kCKbhW6u8jgHu835InIjjRF3dSQOuhWz4huEl.e'; // AbuMasoud@2024#SecureAdmin!Tr@d1ng
      await dbRun(
        'INSERT INTO users (id, email, password, name, role, status) VALUES (?, ?, ?, ?, ?, ?)',
        [uuidv4(), 'badhr5@gmail.com', adminPassword, 'أبو مسعود', 'admin', 'active']
      );
      console.log('✅ تم إنشاء حساب الإدمن: badhr5@gmail.com');
    }
  } catch (error) {
    console.error('Error creating admin:', error);
  }
}

// إنشاء الجداول
async function initializeDB() {
  try {
    await dbRun(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        name TEXT,
        role TEXT DEFAULT 'user',
        status TEXT DEFAULT 'active',
        balance REAL DEFAULT 0,
        frozen_balance REAL DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        last_login DATETIME,
        is_online INTEGER DEFAULT 0
      )
    `);

    await dbRun(`
      CREATE TABLE IF NOT EXISTS trades (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        pair TEXT NOT NULL,
        type TEXT NOT NULL,
        entry_price REAL NOT NULL,
        quantity REAL NOT NULL,
        leverage REAL DEFAULT 1,
        stop_loss REAL,
        take_profit REAL,
        profit_loss REAL DEFAULT 0,
        status TEXT DEFAULT 'open',
        opened_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        closed_at DATETIME,
        FOREIGN KEY (user_id) REFERENCES users(id)
      )
    `);

    await dbRun(`
      CREATE TABLE IF NOT EXISTS deposits (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        amount REAL NOT NULL,
        status TEXT DEFAULT 'pending',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        reviewed_at DATETIME,
        FOREIGN KEY (user_id) REFERENCES users(id)
      )
    `);

    await dbRun(`
      CREATE TABLE IF NOT EXISTS withdrawals (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        amount REAL NOT NULL,
        status TEXT DEFAULT 'pending',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        reviewed_at DATETIME,
        FOREIGN KEY (user_id) REFERENCES users(id)
      )
    `);

    console.log('✅ الجداول جاهزة');
    
    // إنشاء حساب الإدمن
    await createAdminAccount();
  } catch (error) {
    console.error('Database initialization error:', error);
  }
}

// التحقق من التوكن
const verifyToken = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'لا يوجد توكن' });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    res.status(401).json({ error: 'توكن غير صحيح' });
  }
};

// التحقق من صلاحيات الإدارة
const verifyAdmin = (req, res, next) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'ليس لديك صلاحيات إدارية' });
  }
  next();
};

// ==================== ROUTES ====================

// تسجيل مستخدم جديد
app.post('/api/register', async (req, res) => {
  try {
    const { email, password, name } = req.body;

    const existing = await dbGet('SELECT id FROM users WHERE email = ?', [email]);
    if (existing) {
      return res.status(400).json({ error: 'البريد مسجل بالفعل' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const userId = uuidv4();

    await dbRun(
      'INSERT INTO users (id, email, password, name) VALUES (?, ?, ?, ?)',
      [userId, email, hashedPassword, name || 'مستخدم']
    );

    res.json({ success: true, message: 'تم التسجيل بنجاح' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// تسجيل الدخول
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await dbGet('SELECT * FROM users WHERE email = ?', [email]);
    if (!user) {
      return res.status(401).json({ error: 'بيانات دخول غير صحيحة' });
    }

    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(401).json({ error: 'بيانات دخول غير صحيحة' });
    }

    await dbRun(
      'UPDATE users SET last_login = CURRENT_TIMESTAMP, is_online = 1 WHERE id = ?',
      [user.id]
    );

    const token = jwt.sign(
      { userId: user.id, email: user.email, role: user.role },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      success: true,
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role,
        balance: user.balance
      }
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// الحصول على معلومات المستخدم
app.get('/api/profile', verifyToken, async (req, res) => {
  try {
    const user = await dbGet('SELECT * FROM users WHERE id = ?', [req.user.userId]);
    res.json(user);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// فتح صفقة
app.post('/api/open-trade', verifyToken, async (req, res) => {
  try {
    const { pair, type, entry_price, quantity, leverage } = req.body;

    const user = await dbGet('SELECT balance FROM users WHERE id = ?', [req.user.userId]);
    const requiredBalance = (entry_price * quantity) / leverage;

    if (user.balance < requiredBalance) {
      return res.status(400).json({ error: 'رصيد غير كافي' });
    }

    const tradeId = uuidv4();
    await dbRun(
      `INSERT INTO trades (id, user_id, pair, type, entry_price, quantity, leverage)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [tradeId, req.user.userId, pair, type, entry_price, quantity, leverage]
    );

    await dbRun(
      'UPDATE users SET balance = balance - ?, frozen_balance = frozen_balance + ? WHERE id = ?',
      [requiredBalance, requiredBalance, req.user.userId]
    );

    res.json({ success: true, tradeId });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// إغلاق صفقة
app.post('/api/close-trade', verifyToken, async (req, res) => {
  try {
    const { tradeId, close_price } = req.body;

    const trade = await dbGet('SELECT * FROM trades WHERE id = ? AND user_id = ?', [tradeId, req.user.userId]);
    if (!trade) {
      return res.status(404).json({ error: 'الصفقة غير موجودة' });
    }

    let profitLoss = 0;
    if (trade.type === 'buy') {
      profitLoss = (close_price - trade.entry_price) * trade.quantity;
    } else {
      profitLoss = (trade.entry_price - close_price) * trade.quantity;
    }

    const frozenAmount = (trade.entry_price * trade.quantity) / trade.leverage;

    await dbRun(
      'UPDATE trades SET status = ?, closed_at = CURRENT_TIMESTAMP, profit_loss = ? WHERE id = ?',
      ['closed', profitLoss, tradeId]
    );

    await dbRun(
      'UPDATE users SET frozen_balance = frozen_balance - ?, balance = balance + ? WHERE id = ?',
      [frozenAmount, frozenAmount + profitLoss, req.user.userId]
    );

    res.json({ success: true, profitLoss });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// الحصول على الصفقات المفتوحة
app.get('/api/open-trades', verifyToken, async (req, res) => {
  try {
    const trades = await dbAll(
      'SELECT * FROM trades WHERE user_id = ? AND status = ?',
      [req.user.userId, 'open']
    );
    res.json(trades);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// طلب إيداع
app.post('/api/deposit-request', verifyToken, async (req, res) => {
  try {
    const { amount } = req.body;
    const depositId = uuidv4();

    await dbRun(
      'INSERT INTO deposits (id, user_id, amount) VALUES (?, ?, ?)',
      [depositId, req.user.userId, amount]
    );

    res.json({ success: true, depositId });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// لوحة التحكم الإدارية
app.get('/api/admin/dashboard', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const totalUsers = await dbGet('SELECT COUNT(*) as count FROM users');
    const onlineUsers = await dbGet('SELECT COUNT(*) as count FROM users WHERE is_online = 1');
    const totalBalance = await dbGet('SELECT SUM(balance) as total FROM users');
    const pendingDeposits = await dbGet('SELECT COUNT(*) as count FROM deposits WHERE status = ?', ['pending']);
    const openTrades = await dbGet('SELECT COUNT(*) as count FROM trades WHERE status = ?', ['open']);

    res.json({
      totalUsers: totalUsers.count,
      onlineUsers: onlineUsers.count,
      totalBalance: totalBalance.total || 0,
      pendingDeposits: pendingDeposits.count,
      openTrades: openTrades.count
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// قبول إيداع
app.post('/api/admin/approve-deposit', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { depositId, amount } = req.body;

    const deposit = await dbGet('SELECT * FROM deposits WHERE id = ?', [depositId]);
    if (!deposit) {
      return res.status(404).json({ error: 'الطلب غير موجود' });
    }

    await dbRun('UPDATE deposits SET status = ? WHERE id = ?', ['approved', depositId]);
    await dbRun('UPDATE users SET balance = balance + ? WHERE id = ?', [amount, deposit.user_id]);

    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', message: 'منصة أبو مسعود تعمل' });
});

// Start server
initializeDB().then(() => {
  app.listen(PORT, () => {
    console.log(`\n🐎 منصة أبو مسعود للتداول`);
    console.log(`✅ الخادم يعمل على المنفذ: ${PORT}`);
    console.log(`📍 الرابط: http://localhost:${PORT}`);
    console.log(`🔐 البريد الإداري: badhr5@gmail.com\n`);
  });
});
