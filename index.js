const express = require("express");
const cors = require("cors");
const pool = require("./db");
const XLSX = require("xlsx");
const multer = require("multer");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const upload = multer({ storage: multer.memoryStorage() });
require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = "techshop_secret_key_123";

app.use(cors());
app.use(express.json());

/* ============================================================
   API احراز هویت ادمین
   ============================================================ */
app.post("/api/auth/login", async (req, res) => {
  try {
    const { username, password } = req.body;
    const [users] = await pool.execute("SELECT * FROM admin_users WHERE username = ?", [username]);
    if (users.length === 0) return res.status(401).json({ error: "نام کاربری یا رمز اشتباه است" });
    const user = users[0];
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(401).json({ error: "نام کاربری یا رمز اشتباه است" });
    const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: "8h" });
    await pool.execute("INSERT INTO activity_logs (username, action, details) VALUES (?, ?, ?)", [user.username, "ورود به سیستم", `نقش: ${user.role}`]);
    res.json({ token, role: user.role, username: user.username });
  } catch (err) { res.status(500).json({ error: "خطا در سرور" }); }
});

/* ============================================================
   API لاگ فعالیت‌ها
   ============================================================ */
app.get("/api/logs", async (req, res) => {
  try {
    const [logs] = await pool.query("SELECT * FROM activity_logs ORDER BY id DESC LIMIT 100");
    res.json(logs);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   Middleware احراز هویت کاربر
   ============================================================ */
function authUser(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "دسترسی غیرمجاز" });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (decoded.type !== "user") return res.status(401).json({ error: "توکن نامعتبر" });
    req.user = decoded;
    next();
  } catch (err) { res.status(401).json({ error: "توکن منقضی" }); }
}

/* ============================================================
   تابع کمکی: ذخیره session کاربر
   ============================================================ */
async function saveUserSession(userId, token, req) {
  try {
    const crypto = require("crypto");
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    const ua = (req.headers["user-agent"] || "نامشخص").substring(0, 255);
    const ip = req.ip || req.connection?.remoteAddress || "نامشخص";

    await pool.execute(
      "INSERT INTO user_sessions (user_id, token_hash, device_info, ip_address) VALUES (?, ?, ?, ?)",
      [userId, tokenHash, ua, ip]
    );
  } catch (err) {
    console.error("خطا در ذخیره session:", err);
  }
}

/* ============================================================
   API داشبورد
   ============================================================ */
app.get("/api/dashboard", async (req, res) => {
  try {
    const [products] = await pool.query("SELECT COUNT(*) as total, SUM(stock) as stock_sum FROM products");
    const [orders] = await pool.query("SELECT COUNT(*) as total FROM orders");
    const today = new Date().toISOString().slice(0, 10);
    const [todayOrders] = await pool.query("SELECT COUNT(*) as count, SUM(grand_total) as sales FROM orders WHERE DATE(created_at) = ? AND status != 'cancelled'", [today]);
    const [pendingOrders] = await pool.query("SELECT COUNT(*) as count FROM orders WHERE status IN ('pending', 'paid')");
    const [lowStock] = await pool.query("SELECT id, name, stock FROM products WHERE stock <= 5 AND stock > 0 ORDER BY stock ASC");
    res.json({ productsCount: products[0].total || 0, ordersCount: orders[0].total || 0, todaySales: todayOrders[0].sales || 0, todayOrdersCount: todayOrders[0].count || 0, pendingOrders: pendingOrders[0].count || 0, lowStock });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   API محصولات (با مرتب‌سازی)
   ============================================================ */
app.get("/api/products", async (req, res) => {
  try {
    const { q, cat, sort } = req.query;
    let query = `
      SELECT p.*, COALESCE(AVG(r.rating), 0) as avg_rating, COUNT(r.id) as review_count
      FROM products p LEFT JOIN product_reviews r ON p.id = r.product_id WHERE 1=1
    `;
    let params = [];
    if (q) { query += " AND (p.name LIKE ? OR p.brand LIKE ? OR p.sku LIKE ?)"; params.push(`%${q}%`, `%${q}%`, `%${q}%`); }
    if (cat && cat !== 'all') { query += " AND p.cat = ?"; params.push(cat); }
    query += " GROUP BY p.id";
    switch (sort) {
      case "popular": query += " ORDER BY ((COALESCE(AVG(r.rating), 0) * 20) + (p.sales_count * 2)) DESC"; break;
      case "cheapest": query += " ORDER BY p.price ASC"; break;
      case "expensive": query += " ORDER BY p.price DESC"; break;
      case "best-selling": query += " ORDER BY p.sales_count DESC"; break;
      case "most-visited": query += " ORDER BY p.views DESC"; break;
      case "top-rated": query += " ORDER BY COALESCE(AVG(r.rating), 0) DESC"; break;
      default: query += " ORDER BY p.id DESC";
    }
    const [products] = await pool.query(query, params);
    for (const product of products) {
      const [variants] = await pool.execute("SELECT * FROM product_variants WHERE product_id = ?", [product.id]);
      product.variants = variants;
      product.avg_rating = parseFloat(product.avg_rating).toFixed(1);
    }
    res.json(products);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.put("/api/products/:id/view", async (req, res) => {
  try {
    await pool.execute("UPDATE products SET views = views + 1 WHERE id = ?", [req.params.id]);
    res.json({ message: "بازدید ثبت شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.post("/api/products", async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const { name, price, cat, icon, stock, brand, sku, variants } = req.body;
    const [result] = await conn.execute("INSERT INTO products (name, price, cat, icon, stock, brand, sku) VALUES (?, ?, ?, ?, ?, ?, ?)", [name, price, cat, icon || "📦", stock || 0, brand || null, sku || null]);
    const productId = result.insertId;
    if (variants && variants.length > 0) {
      for (const v of variants) { await conn.execute("INSERT INTO product_variants (product_id, name, price, stock) VALUES (?, ?, ?, ?)", [productId, v.name, v.price || null, v.stock || 0]); }
    }
    await conn.commit();
    await pool.execute("INSERT INTO activity_logs (username, action, details) VALUES (?, ?, ?)", ["admin", "افزودن محصول", `محصول: ${name}`]);
    res.status(201).json({ id: productId });
  } catch (err) { await conn.rollback(); res.status(500).json({ error: "خطا" }); } finally { conn.release(); }
});

app.put("/api/products/:id", async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const { name, price, cat, icon, stock, brand, sku, variants } = req.body;
    const id = req.params.id;
    await conn.execute("UPDATE products SET name=?, price=?, cat=?, icon=?, stock=?, brand=?, sku=? WHERE id=?", [name, price, cat, icon, stock, brand, sku, id]);
    await conn.execute("DELETE FROM product_variants WHERE product_id = ?", [id]);
    if (variants && variants.length > 0) {
      for (const v of variants) { await conn.execute("INSERT INTO product_variants (product_id, name, price, stock) VALUES (?, ?, ?, ?)", [id, v.name, v.price || null, v.stock || 0]); }
    }
    await conn.commit();
    await pool.execute("INSERT INTO activity_logs (username, action, details) VALUES (?, ?, ?)", ["admin", "ویرایش محصول", `محصول: ${name}`]);
    res.json({ message: "ویرایش شد" });
  } catch (err) { await conn.rollback(); res.status(500).json({ error: "خطا" }); } finally { conn.release(); }
});

app.delete("/api/products/:id", async (req, res) => {
  try {
    await pool.execute("DELETE FROM products WHERE id=?", [req.params.id]);
    await pool.execute("INSERT INTO activity_logs (username, action, details) VALUES (?, ?, ?)", ["admin", "حذف محصول", `شناسه: ${req.params.id}`]);
    res.json({ message: "حذف شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   API نظرات
   ============================================================ */
app.get("/api/products/:id/reviews", async (req, res) => {
  try {
    const [reviews] = await pool.execute("SELECT * FROM product_reviews WHERE product_id = ? ORDER BY id DESC", [req.params.id]);
    res.json(reviews);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.post("/api/products/:id/reviews", async (req, res) => {
  try {
    const { userName, rating, comment } = req.body;
    await pool.execute("INSERT INTO product_reviews (product_id, user_name, rating, comment) VALUES (?, ?, ?, ?)", [req.params.id, userName, rating, comment || ""]);
    await pool.execute("INSERT INTO activity_logs (username, action, details) VALUES (?, ?, ?)", ["مشتری", "ثبت نظر", `محصول: ${req.params.id}`]);
    res.status(201).json({ message: "نظر ثبت شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   API کدهای تخفیف
   ============================================================ */
app.post("/api/coupons/validate", async (req, res) => {
  try {
    const { code, cartTotal } = req.body;
    const [coupons] = await pool.execute("SELECT * FROM coupons WHERE code = ? AND is_active = 1 AND (expires_at IS NULL OR expires_at > NOW()) AND used_count < max_uses", [code.toUpperCase()]);
    if (coupons.length === 0) return res.status(404).json({ error: "کد نامعتبر است." });
    const coupon = coupons[0];
    if (cartTotal < coupon.min_cart_value) return res.status(400).json({ error: `حداقل سبد ${Number(coupon.min_cart_value).toLocaleString("fa-IR")} تومان است.` });
    let discountAmount = coupon.discount_type === "percentage" ? Math.floor((cartTotal * coupon.discount_value) / 100) : coupon.discount_value;
    if (discountAmount > cartTotal) discountAmount = cartTotal;
    res.json({ success: true, code: coupon.code, discountAmount, message: `تخفیف ${discountAmount.toLocaleString("fa-IR")} تومانی اعمال شد.` });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.post("/api/coupons/use", async (req, res) => {
  try {
    await pool.execute("UPDATE coupons SET used_count = used_count + 1 WHERE code = ?", [req.body.code]);
    res.json({ message: "کد مصرف شد." });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.get("/api/coupons", async (req, res) => {
  try {
    const [coupons] = await pool.query("SELECT * FROM coupons ORDER BY id DESC");
    res.json(coupons);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.post("/api/coupons", async (req, res) => {
  try {
    const { code, discountType, discountValue, minCartValue, maxUses, expiresAt } = req.body;
    await pool.execute("INSERT INTO coupons (code, discount_type, discount_value, min_cart_value, max_uses, expires_at) VALUES (?, ?, ?, ?, ?, ?)", [code.toUpperCase(), discountType, discountValue, minCartValue || 0, maxUses || 100, expiresAt || null]);
    res.status(201).json({ message: "کد ساخته شد." });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   API آپدیت گروهی و اکسل
   ============================================================ */
app.post("/api/products/bulk-update", async (req, res) => {
  try {
    const { updates } = req.body;
    const conn = await pool.getConnection();
    await conn.beginTransaction();
    for (const item of updates) { await conn.execute("UPDATE products SET price = ?, stock = ? WHERE id = ?", [item.price, item.stock, item.id]); }
    await conn.commit();
    conn.release();
    await pool.execute("INSERT INTO activity_logs (username, action, details) VALUES (?, ?, ?)", ["admin", "آپدیت گروهی", `${updates.length} محصول`]);
    res.json({ message: "آپدیت انجام شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.get("/api/products/export-excel", async (req, res) => {
  try {
    const [products] = await pool.query("SELECT id, name, brand, sku, price, stock FROM products");
    const ws = XLSX.utils.json_to_sheet(products.map(p => ({ "شناسه": p.id, "نام": p.name, "برند": p.brand, "کد کالا": p.sku, "قیمت": p.price, "موجودی": p.stock })));
    const wb = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(wb, ws, "محصولات");
    const buffer = XLSX.write(wb, { type: "buffer", bookType: "xlsx" });
    res.setHeader("Content-Disposition", "attachment; filename=products.xlsx");
    res.setHeader("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
    res.send(buffer);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.post("/api/products/import-excel", upload.single("file"), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: "فایلی نیست" });
    const wb = XLSX.read(req.file.buffer, { type: "buffer" });
    const data = XLSX.utils.sheet_to_json(wb.Sheets[wb.SheetNames[0]]);
    const conn = await pool.getConnection();
    await conn.beginTransaction();
    for (const row of data) {
      if (row["شناسه"] && row["قیمت"] !== undefined && row["موجودی"] !== undefined) {
        await conn.execute("UPDATE products SET price = ?, stock = ? WHERE id = ?", [row["قیمت"], row["موجودی"], row["شناسه"]]);
      }
    }
    await conn.commit();
    conn.release();
    await pool.execute("INSERT INTO activity_logs (username, action, details) VALUES (?, ?, ?)", ["admin", "ورودی اکسل", `${data.length} ردیف`]);
    res.json({ message: "اکسل پردازش شد", count: data.length });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   API سفارش‌ها
   ============================================================ */
app.post("/api/orders", async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const { customer, shipping, payment, items, subtotal, grandTotal } = req.body;
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let code = "TS-";
    for (let i = 0; i < 5; i++) code += chars[Math.floor(Math.random() * chars.length)];

    let userId = null;
    const token = req.headers.authorization?.split(" ")[1];
    if (token) {
      try {
        const decoded = jwt.verify(token, JWT_SECRET);
        if (decoded.type === "user") userId = decoded.id;
      } catch (e) {}
    }

    const [orderResult] = await conn.execute(
      `INSERT INTO orders (tracking_code, customer_first_name, customer_last_name, customer_phone, customer_email, shipping_province, shipping_city, shipping_address, shipping_postal_code, shipping_method, shipping_cost, payment_method, subtotal, grand_total, status, user_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)`,
      [code, customer.firstName, customer.lastName, customer.phone, customer.email || "", shipping.province, shipping.city, shipping.address, shipping.postalCode, shipping.methodLabel, shipping.cost, payment.methodLabel, subtotal, grandTotal, userId]
    );
    const orderId = orderResult.insertId;
    for (const item of items) {
      await conn.execute(`INSERT INTO order_items (order_id, product_id, product_name, product_price, quantity) VALUES (?, ?, ?, ?, ?)`, [orderId, item.id, item.name, item.price, item.qty]);
      await conn.execute("UPDATE products SET stock = stock - ? WHERE id = ?", [item.qty, item.id]);
      await conn.execute("UPDATE products SET sales_count = sales_count + ? WHERE id = ?", [item.qty, item.id]);
    }
    await conn.commit();
    res.status(201).json({ trackingCode: code });
  } catch (err) { await conn.rollback(); res.status(500).json({ error: "خطا" }); } finally { conn.release(); }
});

app.get("/api/orders", async (req, res) => {
  try {
    const { q, status } = req.query;
    let query = "SELECT * FROM orders WHERE 1=1";
    let params = [];
    if (q) { query += " AND (tracking_code LIKE ? OR customer_first_name LIKE ? OR customer_last_name LIKE ?)"; params.push(`%${q}%`, `%${q}%`, `%${q}%`); }
    if (status && status !== 'all') { query += " AND status = ?"; params.push(status); }
    query += " ORDER BY id DESC";
    const [orders] = await pool.query(query, params);
    for (const order of orders) {
      const [items] = await pool.execute("SELECT * FROM order_items WHERE order_id = ?", [order.id]);
      order.items = items;
    }
    res.json(orders);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   API پیگیری سفارش با کد (عمومی، بدون احراز هویت)
   ============================================================ */
app.get("/api/orders/track/:code", async (req, res) => {
  try {
    const [orders] = await pool.execute(
      "SELECT * FROM orders WHERE tracking_code = ?",
      [req.params.code]
    );
    if (orders.length === 0) return res.status(404).json({ error: "سفارش یافت نشد" });
    const order = orders[0];
    const [items] = await pool.execute("SELECT * FROM order_items WHERE order_id = ?", [order.id]);
    order.items = items;
    res.json(order);
  } catch (err) {
    res.status(500).json({ error: "خطا" });
  }
});

app.put("/api/orders/:id/status", async (req, res) => {
  try {
    await pool.execute("UPDATE orders SET status = ? WHERE id = ?", [req.body.status, req.params.id]);
    await pool.execute("INSERT INTO activity_logs (username, action, details) VALUES (?, ?, ?)", ["admin", "تغییر وضعیت سفارش", `شناسه: ${req.params.id} به ${req.body.status}`]);
    res.json({ message: "وضعیت به‌روز شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.post("/api/orders/:id/return", async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [orders] = await conn.execute("SELECT status FROM orders WHERE id = ?", [req.params.id]);
    if (orders.length === 0) throw new Error("سفارش یافت نشد");
    if (orders[0].status === "cancelled") throw new Error("قبلاً لغو شده");
    const [items] = await conn.execute("SELECT product_id, quantity FROM order_items WHERE order_id = ?", [req.params.id]);
    for (const item of items) {
      await conn.execute("UPDATE products SET stock = stock + ? WHERE id = ?", [item.quantity, item.product_id]);
      await conn.execute("UPDATE products SET sales_count = sales_count - ? WHERE id = ?", [item.quantity, item.product_id]);
    }
    await conn.execute("UPDATE orders SET status = 'cancelled' WHERE id = ?", [req.params.id]);
    await conn.commit();
    await pool.execute("INSERT INTO activity_logs (username, action, details) VALUES (?, ?, ?)", ["admin", "ثبت مرجوعی", `سفارش: ${req.params.id}`]);
    res.json({ message: "مرجوعی ثبت شد" });
  } catch (err) { await conn.rollback(); res.status(500).json({ error: "خطا" }); } finally { conn.release(); }
});

app.delete("/api/orders/:id", async (req, res) => {
  try {
    await pool.execute("DELETE FROM orders WHERE id = ?", [req.params.id]);
    await pool.execute("INSERT INTO activity_logs (username, action, details) VALUES (?, ?, ?)", ["admin", "حذف سفارش", `شناسه: ${req.params.id}`]);
    res.json({ message: "حذف شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   API نمودارها
   ============================================================ */
app.get("/api/dashboard/chart-sales", async (req, res) => {
  try {
    const query = `SELECT DATE(created_at) as date, SUM(grand_total) as total_sales FROM orders WHERE created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY) AND status != 'cancelled' GROUP BY DATE(created_at) ORDER BY date ASC`;
    const [rows] = await pool.query(query);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.get("/api/dashboard/chart-categories", async (req, res) => {
  try {
    const query = `SELECT p.cat as category, SUM(oi.quantity * oi.product_price) as total_sales FROM order_items oi JOIN products p ON oi.product_id = p.id JOIN orders o ON oi.order_id = o.id WHERE o.status != 'cancelled' GROUP BY p.cat`;
    const [rows] = await pool.query(query);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   API کاربران (OTP + رمز عبور)
   ============================================================ */
const otpStore = {};

app.post("/api/user/send-otp", async (req, res) => {
  const { phone } = req.body;
  if (!phone || !/^09\d{9}$/.test(phone)) return res.status(400).json({ error: "شماره نامعتبر است" });
  const code = Math.floor(100000 + Math.random() * 900000).toString();
  otpStore[phone] = { code, expires: Date.now() + 120000 };
  console.log(`📱 کد تایید برای ${phone}: ${code}`);
  res.json({ success: true, message: "کد ارسال شد." });
});

app.post("/api/user/verify-otp", async (req, res) => {
  const { phone, code } = req.body;
  const record = otpStore[phone];
  if (!record || record.code !== code || Date.now() > record.expires) return res.status(400).json({ error: "کد نامعتبر است" });
  delete otpStore[phone];
  try {
    let [users] = await pool.execute("SELECT * FROM users WHERE phone = ?", [phone]);
    let user;
    let hasPassword = false;
    if (users.length === 0) {
      const [result] = await pool.execute("INSERT INTO users (phone) VALUES (?)", [phone]);
      user = { id: result.insertId, phone, name: null };
    } else {
      user = users[0];
      hasPassword = !!user.password;
    }
    const token = jwt.sign({ id: user.id, phone: user.phone, type: "user" }, JWT_SECRET, { expiresIn: "30d" });
    await saveUserSession(user.id, token, req);
    res.json({
      success: true,
      token,
      user: { id: user.id, phone: user.phone, name: user.name },
      has_password: hasPassword
    });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.post("/api/user/login-password", async (req, res) => {
  try {
    const { phone, password } = req.body;
    if (!phone || !password) return res.status(400).json({ error: "شماره و رمز را وارد کنید" });

    const [users] = await pool.execute("SELECT * FROM users WHERE phone = ?", [phone]);
    if (users.length === 0) return res.status(401).json({ error: "شماره یا رمز اشتباه است" });

    const user = users[0];
    if (!user.password) return res.status(400).json({ error: "برای این شماره رمزی تنظیم نشده. با کد پیامکی وارد شوید." });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(401).json({ error: "شماره یا رمز اشتباه است" });

    const token = jwt.sign({ id: user.id, phone: user.phone, type: "user" }, JWT_SECRET, { expiresIn: "30d" });
    await saveUserSession(user.id, token, req);
    res.json({ token, user: { id: user.id, phone: user.phone, name: user.name }, has_password: true });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.post("/api/user/set-password", authUser, async (req, res) => {
  try {
    const { password } = req.body;
    if (!password || password.length < 8) return res.status(400).json({ error: "رمز حداقل ۸ کاراکتر" });
    if (!/[a-zA-Z]/.test(password) || !/\d/.test(password)) {
      return res.status(400).json({ error: "رمز باید شامل حرف و عدد باشد" });
    }
    const hash = await bcrypt.hash(password, 10);
    await pool.execute("UPDATE users SET password = ? WHERE id = ?", [hash, req.user.id]);
    res.json({ message: "رمز تنظیم شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   تغییر رمز عبور (با رمز فعلی)
   ============================================================ */
app.post("/api/user/change-password", authUser, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: "همه فیلدها الزامی است" });
    }
    if (newPassword.length < 8) {
      return res.status(400).json({ error: "رمز جدید حداقل ۸ کاراکتر" });
    }
    if (!/[a-zA-Z]/.test(newPassword) || !/\d/.test(newPassword)) {
      return res.status(400).json({ error: "رمز جدید باید شامل حرف و عدد باشد" });
    }

    // گرفتن رمز فعلی
    const [users] = await pool.execute("SELECT password FROM users WHERE id = ?", [req.user.id]);
    if (users.length === 0) return res.status(404).json({ error: "کاربر یافت نشد" });

    const user = users[0];
    if (!user.password) {
      return res.status(400).json({ error: "برای این حساب رمزی تنظیم نشده. اول رمز تنظیم کنید." });
    }

    const isMatch = await bcrypt.compare(currentPassword, user.password);
    if (!isMatch) return res.status(401).json({ error: "رمز فعلی اشتباه است" });

    const hash = await bcrypt.hash(newPassword, 10);
    await pool.execute("UPDATE users SET password = ? WHERE id = ?", [hash, req.user.id]);
    res.json({ message: "رمز عبور با موفقیت تغییر کرد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   لیست دستگاه‌های فعال
   ============================================================ */
app.get("/api/user/sessions", authUser, async (req, res) => {
  try {
    const [sessions] = await pool.execute(
      "SELECT id, device_info, ip_address, created_at, last_active FROM user_sessions WHERE user_id = ? ORDER BY last_active DESC",
      [req.user.id]
    );
    res.json(sessions);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   خروج از یک دستگاه
   ============================================================ */
app.delete("/api/user/sessions/:id", authUser, async (req, res) => {
  try {
    const [result] = await pool.execute(
      "DELETE FROM user_sessions WHERE id = ? AND user_id = ?",
      [req.params.id, req.user.id]
    );
    if (result.affectedRows === 0) return res.status(404).json({ error: "دستگاه یافت نشد" });
    res.json({ message: "از دستگاه خارج شدید" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   خروج از همه دستگاه‌ها
   ============================================================ */
app.delete("/api/user/sessions", authUser, async (req, res) => {
  try {
    await pool.execute("DELETE FROM user_sessions WHERE user_id = ?", [req.user.id]);
    res.json({ message: "از همه دستگاه‌ها خارج شدید" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.get("/api/user/profile", authUser, async (req, res) => {
  try {
    const [users] = await pool.execute("SELECT id, phone, name, email FROM users WHERE id = ?", [req.user.id]);
    res.json(users[0]);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   API تیکت‌های پشتیبانی
   ============================================================ */

/* ایجاد تیکت جدید */
app.post("/api/user/tickets", authUser, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const { subject, category, message, priority } = req.body;

    if (!subject || !message || !category) {
      return res.status(400).json({ error: "موضوع، دسته و پیام الزامی است" });
    }
    if (subject.length > 200) return res.status(400).json({ error: "موضوع حداکثر ۲۰۰ کاراکتر" });
    if (message.length < 10) return res.status(400).json({ error: "پیام حداقل ۱۰ کاراکتر" });

    const validCategories = ["technical", "order", "return", "suggestion", "other"];
    if (!validCategories.includes(category)) return res.status(400).json({ error: "دسته نامعتبر" });

    const validPriorities = ["low", "normal", "high"];
    const prio = validPriorities.includes(priority) ? priority : "normal";

    const [result] = await conn.execute(
      "INSERT INTO tickets (user_id, subject, category, priority, status) VALUES (?, ?, ?, ?, 'open')",
      [req.user.id, subject, category, prio]
    );
    const ticketId = result.insertId;

    // اولین پیام (متن کاربر)
    await conn.execute(
      "INSERT INTO ticket_messages (ticket_id, sender_type, sender_name, message) VALUES (?, 'user', ?, ?)",
      [ticketId, "کاربر", message]
    );

    await conn.commit();
    res.status(201).json({ id: ticketId, message: "تیکت ثبت شد" });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: "خطا" });
  } finally { conn.release(); }
});

/* لیست تیکت‌های کاربر */
app.get("/api/user/tickets", authUser, async (req, res) => {
  try {
    const [tickets] = await pool.execute(
      `SELECT t.*, 
        (SELECT COUNT(*) FROM ticket_messages WHERE ticket_id = t.id) as message_count,
        (SELECT message FROM ticket_messages WHERE ticket_id = t.id ORDER BY id DESC LIMIT 1) as last_message,
        (SELECT created_at FROM ticket_messages WHERE ticket_id = t.id ORDER BY id DESC LIMIT 1) as last_message_at
       FROM tickets t WHERE t.user_id = ? ORDER BY t.updated_at DESC`,
      [req.user.id]
    );
    res.json(tickets);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* جزئیات تیکت + پیام‌ها */
app.get("/api/user/tickets/:id", authUser, async (req, res) => {
  try {
    const [tickets] = await pool.execute(
      "SELECT * FROM tickets WHERE id = ? AND user_id = ?",
      [req.params.id, req.user.id]
    );
    if (tickets.length === 0) return res.status(404).json({ error: "تیکت یافت نشد" });

    const [messages] = await pool.execute(
      "SELECT * FROM ticket_messages WHERE ticket_id = ? ORDER BY id ASC",
      [req.params.id]
    );
    res.json({ ticket: tickets[0], messages });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ارسال پیام جدید به تیکت (توسط کاربر) */
app.post("/api/user/tickets/:id/messages", authUser, async (req, res) => {
  try {
    const { message } = req.body;
    if (!message || message.trim().length < 1) return res.status(400).json({ error: "پیام خالی است" });

    // چک کن تیکت مال کاربره و بازه
    const [tickets] = await pool.execute(
      "SELECT status FROM tickets WHERE id = ? AND user_id = ?",
      [req.params.id, req.user.id]
    );
    if (tickets.length === 0) return res.status(404).json({ error: "تیکت یافت نشد" });
    if (tickets[0].status === "closed") return res.status(400).json({ error: "این تیکت بسته شده است" });

    await pool.execute(
      "INSERT INTO ticket_messages (ticket_id, sender_type, sender_name, message) VALUES (?, 'user', ?, ?)",
      [req.params.id, "کاربر", message.trim()]
    );
    // آپدیت updated_at تیکت
    await pool.execute("UPDATE tickets SET updated_at = NOW(), status = 'open' WHERE id = ?", [req.params.id]);

    res.json({ message: "پیام ارسال شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* بستن تیکت توسط کاربر */
app.put("/api/user/tickets/:id/close", authUser, async (req, res) => {
  try {
    const [result] = await pool.execute(
      "UPDATE tickets SET status = 'closed' WHERE id = ? AND user_id = ?",
      [req.params.id, req.user.id]
    );
    if (result.affectedRows === 0) return res.status(404).json({ error: "تیکت یافت نشد" });
    res.json({ message: "تیکت بسته شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   API تیکت‌های ادمین
   ============================================================ */

/* لیست همه تیکت‌ها برای ادمین */
app.get("/api/admin/tickets", async (req, res) => {
  try {
    const { status, category } = req.query;
    let query = `SELECT t.*, u.phone as user_phone, u.name as user_name,
      (SELECT COUNT(*) FROM ticket_messages WHERE ticket_id = t.id) as message_count,
      (SELECT message FROM ticket_messages WHERE ticket_id = t.id ORDER BY id DESC LIMIT 1) as last_message
      FROM tickets t JOIN users u ON t.user_id = u.id WHERE 1=1`;
    const params = [];
    if (status && status !== "all") { query += " AND t.status = ?"; params.push(status); }
    if (category && category !== "all") { query += " AND t.category = ?"; params.push(category); }
    query += " ORDER BY t.status = 'open' DESC, t.updated_at DESC";

    const [tickets] = await pool.execute(query, params);
    res.json(tickets);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* جزئیات تیکت (ادمین) */
app.get("/api/admin/tickets/:id", async (req, res) => {
  try {
    const [tickets] = await pool.execute(
      "SELECT t.*, u.phone as user_phone, u.name as user_name FROM tickets t JOIN users u ON t.user_id = u.id WHERE t.id = ?",
      [req.params.id]
    );
    if (tickets.length === 0) return res.status(404).json({ error: "تیکت یافت نشد" });
    const [messages] = await pool.execute(
      "SELECT * FROM ticket_messages WHERE ticket_id = ? ORDER BY id ASC",
      [req.params.id]
    );
    res.json({ ticket: tickets[0], messages });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* پاسخ ادمین */
app.post("/api/admin/tickets/:id/messages", async (req, res) => {
  try {
    const { message, adminName } = req.body;
    if (!message || message.trim().length < 1) return res.status(400).json({ error: "پیام خالی است" });

    const [tickets] = await pool.execute("SELECT id FROM tickets WHERE id = ?", [req.params.id]);
    if (tickets.length === 0) return res.status(404).json({ error: "تیکت یافت نشد" });

    await pool.execute(
      "INSERT INTO ticket_messages (ticket_id, sender_type, sender_name, message) VALUES (?, 'admin', ?, ?)",
      [req.params.id, adminName || "پشتیبانی", message.trim()]
    );
    await pool.execute(
      "UPDATE tickets SET updated_at = NOW(), status = CASE WHEN status = 'open' THEN 'answered' ELSE status END WHERE id = ?",
      [req.params.id]
    );
    res.json({ message: "پاسخ ارسال شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* تغییر وضعیت تیکت توسط ادمین */
app.put("/api/admin/tickets/:id/status", async (req, res) => {
  try {
    const { status } = req.body;
    const valid = ["open", "answered", "closed"];
    if (!valid.includes(status)) return res.status(400).json({ error: "وضعیت نامعتبر" });

    await pool.execute("UPDATE tickets SET status = ? WHERE id = ?", [status, req.params.id]);
    res.json({ message: "وضعیت به‌روز شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.put("/api/user/profile", authUser, async (req, res) => {
  try {
    await pool.execute("UPDATE users SET name = ?, email = ? WHERE id = ?", [req.body.name, req.body.email, req.user.id]);
    res.json({ message: "ویرایش شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.get("/api/user/orders", authUser, async (req, res) => {
  try {
    const { status } = req.query;
    let query = "SELECT * FROM orders WHERE user_id = ?";
    const params = [req.user.id];

    if (status && status !== "all") {
      query += " AND status = ?";
      params.push(status);
    }
    query += " ORDER BY id DESC";

    const [orders] = await pool.execute(query, params);
    for (const order of orders) {
      const [items] = await pool.execute("SELECT * FROM order_items WHERE order_id = ?", [order.id]);
      order.items = items;
    }
    res.json(orders);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   API داشبورد کاربر (آمار یکجا)
   ============================================================ */
app.get("/api/user/dashboard", authUser, async (req, res) => {
  try {
    // تعداد سفارشات فعال (غیر از delivered و cancelled)
    const [activeOrders] = await pool.execute(
      "SELECT COUNT(*) as count FROM orders WHERE user_id = ? AND status NOT IN ('delivered', 'cancelled')",
      [req.user.id]
    );

    // تعداد کل سفارشات
    const [totalOrders] = await pool.execute(
      "SELECT COUNT(*) as count FROM orders WHERE user_id = ?",
      [req.user.id]
    );

    // مبلغ کل خریدها (فقط پرداخت‌شده/تحویل‌شده)
    const [totalSpent] = await pool.execute(
      "SELECT COALESCE(SUM(grand_total), 0) as sum FROM orders WHERE user_id = ? AND status IN ('paid', 'shipped', 'delivered')",
      [req.user.id]
    );

    // تعداد علاقه‌مندی‌ها
    const [wishlistCount] = await pool.execute(
      "SELECT COUNT(*) as count FROM wishlists WHERE user_id = ?",
      [req.user.id]
    );

    // آخرین سفارش
    const [latestOrders] = await pool.execute(
      "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC LIMIT 1",
      [req.user.id]
    );
    let latestOrder = null;
    if (latestOrders.length > 0) {
      latestOrder = latestOrders[0];
      const [items] = await pool.execute(
        "SELECT * FROM order_items WHERE order_id = ?",
        [latestOrder.id]
      );
      latestOrder.items = items;
    }

    // امتیاز وفاداری = به ازای هر ۱۰,۰۰۰ تومان خرید، ۱ امتیاز
    const loyaltyPoints = Math.floor((Number(totalSpent[0].sum) || 0) / 10000);

    res.json({
      activeOrdersCount: activeOrders[0].count,
      totalOrdersCount: totalOrders[0].count,
      totalSpent: Number(totalSpent[0].sum) || 0,
      wishlistCount: wishlistCount[0].count,
      loyaltyPoints: loyaltyPoints,
      latestOrder: latestOrder,
    });
  } catch (err) {
    console.error("Dashboard error:", err);
    res.status(500).json({ error: "خطا" });
  }
});

/* ============================================================
   API آدرس‌ها
   ============================================================ */
app.get("/api/user/addresses", authUser, async (req, res) => {
  try {
    const [addresses] = await pool.execute("SELECT * FROM user_addresses WHERE user_id = ?", [req.user.id]);
    res.json(addresses);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.post("/api/user/addresses", authUser, async (req, res) => {
  try {
    const { title, province, city, address, postalCode } = req.body;
    if (req.body.isDefault) {
      await pool.execute("UPDATE user_addresses SET is_default = FALSE WHERE user_id = ?", [req.user.id]);
    }
    const isDefault = req.body.isDefault ? 1 : 0;
    await pool.execute(
      "INSERT INTO user_addresses (user_id, title, province, city, address, postal_code, is_default) VALUES (?, ?, ?, ?, ?, ?, ?)",
      [req.user.id, title, province, city, address, postalCode, isDefault]
    );
    res.status(201).json({ message: "آدرس ذخیره شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.delete("/api/user/addresses/:id", authUser, async (req, res) => {
  try {
    await pool.execute("DELETE FROM user_addresses WHERE id = ? AND user_id = ?", [req.params.id, req.user.id]);
    res.json({ message: "حذف شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ویرایش آدرس */
app.put("/api/user/addresses/:id", authUser, async (req, res) => {
  try {
    const { title, province, city, address, postalCode } = req.body;
    const [result] = await pool.execute(
      "UPDATE user_addresses SET title = ?, province = ?, city = ?, address = ?, postal_code = ? WHERE id = ? AND user_id = ?",
      [title, province, city, address, postalCode, req.params.id, req.user.id]
    );
    if (result.affectedRows === 0) return res.status(404).json({ error: "آدرس یافت نشد" });
    res.json({ message: "آدرس ویرایش شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* تنظیم آدرس به عنوان پیش‌فرض */
app.put("/api/user/addresses/:id/default", authUser, async (req, res) => {
  try {
    // اول همه رو غیرپیش‌فرض کن
    await pool.execute("UPDATE user_addresses SET is_default = FALSE WHERE user_id = ?", [req.user.id]);
    // بعد این یکی رو پیش‌فرض کن
    const [result] = await pool.execute(
      "UPDATE user_addresses SET is_default = TRUE WHERE id = ? AND user_id = ?",
      [req.params.id, req.user.id]
    );
    if (result.affectedRows === 0) return res.status(404).json({ error: "آدرس یافت نشد" });
    res.json({ message: "آدرس پیش‌فرض تنظیم شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* ============================================================
   API علاقه‌مندی‌ها (Wishlist)
   ============================================================ */
app.get("/api/user/wishlist", authUser, async (req, res) => {
  try {
    const [items] = await pool.execute(
      `SELECT w.id as wishlist_id, p.* FROM wishlists w JOIN products p ON w.product_id = p.id WHERE w.user_id = ?`, [req.user.id]
    );
    res.json(items);
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

/* چک کردن اینکه محصول توی wishlist هست یا نه */
app.get("/api/user/wishlist/check/:productId", authUser, async (req, res) => {
  try {
    const [rows] = await pool.execute(
      "SELECT id FROM wishlists WHERE user_id = ? AND product_id = ?",
      [req.user.id, req.params.productId]
    );
    res.json({ inWishlist: rows.length > 0 });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.post("/api/user/wishlist", authUser, async (req, res) => {
  try {
    const { productId } = req.body;
    const [existing] = await pool.execute("SELECT * FROM wishlists WHERE user_id = ? AND product_id = ?", [req.user.id, productId]);
    if (existing.length > 0) return res.status(400).json({ error: "این محصول از قبل در لیست است." });
    await pool.execute("INSERT INTO wishlists (user_id, product_id) VALUES (?, ?)", [req.user.id, productId]);
    res.status(201).json({ message: "به علاقه‌مندی‌ها اضافه شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.delete("/api/user/wishlist/:productId", authUser, async (req, res) => {
  try {
    await pool.execute("DELETE FROM wishlists WHERE user_id = ? AND product_id = ?", [req.user.id, req.params.productId]);
    res.json({ message: "حذف شد" });
  } catch (err) { res.status(500).json({ error: "خطا" }); }
});

app.listen(PORT, () => {
  console.log(`🚀 سرور روی http://localhost:${PORT} اجرا شد`);
});