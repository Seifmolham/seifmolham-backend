/**
 * SEIF MOLHAM HRIS — BACKEND (single-file build for Railway)
 * Express + MongoDB + JWT + Role-based access + GridFS file storage (no Cloudinary)
 * Includes: Auth, Employees, Leaves, Performance, Documents (upload/download/delete)
 * Auto-admin bootstrap via env on first start.
 */
const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const { Readable } = require("stream");

dotenv.config();
const app = express();
app.use(cors());
app.use(express.json());

// ===== MongoDB & GridFS =====
let gridBucket;
async function connectDB() {
  try {
    await mongoose.connect(process.env.MONGO_URI);
    console.log("✅ MongoDB connected");
    const db = mongoose.connection.db;
    gridBucket = new mongoose.mongo.GridFSBucket(db, { bucketName: "uploads" });
    console.log("✅ GridFS ready");
  } catch (e) {
    console.error("❌ Mongo error:", e.message);
    process.exit(1);
  }
}

// ===== Models =====
const UserSchema = new mongoose.Schema({
  email: { type: String, unique: true, required: true },
  password: { type: String, required: true },
  name: { type: String, required: true },
  role: { type: String, enum: ["admin", "employee"], default: "employee" },
}, { timestamps: true });
UserSchema.pre("save", async function (next) {
  if (!this.isModified("password")) return next();
  this.password = await bcrypt.hash(this.password, 10);
  next();
});
UserSchema.methods.matchPassword = function (pwd) { return bcrypt.compare(pwd, this.password); };
const User = mongoose.model("User", UserSchema);

const EmployeeSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  jobTitle: String, department: String, phone: String, location: String, startDate: Date,
}, { timestamps: true });
const Employee = mongoose.model("Employee", EmployeeSchema);

const LeaveSchema = new mongoose.Schema({
  employee: { type: mongoose.Schema.Types.ObjectId, ref: "Employee", required: true },
  type: { type: String, required: true },
  startDate: Date, endDate: Date, reason: String,
  status: { type: String, enum: ["Pending","Approved","Rejected","Cancelled"], default: "Pending" },
}, { timestamps: true });
const Leave = mongoose.model("Leave", LeaveSchema);

const PerformanceSchema = new mongoose.Schema({
  employee: { type: mongoose.Schema.Types.ObjectId, ref: "Employee", required: true },
  reviewer: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  period: { type: String, required: true }, rating: { type: Number, min: 1, max: 5, required: true },
  comments: String,
}, { timestamps: true });
const PerformanceReview = mongoose.model("PerformanceReview", PerformanceSchema);

const DocumentSchema = new mongoose.Schema({
  employee: { type: mongoose.Schema.Types.ObjectId, ref: "Employee", required: true },
  fileName: { type: String, required: true },
  fileId: { type: mongoose.Schema.Types.ObjectId, required: true }, // GridFS file _id
  category: { type: String, default: "Other" },
  size: { type: Number, default: 0 },
  mimeType: { type: String, default: "application/octet-stream" },
}, { timestamps: true });
const Document = mongoose.model("Document", DocumentSchema);

// ===== Auth & Roles =====
function auth(req, res, next) {
  const token = req.header("Authorization")?.replace("Bearer ", "");
  if (!token) return res.status(401).json({ message: "No token" });
  try { req.user = jwt.verify(token, process.env.JWT_SECRET); return next(); }
  catch { return res.status(401).json({ message: "Invalid token" }); }
}
function role(allowed) {
  return (req, res, next) => (!allowed.includes(req.user.role) ? res.status(403).json({ message:"Forbidden" }) : next());
}

// ===== Bootstrap admin (first run) =====
async function ensureAdmin() {
  const existing = await User.findOne({ role: "admin" });
  if (existing) return;
  const email = process.env.ADMIN_EMAIL || "smolham@valu.com.eg";
  const password = process.env.ADMIN_PASSWORD || "Valu12345--";
  const name = process.env.ADMIN_NAME || "Seif Molham";
  const admin = new User({ email, password, name, role: "admin" });
  await admin.save();
  await new Employee({ user: admin._id, jobTitle: "HR Manager", department: "Human Resources", phone: "01000000001", location: "Cairo", startDate: new Date("2020-01-01") }).save();
  const e1 = new User({ email: "ramy.zayed@example.com", password: "Password123!", name: "Ramy Zayed", role: "employee" });
  await e1.save();
  await new Employee({ user: e1._id, jobTitle: "Software Engineer", department: "Engineering", phone: "01000000002", location: "Alexandria", startDate: new Date("2021-06-15") }).save();
  const e2 = new User({ email: "mohamed.mounir@example.com", password: "Password123!", name: "Mohamed Mounir", role: "employee" });
  await e2.save();
  await new Employee({ user: e2._id, jobTitle: "Sales Specialist", department: "Sales", phone: "01000000003", location: "Giza", startDate: new Date("2022-03-10") }).save();
  console.log("✅ Bootstrapped admin + sample employees");
}

// ===== Health =====
app.get("/", (req, res) => res.json({ ok: true }));

// ===== Auth =====
app.post("/api/auth/register", auth, role(["admin"]), async (req, res) => {
  try {
    const { email, password, name, role: userRole = "employee" } = req.body;
    if (await User.findOne({ email })) return res.status(400).json({ message: "Email already registered" });
    const u = new User({ email, password, name, role: userRole });
    await u.save();
    res.status(201).json({ id: u._id });
  } catch { res.status(500).json({ message: "Server error" }); }
});
app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const u = await User.findOne({ email });
    if (!u || !(await u.matchPassword(password))) return res.status(400).json({ message: "Invalid credentials" });
    const payload = { id: u._id, role: u.role, name: u.name };
    const token = jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: "7d" });
    res.json({ token, user: payload });
  } catch { res.status(500).json({ message: "Server error" }); }
});

// ===== Employees =====
app.get("/api/employees", auth, role(["admin"]), async (req, res) => {
  res.json(await Employee.find().populate("user", "name email role"));
});
app.get("/api/employees/me", auth, async (req, res) => {
  const me = await Employee.findOne({ user: req.user.id }).populate("user", "name email role");
  if (!me) return res.status(404).json({ message: "Employee not found" });
  res.json(me);
});
app.post("/api/employees", auth, role(["admin"]), async (req, res) => {
  try {
    const { email, password, name, jobTitle, department, phone, location, startDate, role: userRole = "employee" } = req.body;
    if (await User.findOne({ email })) return res.status(400).json({ message: "Email already used" });
    const u = new User({ email, password, name, role: userRole });
    await u.save();
    const e = await new Employee({ user: u._id, jobTitle, department, phone, location, startDate }).save();
    res.status(201).json(await Employee.findById(e._id).populate("user", "name email role"));
  } catch { res.status(500).json({ message: "Server error" }); }
});
app.put("/api/employees/:id", auth, async (req, res) => {
  const e = await Employee.findById(req.params.id).populate("user");
  if (!e) return res.status(404).json({ message: "Employee not found" });
  if (req.user.role !== "admin" && String(e.user._id) !== req.user.id) return res.status(403).json({ message: "Forbidden" });
  const { name, email, jobTitle, department, phone, location, startDate } = req.body;
  if (name) e.user.name = name;
  if (email) e.user.email = email;
  await e.user.save();
  Object.assign(e, { jobTitle, department, phone, location, startDate });
  await e.save();
  res.json(await Employee.findById(e._id).populate("user", "name email role"));
});
app.delete("/api/employees/:id", auth, role(["admin"]), async (req, res) => {
  const e = await Employee.findById(req.params.id);
  if (!e) return res.status(404).json({ message: "Employee not found" });
  await User.findByIdAndDelete(e.user);
  await Employee.findByIdAndDelete(e._id);
  res.json({ message: "Employee deleted" });
});

// ===== Leaves =====
app.get("/api/leaves", auth, async (req, res) => {
  if (req.user.role === "admin") {
    const all = await Leave.find().populate({ path:"employee", populate:{ path:"user", select:"name email" } });
    return res.json(all);
  }
  const emp = await Employee.findOne({ user: req.user.id });
  res.json(await Leave.find({ employee: emp._id }));
});
app.post("/api/leaves", auth, async (req, res) => {
  const emp = req.user.role === "admin" && req.body.employeeId
    ? await Employee.findById(req.body.employeeId)
    : await Employee.findOne({ user: req.user.id });
  if (!emp) return res.status(404).json({ message: "Employee not found" });
  const leave = await new Leave({ employee: emp._id, type: req.body.type, startDate: req.body.startDate, endDate: req.body.endDate, reason: req.body.reason }).save();
  res.status(201).json(leave);
});
app.patch("/api/leaves/:id", auth, async (req, res) => {
  const leave = await Leave.findById(req.params.id).populate("employee");
  if (!leave) return res.status(404).json({ message: "Leave not found" });
  if (req.user.role === "admin") {
    if (!req.body.status) return res.status(400).json({ message: "Status required" });
    leave.status = req.body.status; await leave.save(); return res.json(leave);
  }
  const myEmp = await Employee.findOne({ user: req.user.id });
  if (!myEmp || String(myEmp._id) !== String(leave.employee._id)) return res.status(403).json({ message: "Forbidden" });
  if (req.body.status === "Cancelled") { leave.status = "Cancelled"; await leave.save(); return res.json(leave); }
  res.status(400).json({ message: "Invalid update" });
});

// ===== Documents (GridFS) =====
const memoryStorage = multer.memoryStorage();
const fileUpload = multer({ storage: memoryStorage, limits: { fileSize: 50 * 1024 * 1024 } }); // 50MB

app.get("/api/documents", auth, async (req, res) => {
  if (req.user.role === "admin") {
    const docs = await Document.find().populate({ path: "employee", populate: { path: "user", select: "name email" } });
    return res.json(docs);
  }
  const emp = await Employee.findOne({ user: req.user.id });
  res.json(await Document.find({ employee: emp._id }));
});

app.post("/api/documents/upload", auth, fileUpload.single("file"), async (req, res) => {
  try {
    const emp = await Employee.findOne({ user: req.user.id });
    if (!emp) return res.status(404).json({ message: "Employee not found" });
    if (!req.file) return res.status(400).json({ message: "No file" });
    const readable = new Readable();
    readable.push(req.file.buffer);
    readable.push(null);
    const uploadStream = gridBucket.openUploadStream(req.file.originalname || `upload_${Date.now()}`, { contentType: req.file.mimetype });
    readable.pipe(uploadStream)
      .on("error", () => res.status(500).json({ message: "Upload failed" }))
      .on("finish", async (file) => {
        const doc = await new Document({
          employee: emp._id,
          fileName: req.file.originalname || file.filename,
          fileId: file._id,
          category: req.body.category || "Other",
          size: req.file.size || 0,
          mimeType: req.file.mimetype || "application/octet-stream",
        }).save();
        res.status(201).json(doc);
      });
  } catch { res.status(500).json({ message: "Server error" }); }
});

app.get("/api/documents/:id/download", auth, async (req, res) => {
  try {
    const doc = await Document.findById(req.params.id).populate("employee");
    if (!doc) return res.status(404).json({ message: "Document not found" });
    if (req.user.role !== "admin") {
      const mine = await Employee.findOne({ user: req.user.id });
      if (!mine || String(mine._id) !== String(doc.employee._id)) return res.status(403).json({ message: "Forbidden" });
    }
    res.set("Content-Type", doc.mimeType || "application/octet-stream");
    res.set("Content-Disposition", `attachment; filename=\"${doc.fileName}\"`);
    gridBucket.openDownloadStream(doc.fileId)
      .on("error", () => res.status(404).json({ message: "File not found" }))
      .pipe(res);
  } catch { res.status(500).json({ message: "Server error" }); }
});

app.delete("/api/documents/:id", auth, async (req, res) => {
  try {
    const doc = await Document.findById(req.params.id).populate("employee");
    if (!doc) return res.status(404).json({ message: "Not found" });
    if (req.user.role !== "admin") {
      const mine = await Employee.findOne({ user: req.user.id });
      if (!mine || String(mine._id) !== String(doc.employee._id)) return res.status(403).json({ message: "Forbidden" });
    }
    await gridBucket.delete(doc.fileId);
    await doc.deleteOne();
    res.json({ message: "Deleted" });
  } catch (e) {
    try { await Document.findByIdAndDelete(req.params.id); } catch {}
    res.status(200).json({ message: "Deleted (metadata only)" });
  }
});

// ===== Start =====
const PORT = process.env.PORT || 5000;
(async () => {
  await connectDB();
  await ensureAdmin();
  app.listen(PORT, () => console.log(`🚀 Server on ${PORT}`));
})();
