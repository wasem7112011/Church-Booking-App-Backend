const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const jwt = require("jsonwebtoken");
const { MongoClient, ObjectId } = require("mongodb");
const cors = require("cors");
const bcrypt = require("bcrypt");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
require("dotenv").config();

const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_SECRET = process.env.ADMIN_SECRET;
const MONGO_URI = process.env.MONGO_URI;
const NODE_ENV = process.env.NODE_ENV || "development";
const IS_PRODUCTION = NODE_ENV === "production";
const PORT = Number(process.env.PORT) || 5000;
const TIME_ZONE = process.env.TIME_ZONE || "Africa/Cairo";

const allowedOrigins = (process.env.CORS_ORIGIN || "")
  .split(",")
  .map(origin => origin.trim())
  .filter(Boolean);

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("JWT_SECRET must contain at least 32 characters.");
  process.exit(1);
}

if (!MONGO_URI) {
  console.error("MONGO_URI is required.");
  process.exit(1);
}

if (IS_PRODUCTION && (!ADMIN_SECRET || ADMIN_SECRET.length < 32)) {
  console.error("A strong ADMIN_SECRET is required in production.");
  process.exit(1);
}

if (IS_PRODUCTION && (
  allowedOrigins.length === 0 ||
  allowedOrigins.includes("*")
)) {
  console.error("A valid CORS_ORIGIN is required in production.");
  process.exit(1);
}

const app = express();
const server = http.createServer(app);
const client = new MongoClient(MONGO_URI);

let db;
let cleanupInterval;

const io = new Server(server, {
  cors: {
    origin: allowedOrigins.length ? allowedOrigins : "*",
    methods: ["GET", "POST"]
  },
  maxHttpBufferSize: 1e6
});

const corsOptions = {
  origin(origin, callback) {
    if (!origin) return callback(null, true);

    if (!IS_PRODUCTION && allowedOrigins.length === 0) {
      return callback(null, true);
    }

    if (allowedOrigins.includes(origin)) {
      return callback(null, true);
    }

    return callback(new Error("Origin not allowed"));
  },
  methods: ["GET", "POST", "PATCH", "DELETE", "PUT"],
  allowedHeaders: [
    "Content-Type",
    "Authorization",
    "x-admin-secret"
  ]
};

app.use(helmet());
app.use(cors(corsOptions));
app.use(express.json({ limit: "1mb" }));

app.use((req, res, next) => {
  res.setHeader("Cache-Control", "no-store");
  next();
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: "محاولات كثيرة جدًا، حاول تاني بعد شوية"
  }
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: "طلبات كثيرة جدًا، حاول تاني بعد شوية"
  }
});

app.use("/api", apiLimiter);

function sendError(res, status, message) {
  return res.status(status).json({
    success: false,
    error: message
  });
}

function handleError(res, err) {
  console.error(err);

  if (err?.code === 11000) {
    return sendError(res, 409, "هذه البيانات مستخدمة بالفعل");
  }

  return sendError(res, 500, "حدث خطأ في السيرفر، حاول مرة أخرى");
}

function isString(value, min = 1, max = 500) {
  return (
    typeof value === "string" &&
    value.trim().length >= min &&
    value.trim().length <= max
  );
}

function validObjectId(id) {
  return typeof id === "string" && ObjectId.isValid(id) &&
    new ObjectId(id).toString() === id;
}

function objectId(id) {
  if (!validObjectId(id)) {
    const error = new Error("INVALID_OBJECT_ID");
    error.statusCode = 400;
    throw error;
  }

  return new ObjectId(id);
}

function validDate(date) {
  if (!isString(date, 10, 10)) return false;

  const parsed = new Date(`${date}T00:00:00.000Z`);

  return (
    !Number.isNaN(parsed.getTime()) &&
    parsed.toISOString().slice(0, 10) === date
  );
}

function validTime(time) {
  return (
    typeof time === "string" &&
    /^([01]\d|2[0-3]):[0-5]\d$/.test(time)
  );
}

function validPassword(password) {
  return typeof password === "string" &&
    password.length >= 8 &&
    password.length <= 128;
}

function getToday() {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: TIME_ZONE,
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(new Date());

  const values = {};

  for (const part of parts) {
    values[part.type] = part.value;
  }

  return `${values.year}-${values.month}-${values.day}`;
}

function signToken(payload) {
  return jwt.sign(payload, JWT_SECRET, {
    expiresIn: "30m",
    issuer: "booking-app",
    audience: "booking-app"
  });
}

function authenticate(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : null;

  if (!token) {
    return sendError(res, 401, "يجب تسجيل الدخول");
  }

  try {
    req.auth = jwt.verify(token, JWT_SECRET, {
      issuer: "booking-app",
      audience: "booking-app"
    });

    next();
  } catch {
    return sendError(res, 401, "الجلسة منتهية، سجّل الدخول تاني");
  }
}

function requireRole(role) {
  return (req, res, next) => {
    if (req.auth?.role !== role) {
      return sendError(res, 403, "غير مصرح لك بهذا الإجراء");
    }

    next();
  };
}

function requireSelfUser(paramName) {
  return (req, res, next) => {
    if (
      req.auth?.role !== "user" ||
      req.auth.id !== req.params[paramName]
    ) {
      return sendError(res, 403, "غير مصرح لك بهذا الإجراء");
    }

    next();
  };
}

function requireSelfPriest(paramName) {
  return (req, res, next) => {
    let target;

    try {
      target = decodeURIComponent(req.params[paramName] || "");
    } catch {
      return sendError(res, 400, "بيانات غير صحيحة");
    }

    if (
      req.auth?.role !== "priest" ||
      req.auth.name !== target
    ) {
      return sendError(res, 403, "غير مصرح لك بهذا الإجراء");
    }

    next();
  };
}

function requireAdminSecret(req, res, next) {
  const provided = req.headers["x-admin-secret"];

  if (
    !ADMIN_SECRET ||
    typeof provided !== "string" ||
    provided.length !== ADMIN_SECRET.length ||
    provided !== ADMIN_SECRET
  ) {
    return sendError(res, 403, "غير مصرح");
  }

  next();
}

function notifyPriest(priestName, event, payload) {
  if (priestName) {
    io.to(`priest:${priestName}`).emit(event, payload || {});
  }
}

function notifyUser(userId, event, payload) {
  if (userId) {
    io.to(`user:${userId.toString()}`).emit(event, payload || {});
  }
}

const socketLimiter = new Map();

io.use((socket, next) => {
  const token = socket.handshake.auth?.token;

  if (typeof token !== "string") {
    return next(new Error("unauthorized"));
  }

  try {
    socket.data.auth = jwt.verify(token, JWT_SECRET, {
      issuer: "booking-app",
      audience: "booking-app"
    });

    next();
  } catch {
    next(new Error("unauthorized"));
  }
});

io.on("connection", socket => {
  socketLimiter.set(socket.id, {
    count: 0,
    startedAt: Date.now()
  });

  socket.use((packet, next) => {
    const data = socketLimiter.get(socket.id);

    if (!data) return next(new Error("unauthorized"));

    const now = Date.now();

    if (now - data.startedAt >= 60000) {
      data.count = 0;
      data.startedAt = now;
    }

    data.count++;

    if (data.count > 60) {
      return next(new Error("rate limit exceeded"));
    }

    next();
  });

  socket.on("join", room => {
    if (typeof room !== "string" || room.length > 300) return;

    const auth = socket.data.auth;

    if (
      auth?.role === "user" &&
      room === `user:${auth.id}`
    ) {
      socket.join(room);
    } else if (
      auth?.role === "priest" &&
      room === `priest:${auth.name}`
    ) {
      socket.join(room);
    }
  });

  socket.on("leave", room => {
    if (typeof room !== "string") return;

    const auth = socket.data.auth;

    if (
      (auth?.role === "user" && room === `user:${auth.id}`) ||
      (auth?.role === "priest" && room === `priest:${auth.name}`)
    ) {
      socket.leave(room);
    }
  });

  socket.on("disconnect", () => {
    socketLimiter.delete(socket.id);
  });
});

app.get("/health", (req, res) => {
  const connected = client.topology?.isConnected();

  res.status(connected ? 200 : 503).json({
    success: connected,
    status: connected ? "healthy" : "database unavailable"
  });
});

async function deleteExpiredBookings() {
  const today = getToday();

  const [bookingsResult, slotsResult] = await Promise.all([
    db.collection("bookings").deleteMany({
      date: { $lt: today }
    }),
    db.collection("priestSlots").deleteMany({
      date: { $lt: today }
    })
  ]);

  if (
    bookingsResult.deletedCount > 0 ||
    slotsResult.deletedCount > 0
  ) {
    io.emit("cleanup");
  }
}

async function createIndexes() {
  await Promise.all([
    db.collection("users").createIndex(
      { phone: 1 },
      { unique: true }
    ),
    db.collection("priests").createIndex(
      { name: 1 },
      { unique: true }
    ),
    db.collection("priestSlots").createIndex(
      { priestName: 1, date: 1, startTime: 1 },
      { unique: true }
    ),
    db.collection("bookings").createIndex({
      userId: 1,
      priestName: 1,
      date: 1,
      status: 1
    }),
    db.collection("bookings").createIndex({
      priestName: 1,
      date: 1,
      startTime: 1,
      status: 1,
      queueNumber: 1
    }),
    db.collection("confessors").createIndex(
      { priestName: 1, userId: 1 },
      { unique: true }
    )
  ]);
}

async function runTransaction(callback) {
  const session = client.startSession();

  try {
    let result;

    await session.withTransaction(async () => {
      result = await callback(session);
    }, {
      readConcern: { level: "snapshot" },
      writeConcern: { w: "majority" },
      readPreference: "primary"
    });

    return result;
  } finally {
    await session.endSession();
  }
}

app.post("/api/register", authLimiter, async (req, res) => {
  try {
    const {
      fullName,
      birthDate,
      phone,
      password,
      address,
      educationStage,
      churchGroup,
      job,
      church
    } = req.body;

    if (
      !isString(fullName, 2, 100) ||
      !isString(phone, 7, 20) ||
      !validPassword(password) ||
      !validDate(birthDate) ||
      !isString(address || "", 0, 300) ||
      !isString(educationStage || "", 0, 100) ||
      !isString(churchGroup || "", 0, 100) ||
      !isString(job || "", 0, 100) ||
      !isString(church || "", 0, 150)
    ) {
      return sendError(res, 400, "بيانات التسجيل غير صحيحة");
    }

    const normalizedPhone = phone.trim();

    const hashedPassword = await bcrypt.hash(password, 12);

    const result = await db.collection("users").insertOne({
      fullName: fullName.trim(),
      birthDate,
      phone: normalizedPhone,
      password: hashedPassword,
      address: (address || "").trim(),
      educationStage: (educationStage || "").trim(),
      churchGroup: (churchGroup || "").trim(),
      job: (job || "").trim(),
      church: (church || "").trim(),
      createdAt: new Date()
    });

    const token = signToken({
      id: result.insertedId.toString(),
      role: "user"
    });

    return res.status(201).json({
      success: true,
      token,
      userId: result.insertedId
    });
  } catch (err) {
    if (err?.code === 11000) {
      return sendError(res, 409, "رقم الهاتف مستخدم بالفعل");
    }

    return handleError(res, err);
  }
});

app.post(
  "/api/create-priest",
  authLimiter,
  requireAdminSecret,
  async (req, res) => {
    try {
      const { name, password } = req.body;

      if (!isString(name, 2, 100) || !validPassword(password)) {
        return sendError(res, 400, "الاسم وكلمة المرور غير صحيحة");
      }

      const hashedPassword = await bcrypt.hash(password, 12);

      const result = await db.collection("priests").insertOne({
        name: name.trim(),
        password: hashedPassword,
        createdAt: new Date()
      });

      return res.status(201).json({
        success: true,
        priestId: result.insertedId
      });
    } catch (err) {
      if (err?.code === 11000) {
        return sendError(res, 409, "الكاهن موجود بالفعل");
      }

      return handleError(res, err);
    }
  }
);

app.post("/api/login", authLimiter, async (req, res) => {
  try {
    const { phone, password } = req.body;

    if (!isString(phone, 7, 20) || !validPassword(password)) {
      return sendError(res, 400, "بيانات غير صحيحة");
    }

    const user = await db.collection("users").findOne({
      phone: phone.trim()
    });

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return sendError(
        res,
        401,
        "رقم الهاتف أو كلمة المرور غير صحيحة"
      );
    }

    const token = signToken({
      id: user._id.toString(),
      role: "user"
    });

    return res.json({
      success: true,
      token,
      user: {
        id: user._id,
        fullName: user.fullName
      }
    });
  } catch (err) {
    return handleError(res, err);
  }
});

app.post("/api/priest-login", authLimiter, async (req, res) => {
  try {
    const { name, password } = req.body;

    if (!isString(name, 2, 100) || !validPassword(password)) {
      return sendError(res, 400, "بيانات غير صحيحة");
    }

    const priest = await db.collection("priests").findOne({
      name: name.trim()
    });

    if (!priest || !(await bcrypt.compare(password, priest.password))) {
      return sendError(res, 401, "بيانات دخول الكاهن غير صحيحة");
    }

    const token = signToken({
      name: priest.name,
      role: "priest"
    });

    return res.json({
      success: true,
      token,
      priest: {
        id: priest._id,
        name: priest.name
      }
    });
  } catch (err) {
    return handleError(res, err);
  }
});

app.get("/api/priests", async (req, res) => {
  try {
    const priests = await db.collection("priests")
      .find({}, {
        projection: { password: 0 }
      })
      .toArray();

    return res.json(priests);
  } catch (err) {
    return handleError(res, err);
  }
});

app.get(
  "/api/users/:id",
  authenticate,
  requireSelfUser("id"),
  async (req, res) => {
    try {
      const user = await db.collection("users").findOne({
        _id: objectId(req.params.id)
      });

      if (!user) {
        return sendError(res, 404, "المستخدم غير موجود");
      }

      return res.json({
        success: true,
        user: {
          id: user._id,
          fullName: user.fullName
        }
      });
    } catch (err) {
      if (err.statusCode === 400) {
        return sendError(res, 400, "معرف المستخدم غير صحيح");
      }

      return handleError(res, err);
    }
  }
);

app.get(
  "/api/user-bookings/:userId",
  authenticate,
  requireSelfUser("userId"),
  async (req, res) => {
    try {
      const bookings = await db.collection("bookings")
        .find({
          userId: objectId(req.params.userId)
        })
        .sort({ date: 1, startTime: 1 })
        .toArray();

      return res.json(bookings);
    } catch (err) {
      if (err.statusCode === 400) {
        return sendError(res, 400, "معرف المستخدم غير صحيح");
      }

      return handleError(res, err);
    }
  }
);

app.get("/api/priest-slots", authenticate, async (req, res) => {
  try {
    const { priestName } = req.query;

    if (!isString(priestName, 2, 100)) {
      return sendError(res, 400, "بيانات غير صحيحة");
    }

    const slots = await db.collection("priestSlots")
      .find({
        priestName: priestName.trim()
      })
      .sort({ date: 1, startTime: 1 })
      .toArray();

    const formattedSlots = slots
      .filter(slot => slot.bookedCount < slot.maxSlots)
      .map(slot => ({
        _id: slot._id,
        date: slot.date,
        startTime: slot.startTime,
        maxSlots: slot.maxSlots,
        bookedCount: slot.bookedCount,
        slotsLeft: slot.maxSlots - slot.bookedCount
      }));

    return res.json(formattedSlots);
  } catch (err) {
    return handleError(res, err);
  }
});

app.post(
  "/api/bookings",
  authenticate,
  requireRole("user"),
  async (req, res) => {
    try {
      const userId = objectId(req.auth.id);
      const { priestName, date, startTime } = req.body;

      if (
        !isString(priestName, 2, 100) ||
        !validDate(date) ||
        !validTime(startTime) ||
        date < getToday()
      ) {
        return sendError(res, 400, "بيانات الحجز غير صحيحة");
      }

      const result = await runTransaction(async session => {
        const bookings = db.collection("bookings");
        const slots = db.collection("priestSlots");

        const existing = await bookings.findOne({
          userId,
          priestName: priestName.trim(),
          date,
          status: { $in: ["pending", "accepted"] }
        }, { session });

        if (existing) {
          return { error: "ALREADY_BOOKED" };
        }

        const slot = await slots.findOne({
          priestName: priestName.trim(),
          date,
          startTime
        }, { session });

        if (!slot) {
          return { error: "SLOT_NOT_FOUND" };
        }

        if (slot.bookedCount >= slot.maxSlots) {
          return { error: "SLOT_FULL" };
        }

        const inserted = await bookings.insertOne({
          userId,
          priestName: priestName.trim(),
          date,
          startTime,
          status: "pending",
          createdAt: new Date()
        }, { session });

        return {
          bookingId: inserted.insertedId
        };
      });

      if (result.error === "ALREADY_BOOKED") {
        return sendError(res, 409, "لقد قمت بحجز هذا الموعد بالفعل");
      }

      if (result.error === "SLOT_NOT_FOUND") {
        return sendError(res, 404, "الموعد غير موجود");
      }

      if (result.error === "SLOT_FULL") {
        return sendError(res, 400, "اكتمل العدد لهذا الموعد");
      }

      const user = await db.collection("users").findOne(
        { _id: userId },
        { projection: { fullName: 1 } }
      );

      notifyPriest(priestName.trim(), "bookings-updated");
      notifyPriest(priestName.trim(), "new-booking", {
        fullName: user?.fullName || "شخص",
        date,
        startTime
      });

      return res.status(201).json({
        success: true,
        bookingId: result.bookingId
      });
    } catch (err) {
      return handleError(res, err);
    }
  }
);

app.post(
  "/api/priest-slots",
  authenticate,
  requireRole("priest"),
  async (req, res) => {
    try {
      const { date, startTime, slotsLeft } = req.body;
      const maxSlots = Number(slotsLeft);

      if (
        !validDate(date) ||
        date < getToday() ||
        !validTime(startTime) ||
        !Number.isInteger(maxSlots) ||
        maxSlots < 1 ||
        maxSlots > 500
      ) {
        return sendError(res, 400, "بيانات الموعد غير صحيحة");
      }

      await db.collection("priestSlots").insertOne({
        priestName: req.auth.name,
        date,
        startTime,
        maxSlots,
        bookedCount: 0,
        createdAt: new Date()
      });

      notifyPriest(req.auth.name, "slots-updated");
      notifyPriest(req.auth.name, "new-slot", {
        date,
        startTime
      });

      return res.status(201).json({
        success: true
      });
    } catch (err) {
      if (err?.code === 11000) {
        return sendError(res, 409, "هذا الموعد موجود بالفعل");
      }

      return handleError(res, err);
    }
  }
);

app.get(
  "/api/priest-slots/:priestName",
  authenticate,
  requireSelfPriest("priestName"),
  async (req, res) => {
    try {
      const slots = await db.collection("priestSlots")
        .find({
          priestName: req.auth.name
        })
        .sort({ date: 1, startTime: 1 })
        .toArray();

      return res.json(slots.map(slot => ({
        _id: slot._id,
        date: slot.date,
        startTime: slot.startTime,
        maxSlots: slot.maxSlots,
        bookedCount: slot.bookedCount,
        slotsLeft: slot.maxSlots - slot.bookedCount
      })));
    } catch (err) {
      return handleError(res, err);
    }
  }
);

app.delete(
  "/api/priest-slots/:id",
  authenticate,
  requireRole("priest"),
  async (req, res) => {
    try {
      const id = objectId(req.params.id);

      const slot = await db.collection("priestSlots").findOne({
        _id: id,
        priestName: req.auth.name
      });

      if (!slot) {
        return sendError(res, 404, "الموعد غير موجود");
      }

      const activeBookings = await db.collection("bookings").countDocuments({
        priestName: slot.priestName,
        date: slot.date,
        startTime: slot.startTime,
        status: { $in: ["pending", "accepted"] }
      });

      if (activeBookings > 0) {
        return sendError(
          res,
          409,
          "لا يمكن حذف موعد مرتبط بحجوزات قائمة"
        );
      }

      await db.collection("priestSlots").deleteOne({
        _id: id,
        priestName: req.auth.name
      });

      notifyPriest(req.auth.name, "slots-updated");

      return res.json({ success: true });
    } catch (err) {
      if (err.statusCode === 400) {
        return sendError(res, 400, "معرف الموعد غير صحيح");
      }

      return handleError(res, err);
    }
  }
);

app.get(
  "/api/bookings/:priestName",
  authenticate,
  requireSelfPriest("priestName"),
  async (req, res) => {
    try {
      const bookings = await db.collection("bookings").aggregate([
        {
          $match: {
            priestName: req.auth.name
          }
        },
        {
          $lookup: {
            from: "users",
            localField: "userId",
            foreignField: "_id",
            as: "userProfile"
          }
        },
        {
          $unwind: {
            path: "$userProfile",
            preserveNullAndEmptyArrays: true
          }
        },
        {
          $sort: {
            date: 1,
            startTime: 1,
            queueNumber: 1
          }
        }
      ]).toArray();

      return res.json(bookings.map(booking => ({
        _id: booking._id,
        userProfile: booking.userProfile ? {
          _id: booking.userProfile._id,
          fullName: booking.userProfile.fullName,
          phone: booking.userProfile.phone,
          birthDate: booking.userProfile.birthDate
        } : null,
        date: booking.date,
        startTime: booking.startTime,
        status: booking.status,
        queueNumber: booking.queueNumber
      })));
    } catch (err) {
      return handleError(res, err);
    }
  }
);

app.get(
  "/api/confessors/:priestName",
  authenticate,
  requireSelfPriest("priestName"),
  async (req, res) => {
    try {
      const confessors = await db.collection("confessors")
        .find({
          priestName: req.auth.name
        })
        .sort({ fullName: 1 })
        .toArray();

      return res.json(confessors);
    } catch (err) {
      return handleError(res, err);
    }
  }
);

app.delete(
  "/api/confessors/:id",
  authenticate,
  requireRole("priest"),
  async (req, res) => {
    try {
      const id = objectId(req.params.id);

      const result = await db.collection("confessors").deleteOne({
        _id: id,
        priestName: req.auth.name
      });

      if (!result.deletedCount) {
        return sendError(res, 404, "السجل غير موجود");
      }

      notifyPriest(req.auth.name, "confessors-updated");

      return res.json({ success: true });
    } catch (err) {
      if (err.statusCode === 400) {
        return sendError(res, 400, "معرف السجل غير صحيح");
      }

      return handleError(res, err);
    }
  }
);

app.patch(
  "/api/bookings/:id",
  authenticate,
  requireRole("priest"),
  async (req, res) => {
    try {
      const id = objectId(req.params.id);
      const { status } = req.body;

      if (!["accepted", "rejected"].includes(status)) {
        return sendError(res, 400, "حالة الحجز غير صحيحة");
      }

      const result = await runTransaction(async session => {
        const bookings = db.collection("bookings");
        const slots = db.collection("priestSlots");

        const booking = await bookings.findOne({
          _id: id,
          priestName: req.auth.name
        }, { session });

        if (!booking) {
          return { error: "NOT_FOUND" };
        }

        if (booking.status !== "pending") {
          return { error: "INVALID_STATUS" };
        }

        if (status === "accepted") {
          const slot = await slots.findOneAndUpdate(
            {
              priestName: booking.priestName,
              date: booking.date,
              startTime: booking.startTime,
              $expr: {
                $lt: ["$bookedCount", "$maxSlots"]
              }
            },
            {
              $inc: { bookedCount: 1 }
            },
            {
              session,
              returnDocument: "after"
            }
          );

          if (!slot) {
            return { error: "SLOT_FULL" };
          }

          const queueNumber = slot.bookedCount;

          const update = await bookings.updateOne(
            {
              _id: id,
              status: "pending"
            },
            {
              $set: {
                status: "accepted",
                queueNumber,
                updatedAt: new Date()
              }
            },
            { session }
          );

          if (!update.modifiedCount) {
            throw new Error("BOOKING_UPDATE_FAILED");
          }

          return {
            booking,
            status: "accepted",
            queueNumber
          };
        }

        const update = await bookings.updateOne(
          {
            _id: id,
            status: "pending"
          },
          {
            $set: {
              status: "rejected",
              updatedAt: new Date()
            }
          },
          { session }
        );

        if (!update.modifiedCount) {
          throw new Error("BOOKING_UPDATE_FAILED");
        }

        return {
          booking,
          status: "rejected"
        };
      });

      if (result.error === "NOT_FOUND") {
        return sendError(res, 404, "الحجز غير موجود");
      }

      if (result.error === "INVALID_STATUS") {
        return sendError(res, 409, "لا يمكن تعديل حالة هذا الحجز");
      }

      if (result.error === "SLOT_FULL") {
        return sendError(res, 409, "اكتمل العدد لهذا الموعد");
      }

      const booking = result.booking;

      notifyPriest(booking.priestName, "bookings-updated");
      notifyPriest(booking.priestName, "slots-updated");

      notifyUser(booking.userId, "booking-status", {
        status: result.status,
        priestName: booking.priestName,
        date: booking.date,
        startTime: booking.startTime,
        ...(result.queueNumber
          ? { queueNumber: result.queueNumber }
          : {})
      });

      return res.json({
        success: true,
        ...(result.queueNumber
          ? { queueNumber: result.queueNumber }
          : {})
      });
    } catch (err) {
      if (err.statusCode === 400) {
        return sendError(res, 400, "معرف الحجز غير صحيح");
      }

      return handleError(res, err);
    }
  }
);

app.post(
  "/api/bookings/:id/confession",
  authenticate,
  requireRole("priest"),
  async (req, res) => {
    try {
      const id = objectId(req.params.id);
      const { confessed } = req.body;

      if (typeof confessed !== "boolean") {
        return sendError(res, 400, "بيانات الاعتراف غير صحيحة");
      }

      const result = await runTransaction(async session => {
        const bookings = db.collection("bookings");
        const users = db.collection("users");
        const confessors = db.collection("confessors");
        const slots = db.collection("priestSlots");

        const booking = await bookings.findOne({
          _id: id,
          priestName: req.auth.name
        }, { session });

        if (!booking) {
          return { error: "NOT_FOUND" };
        }

        if (booking.status !== "accepted") {
          return { error: "NOT_ACCEPTED" };
        }

        const user = await users.findOne({
          _id: booking.userId
        }, { session });

        const today = getToday();

        const confessorData = {
          priestName: booking.priestName,
          userId: booking.userId,
          fullName: user?.fullName || "",
          phone: user?.phone || "",
          birthDate: user?.birthDate || "",
          address: user?.address || "",
          educationStage: user?.educationStage || "",
          churchGroup: user?.churchGroup || "",
          job: user?.job || "",
          church: user?.church || "",
          updatedAt: new Date()
        };

        if (confessed) {
          confessorData.lastConfessionDate = today;
        }

        await confessors.updateOne(
          {
            priestName: booking.priestName,
            userId: booking.userId
          },
          {
            $set: confessorData,
            $setOnInsert: {
              createdAt: new Date()
            }
          },
          {
            upsert: true,
            session
          }
        );

        const deleted = await bookings.deleteOne({
          _id: id,
          status: "accepted"
        }, { session });

        if (!deleted.deletedCount) {
          throw new Error("BOOKING_DELETE_FAILED");
        }

        const slotUpdate = await slots.updateOne(
          {
            priestName: booking.priestName,
            date: booking.date,
            startTime: booking.startTime,
            bookedCount: { $gt: 0 }
          },
          {
            $inc: { bookedCount: -1 }
          },
          { session }
        );

        if (!slotUpdate.modifiedCount) {
          throw new Error("SLOT_COUNT_UPDATE_FAILED");
        }

        const acceptedBookings = await bookings.find({
          priestName: booking.priestName,
          date: booking.date,
          startTime: booking.startTime,
          status: "accepted"
        }, {
          session
        }).sort({
          queueNumber: 1
        }).toArray();

        for (let i = 0; i < acceptedBookings.length; i++) {
          await bookings.updateOne(
            { _id: acceptedBookings[i]._id },
            {
              $set: { queueNumber: i + 1 }
            },
            { session }
          );
        }

        return { booking };
      });

      if (result.error === "NOT_FOUND") {
        return sendError(res, 404, "الحجز غير موجود");
      }

      if (result.error === "NOT_ACCEPTED") {
        return sendError(res, 400, "هذا الحجز غير مقبول بعد");
      }

      const booking = result.booking;

      notifyPriest(booking.priestName, "bookings-updated");
      notifyPriest(booking.priestName, "slots-updated");
      notifyPriest(booking.priestName, "confessors-updated");

      notifyUser(booking.userId, "booking-status", {
        status: "closed",
        priestName: booking.priestName,
        date: booking.date,
        startTime: booking.startTime
      });

      return res.json({ success: true });
    } catch (err) {
      if (err.statusCode === 400) {
        return sendError(res, 400, "معرف الحجز غير صحيح");
      }

      return handleError(res, err);
    }
  }
);

app.use((req, res) => {
  return sendError(res, 404, "المسار غير موجود");
});

app.use((err, req, res, next) => {
  console.error(err);

  if (res.headersSent) {
    return next(err);
  }

  if (err.message === "Origin not allowed") {
    return sendError(res, 403, "غير مصرح لهذا الدومين");
  }

  if (err instanceof SyntaxError && err.status === 400) {
    return sendError(res, 400, "صيغة JSON غير صحيحة");
  }

  return sendError(res, 500, "حدث خطأ في السيرفر، حاول مرة أخرى");
});

async function startServer() {
  try {
    await client.connect();

    db = client.db();

    await db.command({ ping: 1 });

    console.log("Connected to MongoDB successfully");

    await createIndexes();

    console.log("Database indexes created successfully");

    await deleteExpiredBookings();

    cleanupInterval = setInterval(async () => {
      try {
        await deleteExpiredBookings();
      } catch (err) {
        console.error("Cleanup error:", err);
      }
    }, 5 * 60 * 1000);

    cleanupInterval.unref();

    server.listen(PORT, "0.0.0.0", () => {
      console.log(`Server is running on port ${PORT}`);
    });
  } catch (err) {
    console.error("Server startup error:", err);

    await client.close().catch(() => {});

    process.exit(1);
  }
}

async function shutdown(signal) {
  console.log(`${signal} received. Shutting down...`);

  if (cleanupInterval) {
    clearInterval(cleanupInterval);
  }

  server.close(async () => {
    try {
      await io.close();
      await client.close();
      process.exit(0);
    } catch (err) {
      console.error("Shutdown error:", err);
      process.exit(1);
    }
  });

  setTimeout(() => {
    process.exit(1);
  }, 10000).unref();
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

startServer();
