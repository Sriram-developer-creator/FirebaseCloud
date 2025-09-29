const functions = require("firebase-functions");
const admin = require("firebase-admin");
const serviceAccount = require("./serviceAccountKey.json");

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
});

const db = admin.firestore();
const { FieldValue, Timestamp } = require("firebase-admin/firestore");

const RATE_LIMIT_WINDOW = 15000;
const RATE_LIMIT_MAX = 3;

async function checkRateLimit(mobile) {
  const ref = db.collection("rateLimit").doc(mobile);
  const snap = await ref.get();
  const now = Date.now();

  if (!snap.exists) {
    console.log('inthis')
    await ref.set({ attempts: 1, lastAttempt: now });
    return true;
  }

  const { attempts = 0, lastAttempt = 0 } = snap.data() || {};
  if (now - lastAttempt > RATE_LIMIT_WINDOW) {
    await ref.set({ attempts: 1, lastAttempt: now });
    return true;
  }

  if (attempts >= RATE_LIMIT_MAX) return false;

  await ref.update({
    attempts: FieldValue.increment(1),
    lastAttempt: now,
  });

  return true;
}

function normalizePhone(mobile, defaultCountryCode = "+966") {
  let phone = mobile.trim();

  // Already valid E.164
  if (/^\+\d{8,15}$/.test(phone)) {
    return phone;
  }

  // Remove all non-digits
  phone = phone.replace(/\D/g, "");

  // Strip leading "00"
  if (phone.startsWith("00")) {
    phone = phone.substring(2);
  }

  // Strip leading "0"
  if (phone.startsWith("0")) {
    phone = phone.substring(1);
  }

  const formatted = defaultCountryCode + phone;

  // ✅ Final validation
  if (!/^\+\d{8,15}$/.test(formatted)) {
    throw new functions.https.HttpsError(
      "invalid-argument",
      `Invalid phone number: ${formatted}`
    );
  }

  return formatted;
}

exports.signupUser = functions.https.onCall(async (data, context) => {
  const { mobile, iqama, otp, password } = data;

  const email = `${iqama}@test.com`;
  const formattedPhone = normalizePhone(mobile, "+966");

  const allowed = await checkRateLimit(mobile);
  if (!allowed) {
    throw new functions.https.HttpsError("resource-exhausted", "Too many attempts");
  }

  const signupRef = db.collection("signup").doc(mobile);
  const rateLimitRef = db.collection("rateLimit").doc(mobile);
  const signupSnap = await signupRef.get();
  if (signupSnap.exists) {
    console.log("🧹 Cleaning up stale signup attempt for:", mobile);
    await signupRef.delete();
  }

  try {
    await admin.auth().getUserByEmail(email);
    throw new functions.https.HttpsError("already-exists", "This Iqama is already registered");
  } catch (err) {
    if (err.code !== "auth/user-not-found") throw err;
  }

  try {
    await admin.auth().getUserByPhoneNumber(formattedPhone);
    throw new functions.https.HttpsError("already-exists", "This mobile is already registered");
  } catch (err) {
    if (err.code !== "auth/user-not-found") throw err;
  }

  if (!otp) {
    // TODO: integrate SAG API
    return { status: "OTP_SENT" };
  }

  const otpValid = otp === "123456";
  if (!otpValid) {
    throw new functions.https.HttpsError("invalid-argument", "OTP Invalid");
  }

  const expiresAt = Timestamp.fromDate(new Date(Date.now() + 2 * 24 * 60 * 60 * 1000));
  await signupRef.set({ iqama, mobile: formattedPhone, expiresAt });

  if (otp && !password) {
    return { status: "OTP_VERIFIED" };
  }

  console.log('formattedPhone', formattedPhone)
  try {
    const userRecord = await admin.auth().createUser({
      email,
      password,
    });

    await db.collection("users").doc(userRecord.uid).set({
      iqama,
      mobile: formattedPhone,
      createdAt: FieldValue.serverTimestamp(),
    });

    await signupRef.delete();
    await rateLimitRef.delete();

    return { status: "USER_CREATED", uid: userRecord.uid };
  } catch (err) {
    console.log('err', err)
    if (err.code === "auth/email-already-exists" || err.code === "auth/phone-number-already-exists") {
      throw new functions.https.HttpsError("already-exists", err.message);
    }
    throw new functions.https.HttpsError("internal", err.message);
  }
});


exports.loginUser = functions.https.onCall(async (data, context) => {
  const { iqama, password, otp, sessionId } = data || {};
  if (!iqama) {
    throw new functions.https.HttpsError("invalid-argument", "Iqama required");
  }

  const allowed = await checkRateLimit(iqama);
  if (!allowed) {
    throw new functions.https.HttpsError("resource-exhausted", "Too many attempts");
  }

  const email = `${iqama}@test.com`;
  const now = Date.now();

  const rateLimitRef = db.collection("rateLimit").doc(iqama);
  
  if (password && !otp) {
    let userRecord;
    // Check User Existing
    try {
      userRecord = await admin.auth().getUserByEmail(email);
    } catch (err) {
      if (err.code === "auth/user-not-found") {
        throw new functions.https.HttpsError("not-found", "User not found. Please signup.");
      }
      throw err;
    }

    // Verify password
    const resp = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=AIzaSyD5ciuldu5NrowjKlsdBXabrP4OvCQy2Ao`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password, returnSecureToken: true }),
      }
    );
    const result = await resp.json();
    if (!resp.ok) {
      throw new functions.https.HttpsError(
        "unauthenticated",
        result.error?.message || "Invalid password"
      );
    }

    const newSessionId = `sess_${Math.random().toString(36).slice(2)}`;
    const otpCode = Math.floor(100000 + Math.random() * 900000).toString();

    await db.collection("sessions").doc(iqama).set({
      uid: userRecord.uid,
      iqama,
      sessionId: newSessionId,
      otp: otpCode,
      createdAt: FieldValue.serverTimestamp(),
      expiresAt: Timestamp.fromMillis(now + 10 * 60 * 1000),
      otpExpiresAt: Timestamp.fromMillis(now + 5 * 60 * 1000),
      attempts: 0,
    });

    console.log(`OTP ${otpCode} sent for session ${newSessionId}`);

    // 5️⃣ Initial restricted token
    const initialToken = await admin.auth().createCustomToken(userRecord.uid, {
      step: "credentials_validated",
      requiresOTP: true,
      sessionId: newSessionId,
    });

    return { status: "OTP_SENT", token: initialToken, sessionId: newSessionId };
  }

  if (otp && sessionId) {
    const sessionRef = db.collection("sessions").doc(iqama);
    const sessionSnap = await sessionRef.get();
    if (!sessionSnap.exists) {
      throw new functions.https.HttpsError("unauthenticated", "Session expired or invalid");
    }

    const session = sessionSnap.data();
    if (session.sessionId !== sessionId) {
      throw new functions.https.HttpsError("unauthenticated", "Invalid session");
    }
    if (session.expiresAt.toMillis() < now) {
      await sessionRef.delete();
      throw new functions.https.HttpsError("deadline-exceeded", "Session expired");
    }
    if (session.otpExpiresAt.toMillis() < now) {
      await sessionRef.delete();
      throw new functions.https.HttpsError("deadline-exceeded", "OTP expired");
    }
    if (session.attempts >= 5) {
      throw new functions.https.HttpsError("resource-exhausted", "Too many OTP attempts");
    }

    if (session.otp !== otp) {
      await sessionRef.update({ attempts: session.attempts + 1 });
      throw new functions.https.HttpsError("unauthenticated", "OTP invalid");
    }

    // ✅ OTP success → cleanup
    await sessionRef.delete();
    await rateLimitRef.delete();

    // ✅ Upgrade claims
    await admin.auth().setCustomUserClaims(session.uid, {
      iqamaVerified: true,
      roles: ["user"],
      lastLogin: now,
      sessionId,
    });

    // ✅ Final token
    const finalToken = await admin.auth().createCustomToken(session.uid, {
      step: "authenticated",
      sessionId,
    });

    return { status: "USER_LOGGED_IN", token: finalToken };
  }

  throw new functions.https.HttpsError("invalid-argument", "Invalid login flow input");
});

