require("dotenv").config();

const express = require("express");
const session = require("express-session");
const passport = require("passport");
const { Issuer, Strategy } = require("openid-client");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const {
  PORT,
  SESSION_SECRET,
  KEYCLOAK_ISSUER,
  KEYCLOAK_CLIENT_ID,
  KEYCLOAK_CLIENT_SECRET,
  KEYCLOAK_CALLBACK_URL,
} = process.env;

const app = express();

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(express.static(path.join(__dirname, "public")));
app.use(express.urlencoded({ extended: true }));

// RSA 키 쌍 및 공유 투표함 초기화
const SHARED_DIR = path.join(__dirname, "..", "shared-data");
const PUB_KEY_PATH = path.join(SHARED_DIR, "public.pem");
const PRIV_KEY_PATH = path.join(SHARED_DIR, "private.pem");
const VOTES_PATH = path.join(SHARED_DIR, "votes.json");

if (!fs.existsSync(SHARED_DIR)) {
  fs.mkdirSync(SHARED_DIR, { recursive: true });
}
if (!fs.existsSync(PUB_KEY_PATH) || !fs.existsSync(PRIV_KEY_PATH)) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  fs.writeFileSync(PUB_KEY_PATH, publicKey);
  fs.writeFileSync(PRIV_KEY_PATH, privateKey);
}
if (!fs.existsSync(VOTES_PATH)) {
  fs.writeFileSync(VOTES_PATH, JSON.stringify({ voters: [], ballots: [] }, null, 2));
}

function loadVotes() {
  return JSON.parse(fs.readFileSync(VOTES_PATH, "utf8"));
}
function saveVotes(data) {
  fs.writeFileSync(VOTES_PATH, JSON.stringify(data, null, 2));
}

// Session
app.use(
  session({
    name: "voteA.sid",
    secret: SESSION_SECRET || "dev-secret-vote-a",
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
    },
  })
);

app.use(passport.initialize());
app.use(passport.session());

passport.serializeUser((user, done) => done(null, user));
passport.deserializeUser((obj, done) => done(null, obj));

function ensureAuthenticated(req, res, next) {
  if (req.isAuthenticated && req.isAuthenticated()) next();
  else res.redirect("/login");
}

async function setupAuth() {
  const issuer = await Issuer.discover(KEYCLOAK_ISSUER);
  console.log("[Vote-Box A] Issuer:", issuer.issuer);

  const client = new issuer.Client({
    client_id: KEYCLOAK_CLIENT_ID,
    client_secret: KEYCLOAK_CLIENT_SECRET,
    redirect_uris: [KEYCLOAK_CALLBACK_URL],
    response_types: ["code"],
  });

  passport.use(
    "keycloak",
    new Strategy(
      {
        client,
        params: {
          scope: "openid profile email",
          kc_idp_hint: "google",
        },
      },
      (tokenset, userinfo, done) => {
        const user = {
          id: userinfo.sub,
          name: userinfo.name,
          email: userinfo.email,
          picture: userinfo.picture,
          tokens: {
            id_token: tokenset.id_token,
          },
        };
        return done(null, user);
      }
    )
  );

  // 투표 화면
  app.get("/", (req, res) => {
    const db = loadVotes();
    const myRecord = req.user
      ? db.voters.find((v) => v.userId === req.user.id)
      : null;

    res.render("index", {
      user: req.user,
      myRecord,
      error: null,
    });
  });

  // 투표 제출 (RSA 공개키 암호화 + SHA-256 영수증 해시)
  app.post("/vote", ensureAuthenticated, (req, res) => {
    const { candidate } = req.body;
    const db = loadVotes();

    // 1인 1투표 중복 검사
    const alreadyVoted = db.voters.find((v) => v.userId === req.user.id);
    if (alreadyVoted) {
      return res.render("index", {
        user: req.user,
        myRecord: alreadyVoted,
        error: "이미 투표를 완료하셨습니다. (1인 1투표 제한)",
      });
    }

    if (!candidate) {
      return res.redirect("/");
    }

    // 1. RSA 공개키로 선택 후보 암호화
    const publicKey = fs.readFileSync(PUB_KEY_PATH, "utf8");
    const encryptedBallot = crypto
      .publicEncrypt(publicKey, Buffer.from(candidate, "utf8"))
      .toString("base64");

    // 2. 투표 영수증 해시 (SHA-256)
    const timestamp = new Date().toISOString();
    const receiptHash = crypto
      .createHash("sha256")
      .update(`${req.user.id}:${encryptedBallot}:${timestamp}`)
      .digest("hex");

    const voterRecord = {
      userId: req.user.id,
      email: req.user.email,
      receiptHash,
      encryptedPreview: encryptedBallot.slice(0, 48) + "...",
      timestamp,
    };

    db.voters.push(voterRecord);
    db.ballots.push({
      encryptedBallot,
      receiptHash,
      timestamp,
    });
    saveVotes(db);

    res.render("index", {
      user: req.user,
      myRecord: voterRecord,
      error: null,
    });
  });

  // 로그인 시작
  app.get("/login", passport.authenticate("keycloak"));

  // Callback
  app.get(
    "/callback",
    passport.authenticate("keycloak", {
      failureRedirect: "/",
      successRedirect: "/",
    })
  );

  // 로그아웃
  app.get("/logout", ensureAuthenticated, (req, res) => {
    const idToken = req.user?.tokens?.id_token;
    const endSessionUrl = issuer.metadata.end_session_endpoint;

    req.logout(() => {
      req.session.destroy(() => {
        res.clearCookie("voteA.sid", {
          path: "/",
          httpOnly: true,
          sameSite: "lax",
        });

        if (!endSessionUrl) {
          return res.redirect("/");
        }

        const redirect = encodeURIComponent(`http://localhost:${PORT}/`);
        let url =
          `${endSessionUrl}?post_logout_redirect_uri=${redirect}` +
          `&client_id=${KEYCLOAK_CLIENT_ID}`;

        if (idToken) {
          url += `&id_token_hint=${idToken}`;
        }

        return res.redirect(url);
      });
    });
  });

  app.listen(PORT, () => console.log(`Vote-Box A http://localhost:${PORT}`));
}

setupAuth().catch((err) => console.error("Auth error:", err));