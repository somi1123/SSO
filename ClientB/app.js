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

const SHARED_DIR = path.join(__dirname, "..", "shared-data");
const PRIV_KEY_PATH = path.join(SHARED_DIR, "private.pem");
const VOTES_PATH = path.join(SHARED_DIR, "votes.json");

// RSA 개인키로 투표함 복호화 및 득표수 집계 함수
function tallyVotes() {
  const candidates = [
    "후보 1. 컴퓨터공학과",
    "후보 2. 물리학과",
    "후보 3. 에너지화학공학과",
  ];
  const counts = {
    [candidates[0]]: 0,
    [candidates[1]]: 0,
    [candidates[2]]: 0,
  };

  if (!fs.existsSync(VOTES_PATH) || !fs.existsSync(PRIV_KEY_PATH)) {
    return { counts, total: 0, decryptedLogs: [] };
  }

  const db = JSON.parse(fs.readFileSync(VOTES_PATH, "utf8"));
  const privateKey = fs.readFileSync(PRIV_KEY_PATH, "utf8");
  const decryptedLogs = [];

  for (const ballot of db.ballots) {
    // RSA 개인키로 복호화
    const plainCandidate = crypto
      .privateDecrypt(privateKey, Buffer.from(ballot.encryptedBallot, "base64"))
      .toString("utf8");

    if (counts[plainCandidate] !== undefined) {
      counts[plainCandidate] += 1;
    }
    decryptedLogs.push({
      receiptHash: ballot.receiptHash,
      decryptedChoice: plainCandidate,
      timestamp: ballot.timestamp,
    });
  }

  return { counts, total: db.ballots.length, decryptedLogs };
}

// Session
app.use(
  session({
    name: "voteB.sid",
    secret: SESSION_SECRET || "dev-secret-vote-b",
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
  console.log("[Vote-Result B] Issuer:", issuer.issuer);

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

  // 홈 (로그인 전엔 안내 화면, 로그인 후엔 실시간 득표 현황)
  app.get("/", (req, res) => {
    if (!req.user) {
      return res.render("index", { user: null, result: null });
    }
    const result = tallyVotes();
    res.render("index", { user: req.user, result });
  });

  // 로그인 시작 (서비스 A에서 이미 로그인했다면 비밀번호 입력 없이 즉시 통과)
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
        res.clearCookie("voteB.sid", {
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

  app.listen(PORT, () => console.log(`Vote-Result B http://localhost:${PORT}`));
}

setupAuth().catch((err) => console.error("Auth error:", err));