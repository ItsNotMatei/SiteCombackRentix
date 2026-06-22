const express = require("express");
const bcrypt = require("bcrypt");
const cookieParser = require("cookie-parser");
const db = require("better-sqlite3")("ourApp.db");

db.pragma("journal_mode = WAL");

const app = express();

/* DB */
db.prepare(`
CREATE TABLE IF NOT EXISTS users (
id INTEGER PRIMARY KEY AUTOINCREMENT,
username TEXT UNIQUE,
password TEXT
)
`).run();

/* MIDDLEWARE */
app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: false }));
app.use(express.static("public"));
app.use(cookieParser());

/* GLOBAL VARS */
app.use((req, res, next) => {
  res.locals.errors = [];
  res.locals.user = null;

  if (req.cookies.user) {
    res.locals.user = req.cookies.user;
  }

  next();
});

/* HOME */
app.get("/", (req, res) => {
  res.render("homepage");
});

/* LOGIN PAGE */
app.get("/login", (req, res) => {
  res.render("login");
});

/* REGISTER PAGE */
app.get("/register", (req, res) => {
  res.render("register");
});

/* REGISTER */
app.post("/register", (req, res) => {
  let errors = [];
  let { username, password } = req.body;

  if (!username || username.length < 3) errors.push("Username invalid");
  if (!password || password.length < 12) errors.push("Password prea scurt");

  if (errors.length) {
    return res.render("register", { errors });
  }

  const hash = bcrypt.hashSync(password, 10);

  try {
    db.prepare("INSERT INTO users (username, password) VALUES (?, ?)").run(username, hash);
  } catch (e) {
    return res.render("register", { errors: ["User deja există"] });
  }

  res.redirect("/login");
});

/* LOGIN */
app.post("/login", (req, res) => {
  let { username, password } = req.body;

  const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username);

  if (!user) {
    return res.render("login", { errors: ["User nu există"] });
  }

  const match = bcrypt.compareSync(password, user.password);

  if (!match) {
    return res.render("login", { errors: ["Parolă greșită"] });
  }

  res.cookie("user", user.username, {
    httpOnly: true
  });

  res.redirect("/");
});

/* LOGOUT */
app.get("/logout", (req, res) => {
  res.clearCookie("user");
  res.redirect("/");
});

app.listen(3000, () => console.log("http://localhost:3000"));