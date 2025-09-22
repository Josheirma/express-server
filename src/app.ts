//run:
//node dist/app.js
//localhost:3000/login

//login goes to change password, should go to dashboard, review and remove changepassword - do a push
// src/server.ts
import express, { Request, Response, NextFunction } from "express";
import session from "express-session";
import bodyParser from "body-parser";
import passport from "passport";
import { Strategy as LocalStrategy } from "passport-local";
import crypto from "crypto";
import nodemailer from "nodemailer";
import dotenv from "dotenv";
import bcrypt from "bcryptjs";
import { mockDBUsers } from "./mockDBUsers.js"; // now just mockDBUsers

dotenv.config();

const app = express();
app.use(bodyParser.urlencoded({ extended: true }));
app.use(session({ secret: "secret", resave: false, saveUninitialized: false }));
app.use(passport.initialize());
app.use(passport.session());
app.set("view engine", "ejs");

// ---------------- TypeScript typing for req.user ----------------
export interface AuthenticatedRequest extends Request {
  user?: typeof mockDBUsers[number]; // type of a single user in mockDBUsers
}

// ---------------- Helpers ----------------
function safeUser(user: typeof mockDBUsers[number]) {
  const { password, ...rest } = user;
  return rest;
}

function ensureAuthenticated(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  if (req.isAuthenticated()) return next();
  res.redirect("/login");
}

// ---------------- Passport ----------------
passport.use(
  new LocalStrategy((username, password, done) => {
    const user = mockDBUsers.find(u => u.username === username);
    if (!user) return done(null, false);

    const match = bcrypt.compareSync(password, user.password);
    if (match) return done(null, user);
    return done(null, false);
  })
);

passport.serializeUser((user: typeof mockDBUsers[number], done) => done(null, user.username));
passport.deserializeUser((username: string, done) => {
  const user = mockDBUsers.find(u => u.username === username);
  done(null, user || false);
});

// ---------------- Routes ----------------

// Login
app.get("/login", (req: Request, res: Response) => res.render("login"));

app.post(
  "/login",
  passport.authenticate("local", { failureRedirect: "/login" }),
  (req: Request, res: Response) => res.redirect("/dashboard")
);

// Dashboard
app.get("/dashboard", ensureAuthenticated, (req: AuthenticatedRequest, res: Response) => {
  const user = req.user!;
  res.render("dashboard", { user: safeUser(user) });
});

// Change Password
app.get("/changepassword", ensureAuthenticated, (req: AuthenticatedRequest, res: Response) => {
  res.render("changepassword", { user: safeUser(req.user!) });
});

// app.post("/changepassword", ensureAuthenticated, (req: AuthenticatedRequest, res: Response) => {
//   const { password1, password2 } = req.body;
//   const user = mockDBUsers.find(u => u.username === req.user?.username);
//   if (!user || password1 !== password2) return res.redirect("/changepassword");

//   user.password = bcrypt.hashSync(password1, 10);
//   res.render("dashboard", { user: safeUser(user) });
// });

// Forgot Password
const resetTokens: { [token: string]: string } = {};

app.get("/forgot-password", (req: Request, res: Response) => res.render("forgot-password"));

app.post("/forgot-password", async (req: Request, res: Response) => {
  const { username } = req.body;
  const user = mockDBUsers.find(u => u.username === username);
  if (!user) return res.send("No user found");

  const token = crypto.randomBytes(32).toString("hex");
  resetTokens[token] = user.username;

  let transporter;

  if (process.env.MAIL_PROVIDER === "gmail") {
    transporter = nodemailer.createTransport({
      service: "gmail",
      auth: {
        user: process.env.GMAIL_USER,
        pass: process.env.GMAIL_PASS, // App password
      },
    });
  } else {
    const testAccount = await nodemailer.createTestAccount();
    transporter = nodemailer.createTransport({
      host: "smtp.ethereal.email",
      port: 587,
      auth: {
        user: testAccount.user,
        pass: testAccount.pass,
      },
    });
  }

  const resetLink = `http://localhost:3000/reset-password?token=${token}`;
  const info = await transporter.sendMail({
    from: `"My App" <${process.env.GMAIL_USER || "no-reply@test.com"}>`,
    to: user.username,
    subject: "Password Reset",
    html: `<a href="${resetLink}">Reset Password</a>`,
  });

  if (process.env.MAIL_PROVIDER === "gmail") {
    res.send("Password reset email sent! Check your inbox.");
  } else {
    console.log("Preview URL:", nodemailer.getTestMessageUrl(info));
    //res.send(`Password reset email sent! Preview: ${nodemailer.getTestMessageUrl(info)}`);
  }
});

// Reset Password
app.get("/reset-password", (req: Request, res: Response) => {
  const { token } = req.query;
  if (!token || !resetTokens[token as string]) return res.send("Invalid token");
  res.render("reset-password", { token });
});

app.post("/reset-password", (req: Request, res: Response) => {
  const { token, password1, password2 } = req.body;
  const username = resetTokens[token];
  if (!username || password1 !== password2) return res.redirect(`/reset-password?token=${token}`);

  const user = mockDBUsers.find(u => u.username === username);
  if (!user) return res.redirect(`/reset-password?token=${token}`);

  mockDBUsers[0].password = user.password;
  user.password = bcrypt.hashSync(password1, 10);
  delete resetTokens[token];
  //save in database here!
  
  //res.send("Password successfully reset! You can now log in.");
  res.render("login");
});

// Logout
app.get("/logout", (req: AuthenticatedRequest, res: Response) => {
  req.logout(() => res.redirect("/login"));
});

// ---------------- Start Server ----------------
app.listen(3000, () => console.log("Server running on http://localhost:3000"));
