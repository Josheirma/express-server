import express, { Request, Response, NextFunction } from 'express';
import session from 'express-session';
import passport from 'passport';
import { Strategy as LocalStrategy } from 'passport-local';
import bcrypt from 'bcryptjs';
import { /*AuthenticatedRequest,*/ mockDBUsers } from './users.js';

export async function hashPassword(plainPassword: string): Promise<string> {
  const saltRounds = 10; // adjust for security/performance
  const hashed = await bcrypt.hash(plainPassword, saltRounds);
  return hashed;
}


const app = express();

// Set EJS as template engine
app.set('view engine', 'ejs');

// Parse form data
app.use(express.urlencoded({ extended: false }));

// Session middleware
app.use(session({
  secret: 'your-secret-key',
  resave: false,
  saveUninitialized: false
}));

// Initialize Passport
app.use(passport.initialize());
app.use(passport.session());

// ---------------- Passport Strategy ----------------
passport.use(new LocalStrategy(
  (username: string, password: string, done) => {
    const user = mockDBUsers.find(u => u.username === username);
    if (!user) return done(null, false, { message: 'Incorrect username.' });

    bcrypt.compare(password, user.password, (err, result) => {
      if (err) return done(err);
      if (result) return done(null, user);
      //on these dones, serialization is called automatically
      //one(null, user) → Passport considers login successful, attaches user to the session.
      //done(null, false) → Passport considers login failed, no session is created.
      //done(err) → Passport stops and treats it as a server error.
      return done(null, false, { message: 'Incorrect password.' });
    });
  }
));


// ---------------- Serialization ----------------
//called at end of localstrategy
//holds one value : username, after login
passport.serializeUser((user: Express.User, done: (err: any, id?: string) => void) => {
  done(null, user.username); // only store username in session
});

//called on every request - gets a cookie and from it all info with id
passport.deserializeUser((username: string, done: (err: any, user?: Express.User | false) => void) => {
  
  const user = mockDBUsers.find(u => u.username === username);
  //attaches user to req object on evry resource use
  done(null, user || false); // hydrate session with full user
});
// ---------------- Middleware ----------------
function ensureAuthenticated(req: Request, res: Response, next: NextFunction) {
  if (req.isAuthenticated && req.isAuthenticated()) return next();
  res.redirect('/login');
}

// Middleware factory - what i made
export function requireRole(role: "user" | "admin") {
  return (
    //the object is appended to the th Request Object
    req: Request & { user?: { username: string; role: "user" | "admin" } },
    res: Response,
    next: NextFunction
  ) => {
    if (!req.user) return res.status(401).send("Not authenticated");
    if (req.user.role !== role) return res.status(403).send("Forbidden");
    next();
  };
}

// ---------------- Routes ----------------

// Home page
app.get('/', (req: Request, res: Response) => {
  res.render('home');
});

// Login page
app.get('/login', (req: Request, res: Response) => {
  res.render('login');
});

// Login submission
app.post('/login',
  passport.authenticate('local', {
    //successRedirect: '/dashboard',
    successRedirect: '/changepassword',
    failureRedirect: '/login',
    failureFlash: false
  })
);


app.get("/changepassword", ensureAuthenticated, (req, res) => {
  res.render("changepassword", { user: req.user });
});

//from form
app.post("/changepassword", async (req, res) => {
  const { username, password1, password2 } = req.body;
  const user = mockDBUsers.find(u => u.username === username);
  if (!user) return res.redirect("/changepassword");
  if (password1 !== password2) return res.redirect("/changepassword");
  //for later database use
  const hashed = await hashPassword(password1);
  //save to mockdbusers untill db is created.
  user.password = hashed;
  return res.render("dashboard", { user });
});

app.get("/admin", ensureAuthenticated, requireRole("admin"), (req, res) => {
  res.send("Welcome Admin!");
});

// Dashboard (protected)
app.get('/dashboard', ensureAuthenticated, (req: Request, res: Response) => {
  if (req.user?.role === "admin") {
     res.redirect("/admin"); // automatically go to admin
  }else{
  res.render('dashboard', { user: req.user });
  }
});

// Logout
app.get('/logout', (req: Request, res: Response, next: NextFunction) => {
  req.logout(err => {
    if (err) return next(err);
    res.redirect('/');
  });
});

// Start server
app.listen(3000, () => {
  console.log('Server running on http://localhost:3000');
});
