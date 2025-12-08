const express = require("express");
const app = express();
const cors = require("cors");
const dotenv = require("dotenv");
dotenv.config();

const userService = require("./user-service.js");

//  NEW: JWT / Passport imports
const passport = require("passport");
const passportJWT = require("passport-jwt");
const jwt = require("jsonwebtoken");

const HTTP_PORT = process.env.PORT || 8080;

// ---------- Passport JWT Setup ----------

const JwtStrategy = passportJWT.Strategy;
const ExtractJwt = passportJWT.ExtractJwt;

let jwtOptions = {};
// Expect header: Authorization: jwt <TOKEN>
jwtOptions.jwtFromRequest = ExtractJwt.fromAuthHeaderWithScheme("jwt");
jwtOptions.secretOrKey = process.env.JWT_SECRET;

// When a valid token is received, jwt_payload is what we signed in /login
const strategy = new JwtStrategy(jwtOptions, (jwt_payload, next) => {
  // We don't need to look up the user again; just trust the payload
  // and make it available as req.user
  if (jwt_payload && jwt_payload._id && jwt_payload.userName) {
    return next(null, jwt_payload);
  } else {
    return next(null, false);
  }
});

passport.use(strategy);

app.use(express.json());
app.use(cors());
app.use(passport.initialize());

// ---------- Initialize MongoDB Connection ----------
// Connect once when the module loads
let dbConnectionPromise = userService.connect();

// ---------- Routes ----------

// Register
app.post("/api/user/register", (req, res) => {
  dbConnectionPromise
    .then(() => userService.registerUser(req.body))
    .then((msg) => {
      res.json({ message: msg });
    })
    .catch((msg) => {
      res.status(422).json({ message: msg });
    });
});

// Login – UPDATED to return a JWT token
app.post("/api/user/login", (req, res) => {
  dbConnectionPromise
    .then(() => userService.checkUser(req.body))
    .then((user) => {
      // user should contain _id and userName from MongoDB
      const payload = {
        _id: user._id,
        userName: user.userName,
      };

      // Sign the payload into a JWT
      const token = jwt.sign(payload, process.env.JWT_SECRET);

      res.json({
        message: "login successful",
        token: token, // <--- front-end will store this
      });
    })
    .catch((msg) => {
      res.status(422).json({ message: msg });
    });
});

// All favourites routes are now PROTECTED with passport.authenticate

app.get(
  "/api/user/favourites",
  passport.authenticate("jwt", { session: false }),
  (req, res) => {
    dbConnectionPromise
      .then(() => userService.getFavourites(req.user._id))
      .then((data) => {
        res.json(data);
      })
      .catch((msg) => {
        res.status(422).json({ error: msg });
      });
  }
);

app.put(
  "/api/user/favourites/:id",
  passport.authenticate("jwt", { session: false }),
  (req, res) => {
    dbConnectionPromise
      .then(() => userService.addFavourite(req.user._id, req.params.id))
      .then((data) => {
        res.json(data);
      })
      .catch((msg) => {
        res.status(422).json({ error: msg });
      });
  }
);

app.delete(
  "/api/user/favourites/:id",
  passport.authenticate("jwt", { session: false }),
  (req, res) => {
    dbConnectionPromise
      .then(() => userService.removeFavourite(req.user._id, req.params.id))
      .then((data) => {
        res.json(data);
      })
      .catch((msg) => {
        res.status(422).json({ error: msg });
      });
  }
);

// ---------- For Local Development ----------
if (process.env.NODE_ENV !== 'production') {
  dbConnectionPromise
    .then(() => {
      app.listen(HTTP_PORT, () => {
        console.log("API listening on: " + HTTP_PORT);
      });
    })
    .catch((err) => {
      console.log("unable to start the server: " + err);
      process.exit();
    });
}

// ---------- Export for Vercel ----------
module.exports = app;