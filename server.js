const express = require("express");
const app = express();
const cors = require("cors");
const dotenv = require("dotenv");
dotenv.config();

const userService = require("./user-service.js");

// JWT / Passport imports
const passport = require("passport");
const passportJWT = require("passport-jwt");
const jwt = require("jsonwebtoken");

const HTTP_PORT = process.env.PORT || 8080;

// ---------- Passport JWT Setup ----------

const JwtStrategy = passportJWT.Strategy;
const ExtractJwt = passportJWT.ExtractJwt;

let jwtOptions = {};
jwtOptions.jwtFromRequest = ExtractJwt.fromAuthHeaderWithScheme("jwt");
jwtOptions.secretOrKey = process.env.JWT_SECRET;

const strategy = new JwtStrategy(jwtOptions, (jwt_payload, next) => {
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

let dbConnectionPromise = null;

function getDbConnection() {
  if (!dbConnectionPromise) {
    dbConnectionPromise = userService.connect();
  }
  return dbConnectionPromise;
}

// ---------- Routes ----------

// Register
app.post("/api/user/register", (req, res) => {
  getDbConnection()
    .then(() => userService.registerUser(req.body))
    .then((msg) => {
      res.json({ message: msg });
    })
    .catch((msg) => {
      res.status(422).json({ message: msg });
    });
});

// Login
app.post("/api/user/login", (req, res) => {
  getDbConnection()
    .then(() => userService.checkUser(req.body))
    .then((user) => {
      const payload = {
        _id: user._id,
        userName: user.userName,
      };

      const token = jwt.sign(payload, process.env.JWT_SECRET);

      res.json({
        message: "login successful",
        token: token,
      });
    })
    .catch((msg) => {
      res.status(422).json({ message: msg });
    });
});

// Get Favourites (Protected)
app.get(
  "/api/user/favourites",
  passport.authenticate("jwt", { session: false }),
  (req, res) => {
    getDbConnection()
      .then(() => userService.getFavourites(req.user._id))
      .then((data) => {
        res.json(data);
      })
      .catch((msg) => {
        res.status(422).json({ error: msg });
      });
  }
);

// Add Favourite (Protected)
app.put(
  "/api/user/favourites/:id",
  passport.authenticate("jwt", { session: false }),
  (req, res) => {
    getDbConnection()
      .then(() => userService.addFavourite(req.user._id, req.params.id))
      .then((data) => {
        res.json(data);
      })
      .catch((msg) => {
        res.status(422).json({ error: msg });
      });
  }
);

// Remove Favourite (Protected)
app.delete(
  "/api/user/favourites/:id",
  passport.authenticate("jwt", { session: false }),
  (req, res) => {
    getDbConnection()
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
if (process.env.NODE_ENV !== "production") {
  getDbConnection()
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