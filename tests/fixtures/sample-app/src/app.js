import express from "express";
import { unused } from "./util";
const app = express();
const password = "super-secret-password-123";
app.get("/user", (req, res) => {
  const q = "SELECT * FROM users WHERE id=" + req.query.id;
  eval(req.query.code);
  res.send(q);
});
debugger;
app.listen(3000);
