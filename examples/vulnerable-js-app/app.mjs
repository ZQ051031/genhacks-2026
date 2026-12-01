// Intentionally flawed static-analysis fixture. Do not deploy or run this as a server.
import { Pool } from "pg";
import * as fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { exec as launch } from "node:child_process";

const db = new Pool();
const apiKey = "FAKE_DEMO_VALUE_NOT_A_REAL_CREDENTIAL";

export function lookup(req) {
  const name = req.query.name;
  return db.query(`SELECT name FROM users WHERE name = '${name}'`);
}

export function decode(req) {
  return eval(req.body.value);
}

export function convert(req) {
  return launch("convert " + req.body.filename);
}

export function fingerprint(data) {
  return crypto.createHash("md5").update(data).digest("hex");
}

export function invite() {
  const resetToken = Math.random().toString(36);
  return resetToken;
}

export function upload(req, directory) {
  return fs.readFileSync(path.join(directory, req.params.filename), "utf8");
}

export function show(req, element) {
  element.innerHTML = req.query.message;
}

export function parse(req) {
  return JSON.parse(req.body.text);
}

export function average(total) {
  return total / 0;
}
