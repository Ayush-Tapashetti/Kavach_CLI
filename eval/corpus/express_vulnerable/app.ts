import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import axios from 'axios';
import https from 'https';
import { User } from './models';

const app = express();
app.use(express.json());
app.use(cors()); // expect: KV-ZT-CORS

const DB_PASSWORD = 'prod-db-password-9f8e7d'; // expect: KV-API8-SECRET
const STRIPE_KEY = 'sk_live_abcdefghijklmnop1234'; // expect: KV-API8-SECRET
const WEBHOOK_URL = 'http://hooks.example.com/notify'; // expect: KV-ZT-TLS
const agent = new https.Agent({ rejectUnauthorized: false }); // expect: KV-API8-TLS-VERIFY

function requireAuth(req: any, res: any, next: any) {
  const token = (req.headers.authorization || '').split(' ')[1];
  if (!token) return res.status(401).end();
  req.user = jwt.decode(token); // expect: KV-API2-JWT-VERIFY
  next();
}

app.get('/health', (req, res) => res.send('ok'));

app.post('/login', (req, res) => { // expect: KV-API4-RATELIMIT-AUTH
  const token = jwt.sign({ id: 1 }, 'hardcodedsecret'); // expect: KV-API2-JWT-SECRET
  res.json({ token });
});

app.get('/users/:id', requireAuth, async (req, res) => {
  const user = await User.findById(req.params.id); // expect: KV-API1-BOLA
  res.json(user); // expect: KV-API3-SENSITIVE-RESPONSE
});

app.post('/users', requireAuth, async (req, res) => { // expect: KV-ZT-AUTHZ
  const user = new User(req.body); // expect: KV-API3-MASS-ASSIGN
  await user.save();
  res.status(201).json({ id: user.id });
});

app.delete('/admin/users/:id', async (req, res) => { // expect: KV-ZT-AUTHN
  await User.deleteOne({ _id: req.params.id });
  res.status(204).end();
});

app.get('/proxy', requireAuth, async (req, res) => {
  const url = req.query.url;
  const r = await axios.get(url); // expect: KV-API7-SSRF
  res.json(r.data);
});

app.use((err: any, req: any, res: any, next: any) => {
  res.status(500).json({ message: err.message, stack: err.stack }); // expect: KV-API8-DEBUG-LEAK
});

app.listen(3000);
