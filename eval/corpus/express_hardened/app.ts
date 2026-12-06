import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import axios from 'axios';
import https from 'https';
import rateLimit from 'express-rate-limit';
import { User } from './models';

const app = express();
app.use(express.json());
app.use(cors({ origin: (process.env.CORS_ORIGIN ?? '').split(',') }));

const WEBHOOK_URL = 'https://hooks.example.com/notify';
const agent = new https.Agent({ rejectUnauthorized: true });
const rateLimiter = rateLimit({ windowMs: 60_000, max: 10 });
const ALLOWED_HOSTS = ['api.partner.example.com'];

function requireAuth(req: any, res: any, next: any) {
  const token = (req.headers.authorization || '').split(' ')[1];
  if (!token) return res.status(401).end();
  req.user = jwt.verify(token, process.env.JWT_SECRET as string, { algorithms: ['HS256'] });
  next();
}

function requireRole(role: string) {
  return (req: any, res: any, next: any) => (req.user?.role === role ? next() : res.status(403).end());
}

app.get('/health', (req, res) => res.send('ok'));

app.post('/login', rateLimiter, (req, res) => {
  const token = jwt.sign({ id: 1 }, process.env.JWT_SECRET as string);
  res.json({ token });
});

app.get('/users/:id', requireAuth, async (req, res) => {
  const user = await User.findById(req.params.id);
  if (!user || user.ownerId !== req.user.id) return res.status(404).end();
  res.json({ id: user.id, name: user.name });
});

app.post('/users', requireAuth, requireRole('admin'), async (req, res) => {
  const { name, email } = req.body;
  const user = new User({ name, email });
  await user.save();
  res.status(201).json({ id: user.id });
});

app.delete('/admin/users/:id', requireAuth, requireRole('admin'), async (req, res) => {
  await User.deleteOne({ _id: req.params.id });
  res.status(204).end();
});

app.get('/proxy', requireAuth, async (req, res) => {
  const target = new URL(String(req.query.url));
  if (!ALLOWED_HOSTS.includes(target.hostname)) return res.status(400).end();
  const r = await axios.get(target.toString());
  res.json(r.data);
});

app.use((err: any, req: any, res: any, next: any) => {
  res.status(500).json({ message: 'Internal Server Error' });
});

app.listen(3000);
