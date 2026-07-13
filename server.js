const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'sistema33_secret_2026';

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

function getUsers() {
  const raw = fs.readFileSync(path.join(__dirname, 'data/users.json'), 'utf8');
  return JSON.parse(raw);
}

function saveUsers(users) {
  fs.writeFileSync(path.join(__dirname, 'data/users.json'), JSON.stringify(users, null, 2));
}

function getVideos() {
  const raw = fs.readFileSync(path.join(__dirname, 'data/videos.json'), 'utf8');
  return JSON.parse(raw);
}

function authMiddleware(req, res, next) {
  const token = req.cookies.token || req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'No autorizado' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Sesión expirada' });
  }
}

// Login
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  const users = getUsers();
  const user = users.find(u => u.email.toLowerCase() === email.toLowerCase());

  if (!user) return res.status(401).json({ error: 'Email o contraseña incorrectos' });

  const valid = await bcrypt.compare(password, user.password);
  if (!valid) return res.status(401).json({ error: 'Email o contraseña incorrectos' });

  const token = jwt.sign({ id: user.id, name: user.name, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '7d' });

  res.cookie('token', token, { httpOnly: true, maxAge: 7 * 24 * 60 * 60 * 1000, sameSite: 'lax' });
  res.json({ ok: true, name: user.name });
});

// Logout
app.post('/api/logout', (req, res) => {
  res.clearCookie('token');
  res.json({ ok: true });
});

// Verificar sesión
app.get('/api/me', authMiddleware, (req, res) => {
  res.json({ name: req.user.name, email: req.user.email, role: req.user.role });
});

// Obtener videos (protegido)
app.get('/api/videos', authMiddleware, (req, res) => {
  res.json(getVideos());
});

// Admin: agregar usuario
app.post('/api/admin/usuarios', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Sin permisos' });

  const { name, email, password } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'Faltan datos' });

  const users = getUsers();
  if (users.find(u => u.email.toLowerCase() === email.toLowerCase())) {
    return res.status(400).json({ error: 'El email ya existe' });
  }

  const hashed = await bcrypt.hash(password, 10);
  const newUser = { id: Date.now(), name, email, password: hashed, role: 'student' };
  users.push(newUser);
  saveUsers(users);

  res.json({ ok: true, message: `Usuario ${name} creado correctamente` });
});

// Admin: listar usuarios
app.get('/api/admin/usuarios', authMiddleware, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Sin permisos' });
  const users = getUsers().map(u => ({ id: u.id, name: u.name, email: u.email, role: u.role }));
  res.json(users);
});

// Admin: eliminar usuario
app.delete('/api/admin/usuarios/:id', authMiddleware, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Sin permisos' });
  let users = getUsers();
  users = users.filter(u => u.id !== parseInt(req.params.id));
  saveUsers(users);
  res.json({ ok: true });
});

// Admin: actualizar video (agregar YouTube ID)
app.patch('/api/admin/videos/:id', authMiddleware, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Sin permisos' });
  const videos = getVideos();
  const idx = videos.findIndex(v => v.id === parseInt(req.params.id));
  if (idx === -1) return res.status(404).json({ error: 'Video no encontrado' });

  const { youtube_id, disponible, duracion } = req.body;
  if (youtube_id !== undefined) videos[idx].youtube_id = youtube_id;
  if (disponible !== undefined) videos[idx].disponible = disponible;
  if (duracion !== undefined) videos[idx].duracion = duracion;

  fs.writeFileSync(path.join(__dirname, 'data/videos.json'), JSON.stringify(videos, null, 2));
  res.json({ ok: true, video: videos[idx] });
});

// Rutas de páginas
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public/login.html')));
app.get('/academia', (req, res) => res.sendFile(path.join(__dirname, 'public/academia.html')));
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public/admin.html')));

app.listen(PORT, () => console.log(`SISTEMA 33 corriendo en puerto ${PORT}`));
