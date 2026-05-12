// ─── DEPENDENCIES ────────────────────────────────────────────
const express  = require('express');
const mongoose = require('mongoose');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');

const app  = express();
const PORT = process.env.PORT || 3000;

// ─── ENV CONFIG (replace with your real values) ──────────────
const MONGODB_URI  = process.env.MONGODB_URI  || 'mongodb+srv://username:password@cluster.mongodb.net/communityhub';
const JWT_SECRET   = process.env.JWT_SECRET   || 'your-super-secret-jwt-key-change-this';
const JWT_EXPIRES  = process.env.JWT_EXPIRES  || '7d';

// ─── CONNECT TO MONGODB ───────────────────────────────────────
mongoose.connect(MONGODB_URI)
  .then(() => console.log('✅ MongoDB Connected!'))
  .catch(err => { console.error('❌ MongoDB connection error:', err.message); process.exit(1); });

// ─── MIDDLEWARE ───────────────────────────────────────────────
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Logger
app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => console.log(`[${new Date().toISOString()}] ${req.method} ${req.originalUrl} ${res.statusCode} - ${Date.now() - start}ms`));
  next();
});

// ─── MONGOOSE MODELS ─────────────────────────────────────────

// User Model
const userSchema = new mongoose.Schema({
  username: { type: String, required: [true, 'Username is required'], unique: true, trim: true, minlength: [3, 'Username must be at least 3 characters'], maxlength: [30, 'Username cannot exceed 30 characters'] },
  email:    { type: String, required: [true, 'Email is required'], unique: true, trim: true, lowercase: true, match: [/^\S+@\S+\.\S+$/, 'Please enter a valid email'] },
  password: { type: String, required: [true, 'Password is required'], minlength: [6, 'Password must be at least 6 characters'] },
  role:     { type: String, enum: ['user', 'admin'], default: 'user' },
}, { timestamps: true });

// Hash password before saving
userSchema.pre('save', async function(next) {
  if (!this.isModified('password')) return next();
  this.password = await bcrypt.hash(this.password, 12);
  next();
});

// Compare password method
userSchema.methods.comparePassword = async function(candidatePassword) {
  return bcrypt.compare(candidatePassword, this.password);
};

// Hide password in JSON output
userSchema.methods.toJSON = function() {
  const obj = this.toObject();
  delete obj.password;
  return obj;
};

const User = mongoose.model('User', userSchema);

// Post Model
const postSchema = new mongoose.Schema({
  title:   { type: String, required: [true, 'Title is required'], trim: true, minlength: [3, 'Title must be at least 3 chars'], maxlength: [200, 'Title cannot exceed 200 chars'] },
  content: { type: String, required: [true, 'Content is required'], minlength: [10, 'Content must be at least 10 chars'] },
  author:  { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  tags:    [{ type: String, trim: true }],
  likes:   [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
}, { timestamps: true, toJSON: { virtuals: true } });

// Virtual for like count
postSchema.virtual('likeCount').get(function() { return this.likes.length; });

// Virtual for comments
postSchema.virtual('commentList', { ref: 'Comment', localField: '_id', foreignField: 'post' });

const Post = mongoose.model('Post', postSchema);

// Comment Model
const commentSchema = new mongoose.Schema({
  content: { type: String, required: [true, 'Comment content is required'], maxlength: [500, 'Comment cannot exceed 500 chars'] },
  author:  { type: String, required: true },
  post:    { type: mongoose.Schema.Types.ObjectId, ref: 'Post', required: true },
}, { timestamps: true });

const Comment = mongoose.model('Comment', commentSchema);

// ─── AUTH MIDDLEWARE ──────────────────────────────────────────
const protect = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Access denied. No token provided.' });
    }
    const token   = authHeader.split(' ')[1];
    const decoded = jwt.verify(token, JWT_SECRET);
    const user    = await User.findById(decoded.id);
    if (!user) return res.status(401).json({ error: 'User no longer exists.' });
    req.user = user;
    next();
  } catch (err) {
    res.status(401).json({ error: 'Invalid or expired token.' });
  }
};

const restrictTo = (...roles) => (req, res, next) => {
  if (!roles.includes(req.user.role)) return res.status(403).json({ error: 'You do not have permission.' });
  next();
};

// ─── HELPER ───────────────────────────────────────────────────
const generateToken = (userId) => jwt.sign({ id: userId }, JWT_SECRET, { expiresIn: JWT_EXPIRES });

// ─── GENERAL ROUTES ───────────────────────────────────────────
app.get('/', (req, res) => res.json({ message: 'Welcome to CommunityHub API!', version: '2.0.0', endpoints: { auth: '/api/auth', posts: '/api/posts', users: '/api/users', health: '/api/health' } }));

app.get('/api/health', (req, res) => res.json({ status: 'OK', db: mongoose.connection.readyState === 1 ? 'Connected' : 'Disconnected', uptime: process.uptime() }));

// ─── AUTH ROUTES ──────────────────────────────────────────────

// POST /api/auth/register
app.post('/api/auth/register', async (req, res, next) => {
  try {
    const { username, email, password } = req.body;
    if (!username || !email || !password) return res.status(400).json({ error: 'Username, email and password are required' });

    const existing = await User.findOne({ $or: [{ email }, { username }] });
    if (existing) return res.status(400).json({ error: 'User with this email or username already exists' });

    const user  = await User.create({ username, email, password });
    const token = generateToken(user._id);

    res.status(201).json({ success: true, token, data: user });
  } catch (err) { next(err); }
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res, next) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email and password are required' });

    const user = await User.findOne({ email }).select('+password');
    if (!user || !(await user.comparePassword(password))) return res.status(401).json({ error: 'Invalid email or password' });

    const token = generateToken(user._id);
    res.json({ success: true, token, data: user });
  } catch (err) { next(err); }
});

// GET /api/auth/me - Get current user
app.get('/api/auth/me', protect, (req, res) => {
  res.json({ success: true, data: req.user });
});

// ─── USER ROUTES ──────────────────────────────────────────────

// GET /api/users
app.get('/api/users', protect, restrictTo('admin'), async (req, res, next) => {
  try {
    const users = await User.find();
    res.json({ success: true, total: users.length, data: users });
  } catch (err) { next(err); }
});

// GET /api/users/:id
app.get('/api/users/:id', protect, async (req, res, next) => {
  try {
    const user = await User.findById(req.params.id);
    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json({ success: true, data: user });
  } catch (err) { next(err); }
});

// GET /api/users/me/profile
app.get('/api/users/me/profile', protect, async (req, res, next) => {
  try {
    const posts = await Post.find({ author: req.user._id }).sort('-createdAt');
    res.json({ success: true, data: { user: req.user, postCount: posts.length, posts } });
  } catch (err) { next(err); }
});

// ─── POST ROUTES ──────────────────────────────────────────────

// GET /api/posts - with search, filter, sort, pagination
app.get('/api/posts', async (req, res, next) => {
  try {
    let query = {};
    if (req.query.search) query.title = { $regex: req.query.search, $options: 'i' };
    if (req.query.author) query['authorName'] = { $regex: req.query.author, $options: 'i' };

    const page  = parseInt(req.query.page)  || 1;
    const limit = parseInt(req.query.limit) || 10;
    const skip  = (page - 1) * limit;
    const sort  = req.query.sort === 'oldest' ? 'createdAt' : '-createdAt';

    const [posts, total] = await Promise.all([
      Post.find(query).populate('author', 'username email').sort(sort).skip(skip).limit(limit),
      Post.countDocuments(query),
    ]);

    res.json({ success: true, total, page, limit, pages: Math.ceil(total / limit), data: posts });
  } catch (err) { next(err); }
});

// GET /api/posts/:id
app.get('/api/posts/:id', async (req, res, next) => {
  try {
    const post = await Post.findById(req.params.id).populate('author', 'username email');
    if (!post) return res.status(404).json({ error: 'Post not found' });
    res.json({ success: true, data: post });
  } catch (err) { next(err); }
});

// POST /api/posts - protected
app.post('/api/posts', protect, async (req, res, next) => {
  try {
    const { title, content, tags } = req.body;
    if (!title || !content) return res.status(400).json({ error: 'Title and content are required' });
    const post = await Post.create({ title, content, tags, author: req.user._id });
    await post.populate('author', 'username email');
    res.status(201).json({ success: true, data: post });
  } catch (err) { next(err); }
});

// PUT /api/posts/:id - protected (own post only)
app.put('/api/posts/:id', protect, async (req, res, next) => {
  try {
    const post = await Post.findById(req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found' });
    if (post.author.toString() !== req.user._id.toString() && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'You can only edit your own posts' });
    }
    const updated = await Post.findByIdAndUpdate(req.params.id, req.body, { new: true, runValidators: true }).populate('author', 'username email');
    res.json({ success: true, data: updated });
  } catch (err) { next(err); }
});

// DELETE /api/posts/:id - protected
app.delete('/api/posts/:id', protect, async (req, res, next) => {
  try {
    const post = await Post.findById(req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found' });
    if (post.author.toString() !== req.user._id.toString() && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'You can only delete your own posts' });
    }
    await Post.findByIdAndDelete(req.params.id);
    await Comment.deleteMany({ post: req.params.id });
    res.json({ success: true, message: 'Post deleted successfully' });
  } catch (err) { next(err); }
});

// PATCH /api/posts/:id/like - protected
app.patch('/api/posts/:id/like', protect, async (req, res, next) => {
  try {
    const post = await Post.findById(req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found' });
    const alreadyLiked = post.likes.includes(req.user._id);
    if (alreadyLiked) {
      post.likes.pull(req.user._id);
    } else {
      post.likes.push(req.user._id);
    }
    await post.save();
    res.json({ success: true, liked: !alreadyLiked, likeCount: post.likes.length });
  } catch (err) { next(err); }
});

// ─── COMMENT ROUTES ───────────────────────────────────────────

// GET /api/posts/:postId/comments
app.get('/api/posts/:postId/comments', async (req, res, next) => {
  try {
    const post = await Post.findById(req.params.postId);
    if (!post) return res.status(404).json({ error: 'Post not found' });
    const comments = await Comment.find({ post: req.params.postId }).sort('-createdAt');
    res.json({ success: true, total: comments.length, data: comments });
  } catch (err) { next(err); }
});

// POST /api/posts/:postId/comments - protected
app.post('/api/posts/:postId/comments', protect, async (req, res, next) => {
  try {
    const post = await Post.findById(req.params.postId);
    if (!post) return res.status(404).json({ error: 'Post not found' });
    const { content } = req.body;
    if (!content) return res.status(400).json({ error: 'Content is required' });
    const comment = await Comment.create({ content, author: req.user.username, post: req.params.postId });
    res.status(201).json({ success: true, data: comment });
  } catch (err) { next(err); }
});

// DELETE /api/posts/:postId/comments/:commentId - protected
app.delete('/api/posts/:postId/comments/:commentId', protect, async (req, res, next) => {
  try {
    const comment = await Comment.findById(req.params.commentId);
    if (!comment) return res.status(404).json({ error: 'Comment not found' });
    await Comment.findByIdAndDelete(req.params.commentId);
    res.json({ success: true, message: 'Comment deleted' });
  } catch (err) { next(err); }
});

// ─── 404 & ERROR HANDLER ─────────────────────────────────────
app.use((req, res) => res.status(404).json({ error: 'Route not found', path: req.originalUrl }));

app.use((err, req, res, next) => {
  console.error('Error:', err.message);
  if (err.name === 'ValidationError') {
    const messages = Object.values(err.errors).map(e => e.message);
    return res.status(400).json({ error: messages.join(', ') });
  }
  if (err.code === 11000) {
    return res.status(400).json({ error: 'Duplicate field value entered' });
  }
  res.status(err.status || 500).json({ error: err.message || 'Internal Server Error' });
});

// ─── START SERVER ─────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
  console.log(`🌐 Visit: http://localhost:${PORT}`);
});
