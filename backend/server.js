const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');

const app = express();
app.use(express.json());
app.use(cors());
app.use(express.static(path.join(__dirname, '../frontend')));

// ---------- SQLite Database ----------
const db = new sqlite3.Database('./social.db');

db.serialize(() => {
    // Users table
    db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

    // Posts table
    db.run(`CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    content TEXT NOT NULL,
    image_url TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  )`);

    // Likes table
    db.run(`CREATE TABLE IF NOT EXISTS likes (
    user_id INTEGER NOT NULL,
    post_id INTEGER NOT NULL,
    PRIMARY KEY (user_id, post_id),
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (post_id) REFERENCES posts(id)
  )`);

    // Comments table
    db.run(`CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    content TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (post_id) REFERENCES posts(id),
    FOREIGN KEY (user_id) REFERENCES users(id)
  )`);

    // Followers table
    db.run(`CREATE TABLE IF NOT EXISTS follows (
    follower_id INTEGER NOT NULL,
    following_id INTEGER NOT NULL,
    PRIMARY KEY (follower_id, following_id),
    FOREIGN KEY (follower_id) REFERENCES users(id),
    FOREIGN KEY (following_id) REFERENCES users(id)
  )`);
});

// ---------- Helper: get user from token ----------
const getUserIdFromToken = (req) => {
    const authHeader = req.headers.authorization;
    if (!authHeader) return null;
    const token = authHeader.split(' ')[1];
    try {
        const decoded = jwt.verify(token, 'SECRET_KEY');
        return decoded.userId;
    } catch (err) {
        return null;
    }
};

// ---------- REGISTER ----------
app.post('/api/register', async (req, res) => {
    const { name, email, password } = req.body;
    const hashed = await bcrypt.hash(password, 10);
    db.run(`INSERT INTO users (name, email, password) VALUES (?,?,?)`,
        [name, email, hashed],
        function (err) {
            if (err) return res.status(400).json({ error: 'Email exists' });
            res.json({ message: 'User created', userId: this.lastID });
        });
});

// ---------- LOGIN ----------
app.post('/api/login', (req, res) => {
    const { email, password } = req.body;
    db.get(`SELECT * FROM users WHERE email = ?`, [email], async (err, user) => {
        if (!user) return res.status(400).json({ error: 'User not found' });
        const ok = await bcrypt.compare(password, user.password);
        if (!ok) return res.status(400).json({ error: 'Wrong password' });
        const token = jwt.sign({ userId: user.id }, 'SECRET_KEY');
        res.json({ token, userId: user.id, name: user.name });
    });
});

// ---------- CREATE POST ----------
app.post('/api/posts', (req, res) => {
    const userId = getUserIdFromToken(req);
    if (!userId) return res.status(401).json({ error: 'Unauthorized' });
    const { content, image_url } = req.body;
    db.run(`INSERT INTO posts (user_id, content, image_url) VALUES (?,?,?)`,
        [userId, content, image_url || null],
        function (err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ id: this.lastID, message: 'Post created' });
        });
});

// ---------- GET ALL POSTS (with user, likes, comments) ----------
app.get('/api/posts', (req, res) => {
    const currentUserId = getUserIdFromToken(req);
    const filterUserId = req.query.userId;
    let sql;
    let params = [];

    // Base SQL parts
    const likedByMeSelect = currentUserId ? `(SELECT 1 FROM likes WHERE post_id = p.id AND user_id = ?) as liked_by_me` : `0 as liked_by_me`;
    if (currentUserId) {
        params.push(currentUserId);
    }

    let whereClause = '';
    if (filterUserId) {
        whereClause = 'WHERE p.user_id = ?';
        params.push(filterUserId);
    }

    sql = `
    SELECT p.*, u.name as user_name,
      (SELECT COUNT(*) FROM likes WHERE post_id = p.id) as like_count,
      (SELECT COUNT(*) FROM comments WHERE post_id = p.id) as comment_count,
      ${likedByMeSelect}
    FROM posts p
    JOIN users u ON p.user_id = u.id
    ${whereClause}
    ORDER BY p.created_at DESC
  `;

    db.all(sql, params, (err, posts) => {
        if (err) return res.status(500).json({ error: err.message });
        // Format liked_by_me as true/false boolean
        const formatted = posts.map(p => ({
            ...p,
            liked_by_me: !!p.liked_by_me
        }));
        res.json(formatted);
    });
});

// ---------- LIKE / UNLIKE a post ----------
app.post('/api/posts/:postId/like', (req, res) => {
    const userId = getUserIdFromToken(req);
    if (!userId) return res.status(401).json({ error: 'Unauthorized' });
    const postId = req.params.postId;
    db.get(`SELECT * FROM likes WHERE user_id = ? AND post_id = ?`, [userId, postId], (err, row) => {
        if (row) {
            // already liked → unlike
            db.run(`DELETE FROM likes WHERE user_id = ? AND post_id = ?`, [userId, postId], () => {
                res.json({ liked: false });
            });
        } else {
            db.run(`INSERT INTO likes (user_id, post_id) VALUES (?,?)`, [userId, postId], () => {
                res.json({ liked: true });
            });
        }
    });
});

// ---------- ADD COMMENT ----------
app.post('/api/comments', (req, res) => {
    const userId = getUserIdFromToken(req);
    if (!userId) return res.status(401).json({ error: 'Unauthorized' });
    const { postId, content } = req.body;
    db.run(`INSERT INTO comments (post_id, user_id, content) VALUES (?,?,?)`,
        [postId, userId, content],
        function (err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ id: this.lastID, message: 'Comment added' });
        });
});

// ---------- GET COMMENTS FOR A POST ----------
app.get('/api/comments/:postId', (req, res) => {
    const postId = req.params.postId;
    db.all(`
    SELECT c.*, u.name as user_name
    FROM comments c
    JOIN users u ON c.user_id = u.id
    WHERE c.post_id = ?
    ORDER BY c.created_at ASC
  `, [postId], (err, comments) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(comments);
    });
});

// ---------- FOLLOW A USER ----------
app.post('/api/follow', (req, res) => {
    const followerId = getUserIdFromToken(req);
    if (!followerId) return res.status(401).json({ error: 'Unauthorized' });
    const { followingId } = req.body;
    if (followerId === followingId) return res.status(400).json({ error: 'Cannot follow yourself' });
    db.run(`INSERT OR IGNORE INTO follows (follower_id, following_id) VALUES (?,?)`,
        [followerId, followingId], function (err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ message: 'Followed' });
        });
});

// ---------- UNFOLLOW A USER ----------
app.delete('/api/follow', (req, res) => {
    const followerId = getUserIdFromToken(req);
    if (!followerId) return res.status(401).json({ error: 'Unauthorized' });
    const { followingId } = req.body;
    db.run(`DELETE FROM follows WHERE follower_id = ? AND following_id = ?`,
        [followerId, followingId], function (err) {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ message: 'Unfollowed' });
        });
});

// ---------- GET PROFILE INFO (followers, following, posts count, is_following) ----------
app.get('/api/profile/:userId', (req, res) => {
    const userId = req.params.userId;
    const currentUserId = getUserIdFromToken(req);
    db.get(`SELECT id, name, email, created_at FROM users WHERE id = ?`, [userId], (err, user) => {
        if (!user) return res.status(404).json({ error: 'User not found' });
        db.get(`SELECT COUNT(*) as followers FROM follows WHERE following_id = ?`, [userId], (err, f1) => {
            db.get(`SELECT COUNT(*) as following FROM follows WHERE follower_id = ?`, [userId], (err, f2) => {
                db.get(`SELECT COUNT(*) as posts FROM posts WHERE user_id = ?`, [userId], (err, pCount) => {
                    if (currentUserId) {
                        db.get(`SELECT 1 FROM follows WHERE follower_id = ? AND following_id = ?`, [currentUserId, userId], (err, followRow) => {
                            res.json({
                                ...user,
                                followers: f1.followers,
                                following: f2.following,
                                postsCount: pCount.posts,
                                isFollowing: !!followRow
                            });
                        });
                    } else {
                        res.json({
                            ...user,
                            followers: f1.followers,
                            following: f2.following,
                            postsCount: pCount.posts,
                            isFollowing: false
                        });
                    }
                });
            });
        });
    });
});

// ---------- GET SUGGESTED USERS TO FOLLOW ----------
app.get('/api/users', (req, res) => {
    const currentUserId = getUserIdFromToken(req);
    let sql;
    let params = [];
    if (currentUserId) {
        sql = `
      SELECT id, name, email, 
        (SELECT 1 FROM follows WHERE follower_id = ? AND following_id = users.id) as isFollowing
      FROM users 
      WHERE id != ? 
      LIMIT 10
    `;
        params = [currentUserId, currentUserId];
    } else {
        sql = `
      SELECT id, name, email, 0 as isFollowing
      FROM users 
      LIMIT 10
    `;
    }
    db.all(sql, params, (err, users) => {
        if (err) return res.status(500).json({ error: err.message });
        const formatted = users.map(u => ({
            ...u,
            isFollowing: !!u.isFollowing
        }));
        res.json(formatted);
    });
});

// ---------- START SERVER ----------
const PORT = 5001;   // use a different port to avoid conflict with e‑commerce
app.listen(PORT, () => {
    console.log(`🚀 Social Media Backend running on http://localhost:${PORT}`);
});
