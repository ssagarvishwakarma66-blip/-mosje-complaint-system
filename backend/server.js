const express = require('express');
const cors = require('cors');
const path = require('path');
const multer = require('multer');
const fs = require('fs');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// Database setup
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

// Create directories if they don't exist
const uploadsDir = path.join(__dirname, 'uploads');
const databaseDir = path.join(__dirname, 'database');

if (!fs.existsSync(uploadsDir)) {
    fs.mkdirSync(uploadsDir, { recursive: true });
}
if (!fs.existsSync(databaseDir)) {
    fs.mkdirSync(databaseDir, { recursive: true });
}

const dbPath = path.join(__dirname, 'database', 'complaints.db');
const db = new sqlite3.Database(dbPath);

// Initialize database tables
db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fullname TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS admins (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        admin_name TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS complaints (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        description TEXT NOT NULL,
        location TEXT NOT NULL,
        latitude REAL,
        longitude REAL,
        photo_path TEXT,
        status TEXT DEFAULT 'pending',
        priority TEXT DEFAULT 'medium',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users (id)
    )`);

    // Insert default admin - simple password
    db.run(`INSERT OR IGNORE INTO admins (admin_name, password) VALUES ('admin', 'admin123')`);
    
    console.log('Database initialized successfully');
});

// Middleware
app.use(cors({
    origin: '*',
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// File upload setup
const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        cb(null, uploadsDir);
    },
    filename: function (req, file, cb) {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, 'complaint-' + uniqueSuffix + path.extname(file.originalname));
    }
});

const upload = multer({ 
    storage: storage,
    limits: { fileSize: 5 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        if (file.mimetype.startsWith('image/')) {
            cb(null, true);
        } else {
            cb(new Error('Only image files allowed'));
        }
    }
});

// Authentication middleware
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ message: 'Access token required' });
    }

    jwt.verify(token, process.env.JWT_SECRET || 'mosje-fallback-secret-key-2024', (err, user) => {
        if (err) {
            return res.status(403).json({ message: 'Invalid token' });
        }
        req.user = user;
        next();
    });
};

const authenticateAdmin = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ message: 'Admin access token required' });
    }

    jwt.verify(token, process.env.JWT_SECRET || 'mosje-fallback-secret-key-2024', (err, admin) => {
        if (err) {
            return res.status(403).json({ message: 'Invalid admin token' });
        }
        if (!admin.isAdmin) {
            return res.status(403).json({ message: 'Admin access required' });
        }
        req.admin = admin;
        next();
    });
};

// API ROUTES FIRST - BEFORE STATIC FILES

// User Registration
app.post('/api/auth/register', async (req, res) => {
    const { fullname, email, password } = req.body;

    if (!fullname || !email || !password) {
        return res.status(400).json({ message: 'All fields are required' });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        
        db.run(
            'INSERT INTO users (fullname, email, password) VALUES (?, ?, ?)',
            [fullname, email, hashedPassword],
            function(err) {
                if (err) {
                    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
                        return res.status(400).json({ message: 'Email already exists' });
                    }
                    console.error('Registration error:', err);
                    return res.status(500).json({ message: 'Registration failed' });
                }
                
                const token = jwt.sign(
                    { id: this.lastID, email: email },
                    process.env.JWT_SECRET || 'mosje-fallback-secret-key-2024',
                    { expiresIn: '24h' }
                );
                
                res.status(201).json({
                    message: 'User registered successfully',
                    token: token,
                    user: { id: this.lastID, fullname, email }
                });
            }
        );
    } catch (error) {
        console.error('Registration server error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// User Login
app.post('/api/auth/login', (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ message: 'Email and password are required' });
    }

    db.get(
        'SELECT * FROM users WHERE email = ?',
        [email],
        async (err, user) => {
            if (err) {
                console.error('Login database error:', err);
                return res.status(500).json({ message: 'Server error' });
            }
            
            if (!user) {
                return res.status(401).json({ message: 'Invalid credentials' });
            }

            try {
                const isPasswordValid = await bcrypt.compare(password, user.password);
                
                if (!isPasswordValid) {
                    return res.status(401).json({ message: 'Invalid credentials' });
                }

                const token = jwt.sign(
                    { id: user.id, email: user.email },
                    process.env.JWT_SECRET || 'mosje-fallback-secret-key-2024',
                    { expiresIn: '24h' }
                );

                res.json({
                    message: 'Login successful',
                    token: token,
                    user: { id: user.id, fullname: user.fullname, email: user.email }
                });
            } catch (error) {
                console.error('Login password error:', error);
                res.status(500).json({ message: 'Server error' });
            }
        }
    );
});

// Admin Login - SIMPLE PASSWORD CHECK
app.post('/api/auth/admin/login', (req, res) => {
    const { adminName, password } = req.body;

    if (!adminName || !password) {
        return res.status(400).json({ message: 'Admin name and password are required' });
    }

    db.get(
        'SELECT * FROM admins WHERE admin_name = ?',
        [adminName],
        (err, admin) => {
            if (err) {
                console.error('Admin login database error:', err);
                return res.status(500).json({ message: 'Server error' });
            }
            
            if (!admin || admin.password !== password) {
                return res.status(401).json({ message: 'Invalid admin credentials' });
            }

            const token = jwt.sign(
                { id: admin.id, adminName: admin.admin_name, isAdmin: true },
                process.env.JWT_SECRET || 'mosje-fallback-secret-key-2024',
                { expiresIn: '24h' }
            );

            res.json({
                message: 'Admin login successful',
                token: token,
                admin: { id: admin.id, adminName: admin.admin_name }
            });
        }
    );
});

// Create new complaint
app.post('/api/complaints', authenticateToken, upload.single('photo'), (req, res) => {
    const { description, location, latitude, longitude, priority } = req.body;
    const userId = req.user.id;
    const photoPath = req.file ? req.file.filename : null;

    if (!description || !location) {
        return res.status(400).json({ message: 'Description and location are required' });
    }

    db.run(
        `INSERT INTO complaints (user_id, description, location, latitude, longitude, photo_path, priority) 
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [userId, description, location, latitude, longitude, photoPath, priority || 'medium'],
        function(err) {
            if (err) {
                console.error('Complaint creation error:', err);
                return res.status(500).json({ message: 'Failed to create complaint' });
            }
            
            res.status(201).json({
                message: 'Complaint created successfully',
                complaintId: `CMP-${String(this.lastID).padStart(3, '0')}`,
                id: this.lastID
            });
        }
    );
});

// Get user's complaints
app.get('/api/complaints/my-complaints', authenticateToken, (req, res) => {
    const userId = req.user.id;
    
    db.all(
        `SELECT id, description, location, latitude, longitude, photo_path, status, priority, created_at, updated_at
         FROM complaints WHERE user_id = ? ORDER BY created_at DESC`,
        [userId],
        (err, complaints) => {
            if (err) {
                console.error('Fetch complaints error:', err);
                return res.status(500).json({ message: 'Failed to fetch complaints' });
            }
            
            const formattedComplaints = complaints.map(complaint => ({
                ...complaint,
                complaintId: `CMP-${String(complaint.id).padStart(3, '0')}`,
                createdAt: new Date(complaint.created_at).toLocaleDateString('en-GB'),
                updatedAt: new Date(complaint.updated_at).toLocaleDateString('en-GB')
            }));
            
            res.json(formattedComplaints);
        }
    );
});

// Get complaint statistics for user
app.get('/api/complaints/stats', authenticateToken, (req, res) => {
    const userId = req.user.id;
    
    db.all(
        `SELECT status, COUNT(*) as count FROM complaints WHERE user_id = ? GROUP BY status`,
        [userId],
        (err, results) => {
            if (err) {
                console.error('Stats error:', err);
                return res.status(500).json({ message: 'Failed to fetch statistics' });
            }
            
            const stats = {
                total: 0,
                pending: 0,
                'in-progress': 0,
                completed: 0
            };
            
            results.forEach(row => {
                stats.total += row.count;
                stats[row.status] = row.count;
            });
            
            res.json(stats);
        }
    );
});

// Get all complaints for admin
app.get('/api/admin/complaints', authenticateAdmin, (req, res) => {
    db.all(
        `SELECT c.*, u.fullname, u.email 
         FROM complaints c 
         JOIN users u ON c.user_id = u.id 
         ORDER BY c.created_at DESC`,
        (err, complaints) => {
            if (err) {
                console.error('Admin complaints fetch error:', err);
                return res.status(500).json({ message: 'Failed to fetch complaints' });
            }
            
            const formattedComplaints = complaints.map(complaint => ({
                ...complaint,
                complaintId: `CMP-${String(complaint.id).padStart(3, '0')}`,
                createdAt: new Date(complaint.created_at).toLocaleDateString('en-GB')
            }));
            
            res.json(formattedComplaints);
        }
    );
});

// Update complaint status
app.put('/api/admin/complaints/:id/status', authenticateAdmin, (req, res) => {
    const { status } = req.body;
    const complaintId = req.params.id;
    
    if (!['pending', 'in-progress', 'completed'].includes(status)) {
        return res.status(400).json({ message: 'Invalid status' });
    }
    
    db.run(
        'UPDATE complaints SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
        [status, complaintId],
        function(err) {
            if (err) {
                console.error('Status update error:', err);
                return res.status(500).json({ message: 'Failed to update status' });
            }
            
            if (this.changes === 0) {
                return res.status(404).json({ message: 'Complaint not found' });
            }
            
            res.json({ message: 'Status updated successfully' });
        }
    );
});

// Get admin dashboard statistics
app.get('/api/admin/stats', authenticateAdmin, (req, res) => {
    db.all(
        'SELECT status, COUNT(*) as count FROM complaints GROUP BY status',
        (err, results) => {
            if (err) {
                console.error('Admin stats error:', err);
                return res.status(500).json({ message: 'Failed to fetch statistics' });
            }
            
            const stats = {
                total: 0,
                pending: 0,
                'in-progress': 0,
                completed: 0
            };
            
            results.forEach(row => {
                stats.total += row.count;
                stats[row.status] = row.count;
            });
            
            res.json(stats);
        }
    );
});

// Test route
app.get('/api/test', (req, res) => {
    res.json({ 
        message: 'Backend working properly!',
        timestamp: new Date().toISOString(),
        status: 'OK'
    });
});

// SERVE UPLOADS BEFORE STATIC FILES
app.use('/uploads', express.static(uploadsDir));

// FRONTEND ROUTES - SPECIFIC ROUTES FIRST
app.get('/register', (req, res) => {
    console.log('Serving register page');
    res.sendFile(path.join(__dirname, '../frontend/register.html'));
});

app.get('/dashboard', (req, res) => {
    console.log('Serving user dashboard');
    res.sendFile(path.join(__dirname, '../frontend/user.html'));
});

app.get('/complaint', (req, res) => {
    console.log('Serving complaint page');
    res.sendFile(path.join(__dirname, '../frontend/complaint.html'));
});

app.get('/admin', (req, res) => {
    console.log('Serving admin dashboard');
    res.sendFile(path.join(__dirname, '../frontend/admin1.html'));
});

// ROOT ROUTE - LOGIN PAGE (MOST IMPORTANT)
app.get('/', (req, res) => {
    console.log('ROOT ROUTE - Serving login page');
    res.sendFile(path.join(__dirname, '../frontend/newlogin.html'));
});

// STATIC FILES LAST
app.use(express.static(path.join(__dirname, '../frontend')));

// Error handling middleware
app.use((error, req, res, next) => {
    console.error('Server Error:', error);
    if (error.code === 'LIMIT_FILE_SIZE') {
        return res.status(400).json({ message: 'File too large' });
    }
    res.status(500).json({ message: 'Internal server error' });
});

// 404 handler
app.use('*', (req, res) => {
    console.log('404 - Route not found:', req.originalUrl);
    res.status(404).json({ message: 'Route not found' });
});

app.listen(PORT, () => {
    console.log('='.repeat(50));
    console.log('🚀 MoSJE Complaint System Server Started');
    console.log('='.repeat(50));
    console.log(`📍 Server URL: http://localhost:${PORT}`);
    console.log(`🏠 Login Page: http://localhost:${PORT}/`);
    console.log(`📝 Register: http://localhost:${PORT}/register`);
    console.log(`👤 User Dashboard: http://localhost:${PORT}/dashboard`);
    console.log(`🔐 Admin Panel: http://localhost:${PORT}/admin`);
    console.log(`🧪 Test API: http://localhost:${PORT}/api/test`);
    console.log('='.repeat(50));
    console.log('👨‍💻 Admin Credentials:');
    console.log('   Username: admin');
    console.log('   Password: admin123');
    console.log('='.repeat(50));
});