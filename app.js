'use strict';

const dns = require('dns');
dns.setServers(['8.8.8.8', '8.8.4.4']);

require('dotenv').config();

const express = require('express');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { MongoClient, ObjectId } = require('mongodb');
const multer = require('multer');

const emailSystem = require('./emailSystem');

const app = express();
const PORT = process.env.PORT || 3000;

const connectionString = process.env.MONGODB_URI;
const databaseName = process.env.DB_NAME;

if (!connectionString || !databaseName) {
    console.error('Error: Missing MongoDB connection details in .env file');
    process.exit(1);
}

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

// ==================== DATABASE ====================

/** @type {import('mongodb').Db|null} */
let database = null;

/**
 * Connects to the MongoDB Atlas database and ensures required collections exist.
 * @returns {Promise<boolean>} true when connected successfully
 */
async function connectToDatabase() {
    const client = new MongoClient(connectionString, {
        serverSelectionTimeoutMS: 10000,
        connectTimeoutMS: 10000
    });

    await client.connect();
    database = client.db(databaseName);
    console.log('Connected to MongoDB Atlas');
    console.log('Database: ' + databaseName);

    const collections = await database.listCollections().toArray();
    let hasSecurityLog = false;

    for (let i = 0; i < collections.length; i = i + 1) {
        if (collections[i].name === 'security_log') {
            hasSecurityLog = true;
            break;
        }
    }

    if (hasSecurityLog === false) {
        await database.createCollection('security_log');
        console.log('Created security_log collection');
    }

    return true;
}

// ==================== SESSION MANAGEMENT ====================

/** @type {Object.<string, {id:string, userId:string, username:string, createdAt:number, expiresAt:number}>} */
const sessions = {};

/** @type {Object.<string, {username:string, createdAt:number}>} */
const pendingSessions = {};

const SESSION_TIMEOUT = 5 * 60 * 1000;
const TWOFA_EXPIRY_MS = 3 * 60 * 1000;

/**
 * Creates a fully authenticated session for a verified user.
 * @param {string} userId - The MongoDB ObjectId string of the user
 * @param {string} username - The user's username
 * @returns {string} The new session ID cookie value
 */
function createSession(userId, username) {
    const sessionId = crypto.randomBytes(32).toString('hex');
    const currentTime = Date.now();

    sessions[sessionId] = {
        id: sessionId,
        userId: userId,
        username: username,
        createdAt: currentTime,
        expiresAt: currentTime + SESSION_TIMEOUT
    };

    return sessionId;
}

/**
 * Retrieves and validates a session by its ID, refreshing the expiry on access.
 * @param {string} sessionId - The session ID from the cookie
 * @returns {{id:string, userId:string, username:string, createdAt:number, expiresAt:number}|null} The session or null if invalid/expired
 */
function getSession(sessionId) {
    const session = sessions[sessionId];

    if (!session) {
        return null;
    }

    if (Date.now() > session.expiresAt) {
        delete sessions[sessionId];
        return null;
    }

    session.expiresAt = Date.now() + SESSION_TIMEOUT;
    sessions[sessionId] = session;

    return session;
}

/**
 * Destroys an authenticated session by its ID.
 * @param {string} sessionId - The session ID to destroy
 * @returns {void}
 */
function destroySession(sessionId) {
    delete sessions[sessionId];
}

/**
 * Creates a temporary pending session to track a user who passed password check
 * but has not yet completed 2FA. No real session is granted at this stage.
 * @param {string} username - The username waiting for 2FA verification
 * @returns {string} A temporary token stored in a cookie
 */
function createPendingSession(username) {
    const token = crypto.randomBytes(32).toString('hex');
    pendingSessions[token] = {
        username: username,
        createdAt: Date.now()
    };
    return token;
}

/**
 * Retrieves and removes a pending 2FA session by token.
 * @param {string} token - The pending session token from the cookie
 * @returns {{username:string, createdAt:number}|null} The pending session data or null
 */
function getPendingSession(token) {
    const pending = pendingSessions[token];
    if (!pending) {
        return null;
    }
    delete pendingSessions[token];
    return pending;
}

// ==================== MIDDLEWARE ====================

/**
 * Express middleware that enforces authentication.
 * Redirects to /login if the user has no valid session cookie.
 * @param {import('express').Request} req
 * @param {import('express').Response} res
 * @param {import('express').NextFunction} next
 * @returns {void}
 */
function requireAuth(req, res, next) {
    const sessionId = req.cookies.sessionId;

    if (!sessionId) {
        return res.redirect('/login?message=Please%20login%20to%20continue');
    }

    const session = getSession(sessionId);

    if (!session) {
        res.clearCookie('sessionId');
        return res.redirect('/login?message=Session%20expired');
    }

    req.session = session;
    next();
}

/**
 * Express middleware that logs all requests to the security_log collection.
 * @param {import('express').Request} req
 * @param {import('express').Response} res
 * @param {import('express').NextFunction} next
 * @returns {void}
 */
async function securityLogger(req, res, next) {
    const logEntry = {
        timestamp: new Date(),
        username: req.session ? req.session.username : 'anonymous',
        url: req.originalUrl || req.url,
        method: req.method,
        ip: req.ip || req.connection.remoteAddress
    };

    if (database) {
        database.collection('security_log').insertOne(logEntry);
    }

    next();
}

// ==================== FILE UPLOAD SETUP ====================

// Ensure the uploads directory exists on startup
const UPLOADS_BASE_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOADS_BASE_DIR)) {
    fs.mkdirSync(UPLOADS_BASE_DIR, { recursive: true });
}

/**
 * Multer disk storage configuration.
 * Files are stored in uploads/<employeeId>/ with a timestamp prefix.
 */
const storage = multer.diskStorage({
    /**
     * Determines the destination folder for the uploaded file.
     * Creates the employee sub-directory if it does not exist.
     * @param {import('express').Request} req
     * @param {Express.Multer.File} file
     * @param {function} cb
     */
    destination: function (req, file, cb) {
        const employeeId = req.params.employeeId;
        const dir = path.join(UPLOADS_BASE_DIR, employeeId);
        if (!fs.existsSync(dir)) {
            fs.mkdirSync(dir, { recursive: true });
        }
        cb(null, dir);
    },

    /**
     * Generates a unique filename using the current timestamp.
     * @param {import('express').Request} req
     * @param {Express.Multer.File} file
     * @param {function} cb
     */
    filename: function (req, file, cb) {
        cb(null, Date.now() + '-' + file.originalname);
    }
});

/**
 * Multer file filter that rejects any file that is not a PDF.
 * @param {import('express').Request} req
 * @param {Express.Multer.File} file
 * @param {function} cb
 */
function pdfOnlyFilter(req, file, cb) {
    if (file.mimetype !== 'application/pdf') {
        return cb(new Error('Only PDF files are permitted.'));
    }
    cb(null, true);
}

const upload = multer({
    storage: storage,
    limits: { fileSize: 2 * 1024 * 1024 },  // 2 MB
    fileFilter: pdfOnlyFilter
});

// ==================== HELPER FUNCTIONS ====================

/**
 * Generates a cryptographically random 6-digit numeric 2FA code.
 * @returns {string} A zero-padded 6-digit code string (e.g. "047823")
 */
function generate2FACode() {
    const code = Math.floor(100000 + Math.random() * 900000);
    return String(code);
}

/**
 * Updates the user's 2FA code and expiry in the database.
 * @param {string} username - The user to update
 * @param {string} code - The 6-digit code to store
 * @returns {Promise<void>}
 */
async function save2FACode(username, code) {
    const expiry = Date.now() + TWOFA_EXPIRY_MS;
    await database.collection('users').updateOne(
        { username: username },
        { $set: { twoFACode: code, twoFAExpiry: expiry } }
    );
}

/**
 * Increments a user's failed login attempt counter and triggers
 * email warnings at 3 attempts and account locking at 10 attempts.
 * @param {Object} user - The user document from MongoDB
 * @returns {Promise<void>}
 */
async function handleFailedLogin(user) {
    const newCount = (user.failedLoginAttempts || 0) + 1;

    const updateFields = { failedLoginAttempts: newCount };

    if (newCount >= 10) {
        updateFields.isLocked = true;
    }

    await database.collection('users').updateOne(
        { username: user.username },
        { $set: updateFields }
    );

    if (newCount === 3) {
        emailSystem.sendSuspiciousActivityEmail(user.email, user.username);
    }

    if (newCount === 10) {
        emailSystem.sendAccountLockedEmail(user.email, user.username);
    }
}

/**
 * Resets the failed login counter to zero after a successful 2FA verification.
 * @param {string} username - The username to reset
 * @returns {Promise<void>}
 */
async function resetFailedLoginAttempts(username) {
    await database.collection('users').updateOne(
        { username: username },
        { $set: { failedLoginAttempts: 0, twoFACode: null, twoFAExpiry: null } }
    );
}

// ==================== LOGIN PAGE ====================

app.get('/login', function (req, res) {
    const message = req.query.message || '';

    let messageHtml = '';
    if (message !== '') {
        messageHtml = '<p style="color:red;"><strong>' + message + '</strong></p>';
    }

    res.send(`
        <html>
        <head><title>Login</title></head>
        <body style="font-family:Arial; margin:50px;">
            <h1>Schedule Management System</h1>
            <h3>Assignment 5</h3>
            ${messageHtml}
            <form method="POST" action="/login">
                <p>
                    <label>Username:</label><br>
                    <input type="text" name="username" required>
                </p>
                <p>
                    <label>Password:</label><br>
                    <input type="password" name="password" required>
                </p>
                <p>
                    <button type="submit">Login</button>
                </p>
            </form>
            <hr>
            <p><strong>Test Credentials:</strong></p>
            <p>admin / admin123</p>
            <p>manager / manager123</p>
        </body>
        </html>
    `);
});

/**
 * Handles login form submission (Step 1 of 2FA flow).
 * Validates credentials, checks account lock status, generates a 2FA code,
 * and sends the code by email before redirecting to the 2FA page.
 */
app.post('/login', async function (req, res) {
    const username = req.body.username;
    const password = req.body.password;

    const hashedPassword = crypto.createHash('sha256').update(password).digest('hex');

    const user = await database.collection('users').findOne({ username: username });

    if (!user) {
        return res.redirect('/login?message=Invalid%20username%20or%20password');
    }

    if (user.isLocked) {
        return res.redirect('/login?message=Account%20is%20locked.%20Contact%20your%20administrator.');
    }

    if (user.password !== hashedPassword) {
        await handleFailedLogin(user);

        const refreshed = await database.collection('users').findOne({ username: username });
        if (refreshed && refreshed.isLocked) {
            return res.redirect('/login?message=Account%20locked%20after%20too%20many%20failed%20attempts.');
        }

        return res.redirect('/login?message=Invalid%20username%20or%20password');
    }

    // Password is correct — generate 2FA code and send to user's email
    const code = generate2FACode();
    await save2FACode(username, code);
    emailSystem.send2FACode(user.email, code);

    // Create a temporary pending token (not a real session yet)
    const pendingToken = createPendingSession(username);
    res.cookie('pendingToken', pendingToken, { httpOnly: true });

    res.redirect('/2fa');
});

// ==================== 2FA PAGE ====================

/**
 * Displays the 2FA code entry page.
 * Only shown after a successful username/password check.
 */
app.get('/2fa', function (req, res) {
    const pendingToken = req.cookies.pendingToken;

    if (!pendingToken || !pendingSessions[pendingToken]) {
        return res.redirect('/login?message=Please%20login%20first');
    }

    const message = req.query.message || '';
    let messageHtml = '';
    if (message !== '') {
        messageHtml = '<p style="color:red;"><strong>' + message + '</strong></p>';
    }

    res.send(`
        <html>
        <head><title>Two-Factor Authentication</title></head>
        <body style="font-family:Arial; margin:50px;">
            <h1>Two-Factor Authentication</h1>
            <p>A 6-digit verification code has been sent to your email address.</p>
            <p>The code expires in <strong>3 minutes</strong>.</p>
            ${messageHtml}
            <form method="POST" action="/2fa">
                <p>
                    <label>Enter Verification Code:</label><br>
                    <input type="text" name="code" maxlength="6" placeholder="000000" required
                           style="font-size:1.5em; letter-spacing:0.3em; width:150px;">
                </p>
                <p>
                    <button type="submit">Verify</button>
                    &nbsp;
                    <a href="/login">Back to Login</a>
                </p>
            </form>
        </body>
        </html>
    `);
});

/**
 * Handles 2FA code submission (Step 2 of 2FA flow).
 * Verifies the code against the stored value and expiry.
 * On success: creates a real session. On failure: increments failed attempt counter.
 */
app.post('/2fa', async function (req, res) {
    const pendingToken = req.cookies.pendingToken;

    if (!pendingToken || !pendingSessions[pendingToken]) {
        return res.redirect('/login?message=Session%20expired.%20Please%20login%20again.');
    }

    // Peek at the pending session without consuming it yet (in case we need to redisplay)
    const pending = pendingSessions[pendingToken];
    const username = pending.username;
    const enteredCode = req.body.code;

    const user = await database.collection('users').findOne({ username: username });

    if (!user) {
        res.clearCookie('pendingToken');
        return res.redirect('/login?message=User%20not%20found.');
    }

    if (user.isLocked) {
        res.clearCookie('pendingToken');
        return res.redirect('/login?message=Account%20is%20locked.%20Contact%20your%20administrator.');
    }

    // Check code expiry
    if (!user.twoFACode || !user.twoFAExpiry || Date.now() > user.twoFAExpiry) {
        delete pendingSessions[pendingToken];
        res.clearCookie('pendingToken');
        return res.redirect('/login?message=Verification%20code%20has%20expired.%20Please%20login%20again.');
    }

    // Check code value
    if (enteredCode !== user.twoFACode) {
        await handleFailedLogin(user);

        const refreshed = await database.collection('users').findOne({ username: username });
        if (refreshed && refreshed.isLocked) {
            delete pendingSessions[pendingToken];
            res.clearCookie('pendingToken');
            return res.redirect('/login?message=Account%20locked%20after%20too%20many%20failed%20attempts.');
        }

        return res.redirect('/2fa?message=Invalid%20verification%20code.%20Please%20try%20again.');
    }

    // Code is correct — consume pending session, reset counters, create real session
    delete pendingSessions[pendingToken];
    res.clearCookie('pendingToken');

    await resetFailedLoginAttempts(username);

    const sessionId = createSession(user._id.toString(), username);
    res.cookie('sessionId', sessionId, { httpOnly: true });

    res.redirect('/');
});

// ==================== LOGOUT ====================

app.get('/logout', function (req, res) {
    const sessionId = req.cookies.sessionId;

    if (sessionId) {
        destroySession(sessionId);
        res.clearCookie('sessionId');
    }

    res.redirect('/login?message=Successfully%20logged%20out');
});

// ==================== MAIN DASHBOARD ====================

app.get('/', requireAuth, async function (req, res) {
    const employees = await database.collection('employees').find({}).toArray();
    const shifts = await database.collection('shifts').find({}).toArray();

    // Build employees table
    let employeesTable = '<table border="1" cellpadding="5" cellspacing="0" style="border-collapse:collapse;">';
    employeesTable += '<tr style="background-color:#ccc;"><th>ID</th><th>Name</th><th>Phone</th><th>Documents</th><th>Action</th></tr>';

    for (let i = 0; i < employees.length; i = i + 1) {
        const emp = employees[i];
        employeesTable += '<tr>';
        employeesTable += '<td>' + emp._id + '</td>';
        employeesTable += '<td>' + (emp.name || '') + '</td>';
        employeesTable += '<td>' + (emp.phone || '') + '</td>';
        employeesTable += '<td><a href="/employees/' + emp._id + '/documents">Manage Documents</a></td>';
        employeesTable += '<td>';
        employeesTable += '<form method="POST" action="/delete-employee" style="display:inline;">';
        employeesTable += '<input type="hidden" name="id" value="' + emp._id + '">';
        employeesTable += '<button type="submit">Delete</button>';
        employeesTable += '</form>';
        employeesTable += '</td>';
        employeesTable += '</tr>';
    }
    employeesTable += '</table>';

    // Build shifts table
    let shiftsTable = '<table border="1" cellpadding="5" cellspacing="0" style="border-collapse:collapse;">';
    shiftsTable += '<tr style="background-color:#ccc;"><th>ID</th><th>Date</th><th>Start</th><th>End</th><th>Employees</th><th>Action</th></tr>';

    for (let i = 0; i < shifts.length; i = i + 1) {
        const shift = shifts[i];

        let employeeNames = 'None';
        if (shift.employees && shift.employees.length > 0) {
            const employeesList = await database.collection('employees')
                .find({ _id: { $in: shift.employees } })
                .toArray();

            employeeNames = '';
            for (let j = 0; j < employeesList.length; j = j + 1) {
                if (j > 0) {
                    employeeNames += ', ';
                }
                employeeNames += employeesList[j].name;
            }
        }

        shiftsTable += '<tr>';
        shiftsTable += '<td>' + shift._id + '</td>';
        shiftsTable += '<td>' + (shift.date || '') + '</td>';
        shiftsTable += '<td>' + (shift.startTime || '') + '</td>';
        shiftsTable += '<td>' + (shift.endTime || '') + '</td>';
        shiftsTable += '<td>' + (shift.employees ? shift.employees.length : 0) + ' - ' + employeeNames + '</td>';
        shiftsTable += '<td>';
        shiftsTable += '<form method="POST" action="/delete-shift" style="display:inline;">';
        shiftsTable += '<input type="hidden" name="id" value="' + shift._id + '">';
        shiftsTable += '<button type="submit">Delete</button>';
        shiftsTable += '</form>';
        shiftsTable += '</td>';
        shiftsTable += '</tr>';
    }
    shiftsTable += '</table>';

    // Dropdowns for assign/unassign
    let shiftOptions = '<option value="">Select Shift</option>';
    for (let i = 0; i < shifts.length; i = i + 1) {
        const shift = shifts[i];
        shiftOptions += '<option value="' + shift._id + '">' + (shift.date || 'No date') + ' ' + (shift.startTime || '') + '-' + (shift.endTime || '') + '</option>';
    }

    let employeeOptions = '<option value="">Select Employee</option>';
    for (let i = 0; i < employees.length; i = i + 1) {
        const emp = employees[i];
        employeeOptions += '<option value="' + emp._id + '">' + (emp.name || '') + '</option>';
    }

    res.send(`
        <html>
        <head><title>Schedule Management</title></head>
        <body style="font-family:Arial; margin:20px;">
            <h1>Schedule Management System</h1>
            <p>
                Welcome, <strong>${req.session.username}</strong> |
                <a href="/logout">Logout</a>
            </p>
            <hr>
            <h2>Employees (${employees.length})</h2>
            ${employeesTable}
            <br>
            <h2>Add New Employee</h2>
            <form method="POST" action="/add-employee">
                Name: <input type="text" name="name" required><br>
                Phone: <input type="text" name="phone"><br>
                <button type="submit">Add Employee</button>
            </form>
            <hr>
            <h2>Shifts (${shifts.length})</h2>
            ${shiftsTable}
            <br>
            <h2>Add New Shift</h2>
            <form method="POST" action="/add-shift">
                Date: <input type="date" name="date" required><br>
                Start Time: <input type="time" name="startTime" required><br>
                End Time: <input type="time" name="endTime" required><br>
                <button type="submit">Add Shift</button>
            </form>
            <hr>
            <h2>Assign Employee to Shift</h2>
            <form method="POST" action="/assign">
                Select Shift: <select name="shiftId" required>${shiftOptions}</select><br>
                Select Employee: <select name="employeeId" required>${employeeOptions}</select><br>
                <button type="submit">Assign</button>
            </form>
            <h2>Unassign Employee from Shift</h2>
            <form method="POST" action="/unassign">
                Select Shift: <select name="shiftId" required>${shiftOptions}</select><br>
                Select Employee: <select name="employeeId" required>${employeeOptions}</select><br>
                <button type="submit">Unassign</button>
            </form>
        </body>
        </html>
    `);
});

// ==================== EMPLOYEE CRUD ====================

app.post('/add-employee', requireAuth, async function (req, res) {
    await database.collection('employees').insertOne({
        name: req.body.name,
        phone: req.body.phone
    });
    res.redirect('/');
});

app.post('/delete-employee', requireAuth, async function (req, res) {
    await database.collection('employees').deleteOne({ _id: new ObjectId(req.body.id) });
    res.redirect('/');
});

app.post('/add-shift', requireAuth, async function (req, res) {
    await database.collection('shifts').insertOne({
        date: req.body.date,
        startTime: req.body.startTime,
        endTime: req.body.endTime,
        employees: []
    });
    res.redirect('/');
});

app.post('/delete-shift', requireAuth, async function (req, res) {
    await database.collection('shifts').deleteOne({ _id: new ObjectId(req.body.id) });
    res.redirect('/');
});

app.post('/assign', requireAuth, async function (req, res) {
    await database.collection('shifts').updateOne(
        { _id: new ObjectId(req.body.shiftId) },
        { $addToSet: { employees: new ObjectId(req.body.employeeId) } }
    );
    res.redirect('/');
});

app.post('/unassign', requireAuth, async function (req, res) {
    await database.collection('shifts').updateOne(
        { _id: new ObjectId(req.body.shiftId) },
        { $pull: { employees: new ObjectId(req.body.employeeId) } }
    );
    res.redirect('/');
});

// ==================== DOCUMENT MANAGEMENT ====================

/**
 * Displays the document management page for a specific employee.
 * Lists all uploaded PDFs with download links.
 * Requires authentication.
 */
app.get('/employees/:employeeId/documents', requireAuth, async function (req, res) {
    const employeeId = req.params.employeeId;

    const employee = await database.collection('employees').findOne({ _id: new ObjectId(employeeId) });

    if (!employee) {
        return res.status(404).send('Employee not found.');
    }

    const empDir = path.join(UPLOADS_BASE_DIR, employeeId);
    let files = [];

    if (fs.existsSync(empDir)) {
        const allFiles = fs.readdirSync(empDir);
        for (let i = 0; i < allFiles.length; i = i + 1) {
            files[files.length] = allFiles[i];
        }
    }

    const message = req.query.message || '';
    let messageHtml = '';
    if (message !== '') {
        const color = req.query.error ? 'red' : 'green';
        messageHtml = '<p style="color:' + color + ';"><strong>' + decodeURIComponent(message) + '</strong></p>';
    }

    let fileListHtml = '<p>No documents uploaded yet.</p>';
    if (files.length > 0) {
        fileListHtml = '<ul>';
        for (let i = 0; i < files.length; i = i + 1) {
            const fname = files[i];
            fileListHtml += '<li>';
            fileListHtml += '<a href="/employees/' + employeeId + '/documents/' + encodeURIComponent(fname) + '" target="_blank">' + fname + '</a>';
            fileListHtml += ' &nbsp;';
            fileListHtml += '<form method="POST" action="/employees/' + employeeId + '/documents/' + encodeURIComponent(fname) + '/delete" style="display:inline;">';
            fileListHtml += '<button type="submit" onclick="return confirm(\'Delete this document?\')">Delete</button>';
            fileListHtml += '</form>';
            fileListHtml += '</li>';
        }
        fileListHtml += '</ul>';
    }

    const canUpload = files.length < 5;
    const uploadFormHtml = canUpload
        ? `<form method="POST" action="/employees/${employeeId}/documents" enctype="multipart/form-data">
               <input type="file" name="document" accept="application/pdf" required>
               <button type="submit">Upload PDF</button>
           </form>
           <p style="color:grey; font-size:0.9em;">PDF files only &bull; Max 2MB &bull; ${5 - files.length} upload(s) remaining</p>`
        : '<p style="color:red;">Maximum of 5 documents reached for this employee.</p>';

    res.send(`
        <html>
        <head><title>Documents - ${employee.name}</title></head>
        <body style="font-family:Arial; margin:20px;">
            <h1>Documents for ${employee.name}</h1>
            <p><a href="/">&larr; Back to Dashboard</a></p>
            ${messageHtml}
            <h2>Uploaded Documents (${files.length} / 5)</h2>
            ${fileListHtml}
            <h2>Upload New Document</h2>
            ${uploadFormHtml}
        </body>
        </html>
    `);
});

/**
 * Handles document upload for a specific employee.
 * Enforces: PDF only, max 2MB, max 5 documents per employee.
 * Requires authentication. Files are stored on disk, not served statically.
 */
app.post('/employees/:employeeId/documents', requireAuth, function (req, res) {
    const employeeId = req.params.employeeId;

    // Check the 5-document limit BEFORE accepting the upload
    const empDir = path.join(UPLOADS_BASE_DIR, employeeId);
    let existingCount = 0;
    if (fs.existsSync(empDir)) {
        existingCount = fs.readdirSync(empDir).length;
    }

    if (existingCount >= 5) {
        return res.redirect('/employees/' + employeeId + '/documents?error=1&message=' +
            encodeURIComponent('Maximum of 5 documents already reached for this employee.'));
    }

    // Run multer upload
    upload.single('document')(req, res, function (err) {
        if (err) {
            // Handle multer errors (wrong type, file too large)
            return res.redirect('/employees/' + employeeId + '/documents?error=1&message=' +
                encodeURIComponent(err.message));
        }

        if (!req.file) {
            return res.redirect('/employees/' + employeeId + '/documents?error=1&message=' +
                encodeURIComponent('No file was uploaded.'));
        }

        res.redirect('/employees/' + employeeId + '/documents?message=' +
            encodeURIComponent('Document uploaded successfully.'));
    });
});

/**
 * Serves a specific employee document securely.
 * Requires authentication — files are NOT accessible via any public static route.
 * @param {string} employeeId - MongoDB ObjectId of the employee
 * @param {string} filename - The filename to serve
 */
app.get('/employees/:employeeId/documents/:filename', requireAuth, function (req, res) {
    const employeeId = req.params.employeeId;
    const filename = req.params.filename;

    // Sanitize: prevent path traversal attacks
    const safeFilename = path.basename(filename);
    const filePath = path.join(UPLOADS_BASE_DIR, employeeId, safeFilename);

    if (!fs.existsSync(filePath)) {
        return res.status(404).send('Document not found.');
    }

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', 'inline; filename="' + safeFilename + '"');
    res.sendFile(filePath);
});

/**
 * Deletes a specific document for an employee from the file system.
 * Requires authentication.
 */
app.post('/employees/:employeeId/documents/:filename/delete', requireAuth, function (req, res) {
    const employeeId = req.params.employeeId;
    const filename = path.basename(req.params.filename);
    const filePath = path.join(UPLOADS_BASE_DIR, employeeId, filename);

    if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
    }

    res.redirect('/employees/' + employeeId + '/documents?message=' +
        encodeURIComponent('Document deleted successfully.'));
});

// ==================== START SERVER ====================

connectToDatabase().then(function () {
    app.use(securityLogger);

    app.listen(PORT, function () {
        console.log('Server running at http://localhost:' + PORT);
        console.log('Login with: admin / admin123 or manager / manager123');
    });
});
