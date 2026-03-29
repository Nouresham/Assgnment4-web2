const dns = require('dns');
dns.setServers(['8.8.8.8', '8.8.4.4']);

require('dotenv').config();

const express = require('express');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const { MongoClient, ObjectId } = require('mongodb');

const app = express();
const PORT = process.env.PORT || 3000;

const connectionString = process.env.MONGODB_URI;
const databaseName = process.env.DB_NAME;

if (!connectionString || !databaseName) {
    console.error("Error: Missing MongoDB connection details in .env file");
    process.exit(1);
}

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

let database = null;
const sessions = {};
const SESSION_TIMEOUT = 5 * 60 * 1000;

async function connectToDatabase() {
    const client = new MongoClient(connectionString, {
        serverSelectionTimeoutMS: 10000,
        connectTimeoutMS: 10000
    });
    
    await client.connect();
    database = client.db(databaseName);
    console.log("Connected to MongoDB Atlas");
    console.log("Database: " + databaseName);
    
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
        console.log("Created security_log collection");
    }
    
    return true;
}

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

function destroySession(sessionId) {
    delete sessions[sessionId];
}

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

// ==================== LOGIN PAGE ====================
app.get('/login', function(req, res) {
    const message = req.query.message || '';
    
    let messageHtml = '';
    if (message !== '') {
        messageHtml = '<p style="color:red;"><strong>' + message + '</strong></p>';
    }
    
    res.send(`
        <html>
        <head>
            <title>Login</title>
        </head>
        <body style="font-family:Arial; margin:50px;">
            <h1>Schedule Management System</h1>
            <h3>Assignment 4</h3>
            
            ` + messageHtml + `
            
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

app.post('/login', async function(req, res) {
    const username = req.body.username;
    const password = req.body.password;
    
    const hashedPassword = crypto.createHash('sha256').update(password).digest('hex');
    
    const user = await database.collection('users').findOne({ username: username });
    
    if (!user || user.password !== hashedPassword) {
        return res.redirect('/login?message=Invalid%20username%20or%20password');
    }
    
    const sessionId = createSession(user._id, username);
    res.cookie('sessionId', sessionId, { httpOnly: true });
    
    res.redirect('/');
});

app.get('/logout', function(req, res) {
    const sessionId = req.cookies.sessionId;
    
    if (sessionId) {
        destroySession(sessionId);
        res.clearCookie('sessionId');
    }
    
    res.redirect('/login?message=Successfully%20logged%20out');
});

// ==================== MAIN DASHBOARD ====================
app.get('/', requireAuth, async function(req, res) {
    const employees = await database.collection('employees').find({}).toArray();
    const shifts = await database.collection('shifts').find({}).toArray();
    
    // Build employees table
    let employeesTable = '<table border="1" cellpadding="5" cellspacing="0" style="border-collapse:collapse;">';
    employeesTable = employeesTable + '<tr style="background-color:#ccc;"><th>ID</th><th>Name</th><th>Phone</th><th>Action</th></tr>';
    
    for (let i = 0; i < employees.length; i = i + 1) {
        const emp = employees[i];
        employeesTable = employeesTable + '<tr>';
        employeesTable = employeesTable + '<td>' + emp._id + '</td>';
        employeesTable = employeesTable + '<td>' + (emp.name || '') + '</td>';
        employeesTable = employeesTable + '<td>' + (emp.phone || '') + '</td>';
        employeesTable = employeesTable + '<td>';
        employeesTable = employeesTable + '<form method="POST" action="/delete-employee" style="display:inline;">';
        employeesTable = employeesTable + '<input type="hidden" name="id" value="' + emp._id + '">';
        employeesTable = employeesTable + '<button type="submit">Delete</button>';
        employeesTable = employeesTable + '</form>';
        employeesTable = employeesTable + '</td>';
        employeesTable = employeesTable + '</tr>';
    }
    employeesTable = employeesTable + '</table>';
    
    // Build shifts table
    let shiftsTable = '<table border="1" cellpadding="5" cellspacing="0" style="border-collapse:collapse;">';
    shiftsTable = shiftsTable + '<tr style="background-color:#ccc;"><th>ID</th><th>Date</th><th>Start</th><th>End</th><th>Employees</th><th>Action</th></tr>';
    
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
                    employeeNames = employeeNames + ', ';
                }
                employeeNames = employeeNames + employeesList[j].name;
            }
        }
        
        shiftsTable = shiftsTable + '<tr>';
        shiftsTable = shiftsTable + '<td>' + shift._id + '</td>';
        shiftsTable = shiftsTable + '<td>' + (shift.date || '') + '</td>';
        shiftsTable = shiftsTable + '<td>' + (shift.startTime || '') + '</td>';
        shiftsTable = shiftsTable + '<td>' + (shift.endTime || '') + '</td>';
        shiftsTable = shiftsTable + '<td>' + (shift.employees ? shift.employees.length : 0) + ' - ' + employeeNames + '</td>';
        shiftsTable = shiftsTable + '<td>';
        shiftsTable = shiftsTable + '<form method="POST" action="/delete-shift" style="display:inline;">';
        shiftsTable = shiftsTable + '<input type="hidden" name="id" value="' + shift._id + '">';
        shiftsTable = shiftsTable + '<button type="submit">Delete</button>';
        shiftsTable = shiftsTable + '</form>';
        shiftsTable = shiftsTable + '</td>';
        shiftsTable = shiftsTable + '</tr>';
    }
    shiftsTable = shiftsTable + '</table>';
    
    // Build dropdown options
    let shiftOptions = '<option value="">Select Shift</option>';
    for (let i = 0; i < shifts.length; i = i + 1) {
        const shift = shifts[i];
        shiftOptions = shiftOptions + '<option value="' + shift._id + '">' + (shift.date || 'No date') + ' ' + (shift.startTime || '') + '-' + (shift.endTime || '') + '</option>';
    }
    
    let employeeOptions = '<option value="">Select Employee</option>';
    for (let i = 0; i < employees.length; i = i + 1) {
        const emp = employees[i];
        employeeOptions = employeeOptions + '<option value="' + emp._id + '">' + (emp.name || '') + '</option>';
    }
    
    // Send the HTML page
    res.send(`
        <html>
        <head>
            <title>Schedule Management</title>
        </head>
        <body style="font-family:Arial; margin:20px;">
            
            <h1>Schedule Management System</h1>
            
            <p>
                Welcome, <strong>` + req.session.username + `</strong> | 
                <a href="/logout">Logout</a>
            </p>
            
            <hr>
            
            <h2>Employees (` + employees.length + `)</h2>
            ` + employeesTable + `
            
            <br>
            
            <h2>Add New Employee</h2>
            <form method="POST" action="/add-employee">
                Name: <input type="text" name="name" required><br>
                Phone: <input type="text" name="phone"><br>
                <button type="submit">Add Employee</button>
            </form>
            
            <hr>
            
            <h2>Shifts (` + shifts.length + `)</h2>
            ` + shiftsTable + `
            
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
                Select Shift: 
                <select name="shiftId" required>
                    ` + shiftOptions + `
                </select>
                <br>
                Select Employee:
                <select name="employeeId" required>
                    ` + employeeOptions + `
                </select>
                <br>
                <button type="submit">Assign</button>
            </form>
            
            <h2>Unassign Employee from Shift</h2>
            <form method="POST" action="/unassign">
                Select Shift:
                <select name="shiftId" required>
                    ` + shiftOptions + `
                </select>
                <br>
                Select Employee:
                <select name="employeeId" required>
                    ` + employeeOptions + `
                </select>
                <br>
                <button type="submit">Unassign</button>
            </form>
            
        </body>
        </html>
    `);
});

// ==================== CRUD OPERATIONS ====================
app.post('/add-employee', requireAuth, async function(req, res) {
    await database.collection('employees').insertOne({
        name: req.body.name,
        phone: req.body.phone
    });
    res.redirect('/');
});

app.post('/delete-employee', requireAuth, async function(req, res) {
    await database.collection('employees').deleteOne({ _id: new ObjectId(req.body.id) });
    res.redirect('/');
});

app.post('/add-shift', requireAuth, async function(req, res) {
    await database.collection('shifts').insertOne({
        date: req.body.date,
        startTime: req.body.startTime,
        endTime: req.body.endTime,
        employees: []
    });
    res.redirect('/');
});

app.post('/delete-shift', requireAuth, async function(req, res) {
    await database.collection('shifts').deleteOne({ _id: new ObjectId(req.body.id) });
    res.redirect('/');
});

app.post('/assign', requireAuth, async function(req, res) {
    await database.collection('shifts').updateOne(
        { _id: new ObjectId(req.body.shiftId) },
        { $addToSet: { employees: new ObjectId(req.body.employeeId) } }
    );
    res.redirect('/');
});

app.post('/unassign', requireAuth, async function(req, res) {
    await database.collection('shifts').updateOne(
        { _id: new ObjectId(req.body.shiftId) },
        { $pull: { employees: new ObjectId(req.body.employeeId) } }
    );
    res.redirect('/');
});

// ==================== START SERVER ====================
connectToDatabase().then(function() {
    app.use(securityLogger);
    
    app.listen(PORT, function() {
        console.log("Server running at http://localhost:" + PORT);
        console.log("Login with: admin / admin123 or manager / manager123");
    });
});