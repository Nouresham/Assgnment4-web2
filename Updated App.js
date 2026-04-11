const express = require('express');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const ScheduleDB = require('./data/db');
const SessionManager = require('./middleware/auth');

const app = express();
const PORT = 3000;

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());



const db = new ScheduleDB('mongodb://localhost:27017', 'schedule_management');
let sessionManager;

db.connect().then(async () => {
    sessionManager = new SessionManager(db);
    

    app.use(sessionManager.securityLogger.bind(sessionManager));
    


    app.get('/login', (req, res) => {
        const message = req.query.message || '';
        res.send(`
            <!DOCTYPE html>
            <html>
            <head>
                <title>Login</title>
                <style>
                    body { font-family: Arial; margin: 40px; }
                    .error { color: red; }
                    .container { max-width: 300px; margin: auto; }
                    input { width: 100%; padding: 8px; margin: 5px 0; }
                    button { width: 100%; padding: 10px; background: blue; color: white; border: none; }
                </style>
            </head>
            <body>
                <div class="container">
                    <h2>Login</h2>
                    ${message ? `<p class="error">${message}</p>` : ''}
                    <form method="POST" action="/login">
                        <input type="text" name="username" placeholder="Username" required><br>
                        <input type="password" name="password" placeholder="Password" required><br>
                        <button type="submit">Login</button>
                    </form>
                </div>
            </body>
            </html>
        `);
    });
    
    app.post('/login', async (req, res) => {
        const { username, password } = req.body;
        
        // Hash password (SHA256)
        const hashedPassword = crypto.createHash('sha256').update(password).digest('hex');
        
        // Check credentials
        const user = await db.getUserByUsername(username);
        
        if (!user || user.password !== hashedPassword) {
            return res.redirect('/login?message=Invalid%20username%20or%20password');
        }
        
        // Create session
        const sessionId = sessionManager.createSession(user._id, username);
        res.cookie('sessionId', sessionId, { httpOnly: true });
        
        res.redirect('/');
    });
    
    app.get('/logout', (req, res) => {
        const sessionId = req.cookies?.sessionId;
        if (sessionId) {
            sessionManager.destroySession(sessionId);
            res.clearCookie('sessionId');
        }
        res.redirect('/login?message=Successfully%20logged%20out');
    });
    
    // Protected routes (require authentication)
    app.get('/', sessionManager.requireAuth.bind(sessionManager), async (req, res) => {
        try {
            const employees = await db.getAllEmployees();
            const shifts = await db.getAllShifts();
            
            // Build HTML response
            let html = `
                <!DOCTYPE html>
                <html>
                <head>
                    <title>Schedule Management</title>
                    <style>
                        body { font-family: Arial; margin: 20px; }
                        table { border-collapse: collapse; width: 100%; margin-bottom: 20px; }
                        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
                        th { background-color: #f2f2f2; }
                        .logout { float: right; margin-bottom: 20px; }
                        .error { color: red; }
                        .success { color: green; }
                    </style>
                </head>
                <body>
                    <div class="logout">
                        Welcome, ${req.session.username}! | <a href="/logout">Logout</a>
                    </div>
                    <h1>Schedule Management System</h1>
                    
                    <h2>Employees</h2>
                    <table>
                        <tr><th>ID</th><th>Name</th><th>Phone</th><th>Actions</th></tr>
            `;
            
            for (const emp of employees) {
                html += `
                    <tr>
                        <td>${emp._id}</td>
                        <td>${emp.name || ''}</td>
                        <td>${emp.phone || ''}</td>
                        <td>
                            <form method="POST" action="/delete-employee" style="display:inline;">
                                <input type="hidden" name="id" value="${emp._id}">
                                <button type="submit">Delete</button>
                            </form>
                        </td>
                    </tr>
                `;
            }
            
            html += `</table>
                    
                    <h2>Shifts</h2>
                    <table>
                        <tr><th>ID</th><th>Date</th><th>Start</th><th>End</th><th>Employees</th><th>Actions</th></tr>
            `;
            
            for (const shift of shifts) {
                const employeesList = await db.getEmployeesForShift(shift._id);
                const employeeNames = employeesList.map(e => e.name).join(', ');
                
                html += `
                    <tr>
                        <td>${shift._id}</td>
                        <td>${shift.date || ''}</td>
                        <td>${shift.startTime || ''}</td>
                        <td>${shift.endTime || ''}</td>
                        <td>${employeeNames || 'None'}</td>
                        <td>
                            <form method="POST" action="/delete-shift" style="display:inline;">
                                <input type="hidden" name="id" value="${shift._id}">
                                <button type="submit">Delete</button>
                            </form>
                        </td>
                    </tr>
                `;
            }
            
            html += `</table>
                    
                    <h2>Add Employee</h2>
                    <form method="POST" action="/add-employee">
                        <input type="text" name="name" placeholder="Name" required>
                        <input type="text" name="phone" placeholder="Phone">
                        <button type="submit">Add Employee</button>
                    </form>
                    
                    <h2>Add Shift</h2>
                    <form method="POST" action="/add-shift">
                        <input type="date" name="date" required>
                        <input type="time" name="startTime" required>
                        <input type="time" name="endTime" required>
                        <button type="submit">Add Shift</button>
                    </form>
                    
                    <h2>Assign Employee to Shift</h2>
                    <form method="POST" action="/assign">
                        <select name="shiftId" required>
                            <option value="">Select Shift</option>
            `;
            
            for (const shift of shifts) {
                html += `<option value="${shift._id}">${shift.date} ${shift.startTime}-${shift.endTime}</option>`;
            }
            
            html += `</select>
                        <select name="employeeId" required>
                            <option value="">Select Employee</option>
            `;
            
            for (const emp of employees) {
                html += `<option value="${emp._id}">${emp.name}</option>`;
            }
            
            html += `</select>
                        <button type="submit">Assign</button>
                    </form>
                    
                    <h2>Unassign Employee from Shift</h2>
                    <form method="POST" action="/unassign">
                        <select name="shiftId" required>
                            <option value="">Select Shift</option>
            `;
            
            for (const shift of shifts) {
                html += `<option value="${shift._id}">${shift.date} ${shift.startTime}-${shift.endTime}</option>`;
            }
            
            html += `</select>
                        <select name="employeeId" required>
                            <option value="">Select Employee</option>
            `;
            
            for (const emp of employees) {
                html += `<option value="${emp._id}">${emp.name}</option>`;
            }
            
            html += `</select>
                        <button type="submit">Unassign</button>
                    </form>
                </body>
                </html>
            `;
            
            res.send(html);
        } catch (error) {
            console.error(error);
            res.status(500).send('Internal Server Error');
        }
    });
    


    app.post('/add-employee', sessionManager.requireAuth.bind(sessionManager), async (req, res) => {
        try {
            await db.createEmployee({
                name: req.body.name,
                phone: req.body.phone
            });
            res.redirect('/');
        } catch (error) {
            console.error(error);
            res.redirect('/');
        }
    });
    
    app.post('/delete-employee', sessionManager.requireAuth.bind(sessionManager), async (req, res) => {
        try {
            await db.deleteEmployee(req.body.id);
            res.redirect('/');
        } catch (error) {
            console.error(error);
            res.redirect('/');
        }
    });
    
    app.post('/add-shift', sessionManager.requireAuth.bind(sessionManager), async (req, res) => {
        try {
            await db.createShift({
                date: req.body.date,
                startTime: req.body.startTime,
                endTime: req.body.endTime
            });
            res.redirect('/');
        } catch (error) {
            console.error(error);
            res.redirect('/');
        }
    });
    
    app.post('/delete-shift', sessionManager.requireAuth.bind(sessionManager), async (req, res) => {
        try {
            await db.deleteShift(req.body.id);
            res.redirect('/');
        } catch (error) {
            console.error(error);
            res.redirect('/');
        }
    });
    
    app.post('/assign', sessionManager.requireAuth.bind(sessionManager), async (req, res) => {
        try {
            await db.assignEmployeeToShift(req.body.shiftId, req.body.employeeId);
            res.redirect('/');
        } catch (error) {
            console.error(error);
            res.redirect('/');
        }
    });
    
    app.post('/unassign', sessionManager.requireAuth.bind(sessionManager), async (req, res) => {
        try {
            await db.removeEmployeeFromShift(req.body.shiftId, req.body.employeeId);
            res.redirect('/');
        } catch (error) {
            console.error(error);
            res.redirect('/');
        }
    });
    
    app.listen(PORT, () => {
        console.log(`Server running at http://localhost:${PORT}`);
    });
}).catch(console.error);