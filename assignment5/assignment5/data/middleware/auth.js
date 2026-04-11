const crypto = require('crypto');
const ScheduleDB = require('../data/db');

class SessionManager {
    constructor(db) {
        this.sessions = new Map(); // In-memory session store
        this.db = db;
        this.sessionTimeout = 5 * 60 * 1000; // 5 minutes in milliseconds
    }
    


    createSession(userId, username) {
        const sessionId = crypto.randomBytes(32).toString('hex');
        const session = {
            id: sessionId,
            userId: userId,
            username: username,
            createdAt: Date.now(),
            expiresAt: Date.now() + this.sessionTimeout
        };
        this.sessions.set(sessionId, session);
        
        return sessionId;
    }
    
    getSession(sessionId) {
        const session = this.sessions.get(sessionId);
        if (!session) return null;
        


        if (Date.now() > session.expiresAt) {
            this.destroySession(sessionId);
            return null;
        }
        


        session.expiresAt = Date.now() + this.sessionTimeout;
        this.sessions.set(sessionId, session);
        
        return session;
    }
    
    destroySession(sessionId) {
        this.sessions.delete(sessionId);
    }
    


    requireAuth(req, res, next) {
        const sessionId = req.cookies?.sessionId;
        
        if (!sessionId) {
            return res.redirect('/login?message=Please%20login%20to%20continue');
        }

        
        const session = this.getSession(sessionId);
        if (!session) {
            res.clearCookie('sessionId');
            return res.redirect('/login?message=Session%20expired%2C%20please%20login%20again');
        }
        
        req.session = session;
        next();
    }
    

    async securityLogger(req, res, next) {
        const originalEnd = res.end;
        const logEntry = {
            timestamp: new Date(),
            username: req.session?.username || 'anonymous',
            url: req.originalUrl || req.url,
            method: req.method
        };
        
        res.end = function(...args) {
            originalEnd.apply(this, args);

            if (this.db) {
                this.db.addSecurityLog(logEntry).catch(console.error);
            }
        }.bind(res);
        
        
        next();
    }
}

module.exports = SessionManager;