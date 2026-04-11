'use strict';

/**
 * @fileoverview Email system module for the Schedule Management System.
 * Provides an interface for sending emails. Currently outputs to console.log
 * but the interface matches what would be needed for a real email provider.
 * Callers should not know or care about the underlying implementation.
 */

/**
 * Formats and "sends" an email by printing it to the console.
 * This is the internal implementation detail hidden from all callers.
 * @param {string} to - Recipient email address
 * @param {string} subject - Email subject line
 * @param {string} body - Plain text email body
 * @returns {boolean} true if the email was sent successfully
 */
function sendEmail(to, subject, body) {
    console.log('==================== EMAIL ====================');
    console.log('To:      ' + to);
    console.log('Subject: ' + subject);
    console.log('Body:    ' + body);
    console.log('===============================================');
    return true;
}

/**
 * Sends a two-factor authentication code to the user's email address.
 * Called after a successful username/password check, before creating a session.
 * @param {string} toEmail - The recipient's email address
 * @param {string} code - The 6-digit numeric 2FA code
 * @returns {boolean} true if the email was sent successfully
 */
function send2FACode(toEmail, code) {
    const subject = 'Your Login Verification Code';
    const body = 'Your two-factor authentication code is: ' + code +
        '\n\nThis code will expire in 3 minutes.' +
        '\n\nIf you did not attempt to log in, please contact your administrator immediately.';
    return sendEmail(toEmail, subject, body);
}

/**
 * Sends a suspicious activity warning to the user after 3 consecutive failed login attempts.
 * @param {string} toEmail - The recipient's email address
 * @param {string} username - The username that experienced the suspicious activity
 * @returns {boolean} true if the email was sent successfully
 */
function sendSuspiciousActivityEmail(toEmail, username) {
    const subject = 'Suspicious Login Activity Detected';
    const body = 'Hello,\n\nWe detected multiple failed login attempts on your account (' + username + ').' +
        '\n\nIf this was you, please verify your credentials. If this was not you, your account may be under attack.' +
        '\n\nPlease contact your administrator if you need assistance.';
    return sendEmail(toEmail, subject, body);
}

/**
 * Sends an account locked notification after 10 consecutive failed login attempts.
 * @param {string} toEmail - The recipient's email address
 * @param {string} username - The username that was locked
 * @returns {boolean} true if the email was sent successfully
 */
function sendAccountLockedEmail(toEmail, username) {
    const subject = 'Account Locked - Action Required';
    const body = 'Hello,\n\nYour account (' + username + ') has been locked due to 10 consecutive failed login attempts.' +
        '\n\nYour account cannot be unlocked automatically. Please contact your system administrator to restore access.' +
        '\n\nThis is a security measure to protect your account.';
    return sendEmail(toEmail, subject, body);
}

module.exports = {
    send2FACode,
    sendSuspiciousActivityEmail,
    sendAccountLockedEmail
};
