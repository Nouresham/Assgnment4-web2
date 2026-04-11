const dns = require('dns');
dns.setServers(['8.8.8.8', '8.8.4.4']);

require('dotenv').config();

const { MongoClient } = require('mongodb');
const crypto = require('crypto');

const connectionString = process.env.MONGODB_URI;
const databaseName = process.env.DB_NAME;

console.log('Connecting to MongoDB Atlas...');

/**
 * Creates the default users in the database with all fields required for
 * Assignment 5, including email, 2FA fields, and account security fields.
 * @returns {Promise<void>}
 */
async function createUsers() {
    const client = new MongoClient(connectionString);

    await client.connect();
    console.log('Connected to MongoDB Atlas');

    const database = client.db(databaseName);


    const collections = await database.listCollections().toArray();

    let usersExist = false;
    for (let i = 0; i < collections.length; i = i + 1) {
        if (collections[i].name === 'users') {
            usersExist = true;
            break;
        }
    }

    if (usersExist) {
        await database.collection('users').drop();
        console.log('Removed existing users collection');
    }

    
    const adminPassword = crypto.createHash('sha256').update('admin123').digest('hex');
    const managerPassword = crypto.createHash('sha256').update('manager123').digest('hex');

    const users = [
        {
            username: 'admin',
            password: adminPassword,
            email: 'admin@example.com',
            failedLoginAttempts: 0,
            isLocked: false,
            twoFACode: null,
            twoFAExpiry: null
        },
        {
            username: 'manager',
            password: managerPassword,
            email: 'manager@example.com',
            failedLoginAttempts: 0,
            isLocked: false,
            twoFACode: null,
            twoFAExpiry: null
        }
    ];

    await database.collection('users').insertMany(users);

    console.log('Users created successfully');
    console.log('-----------------------------------');
    console.log('Username: admin    | Password: admin123    | Email: admin@example.com');
    console.log('Username: manager  | Password: manager123  | Email: manager@example.com');
    console.log('-----------------------------------');

    await client.close();
    console.log('Disconnected from MongoDB');
}

createUsers();
