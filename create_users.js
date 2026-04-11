const dns = require('dns');
dns.setServers(['8.8.8.8', '8.8.4.4']);

require('dotenv').config();

const { MongoClient } = require('mongodb');
const crypto = require('crypto');

const connectionString = process.env.MONGODB_URI;
const databaseName = process.env.DB_NAME;

console.log("Connecting to MongoDB Atlas...");

async function createUsers() {
    const client = new MongoClient(connectionString);
    
    await client.connect();
    console.log("Connected to MongoDB Atlas");
    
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
        console.log("Removed existing users collection");
    }
    
    const adminPassword = crypto.createHash('sha256').update("admin123").digest('hex');
    const managerPassword = crypto.createHash('sha256').update("manager123").digest('hex');
    
    const users = [
        {
            username: "admin",
            password: adminPassword
        },
        {
            username: "manager",
            password: managerPassword
        }
    ];
    
    const result = await database.collection('users').insertMany(users);
    
    console.log("Users created successfully");
    console.log("-----------------------------------");
    console.log("Username: admin");
    console.log("Password: admin123");
    console.log("-----------------------------------");
    console.log("Username: manager");
    console.log("Password: manager123");
    console.log("-----------------------------------");
    
    await client.close();
    console.log("Disconnected from MongoDB");
}

createUsers();