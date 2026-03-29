require('dotenv').config();

const { MongoClient, ObjectId } = require('mongodb');

const connectionString = process.env.MONGODB_URI;
const databaseName = process.env.DB_NAME;

console.log("Attempting to connect to MongoDB Atlas...");
console.log("Database: " + databaseName);

async function transformDatabase() {
    const client = new MongoClient(connectionString, {
        useNewUrlParser: true,
        useUnifiedTopology: true,
        serverSelectionTimeoutMS: 30000,
        connectTimeoutMS: 30000,
        socketTimeoutMS: 30000
    });
    
    await client.connect();
    console.log("Connected to MongoDB Atlas");
    
    const database = client.db(databaseName);
    
    const collections = await database.listCollections().toArray();
    
    console.log("Existing collections:");
    for (let i = 0; i < collections.length; i = i + 1) {
        console.log("  - " + collections[i].name);
    }
    
    let hasEmployees = false;
    let hasShifts = false;
    let hasAssignments = false;
    
    for (let i = 0; i < collections.length; i = i + 1) {
        if (collections[i].name === 'employees') {
            hasEmployees = true;
        }
        if (collections[i].name === 'shifts') {
            hasShifts = true;
        }
        if (collections[i].name === 'assignments') {
            hasAssignments = true;
        }
    }
    
    if (hasEmployees === false || hasShifts === false) {
        console.log("Creating sample data...");
        
        const employees = [];
        employees.push({ name: "John Doe", phone: "555-0101" });
        employees.push({ name: "Jane Smith", phone: "555-0102" });
        employees.push({ name: "Bob Johnson", phone: "555-0103" });
        
        await database.collection('employees').insertMany(employees);
        console.log("Created employees");
        
        const shifts = [];
        shifts.push({ date: "2025-04-01", startTime: "09:00", endTime: "17:00", employees: [] });
        shifts.push({ date: "2025-04-02", startTime: "10:00", endTime: "18:00", employees: [] });
        shifts.push({ date: "2025-04-03", startTime: "08:00", endTime: "16:00", employees: [] });
        
        await database.collection('shifts').insertMany(shifts);
        console.log("Created shifts");
        
    } else if (hasAssignments === true) {
        console.log("Migrating Assignment 3 data...");
        
        const assignments = await database.collection('assignments').find({}).toArray();
        console.log("Found " + assignments.length + " assignments");
        
        const shiftEmployeeMap = {};
        
        for (let i = 0; i < assignments.length; i = i + 1) {
            const assignment = assignments[i];
            const shiftId = assignment.shiftId;
            const employeeId = assignment.employeeId;
            
            const employee = await database.collection('employees').findOne({ employeeId: employeeId });
            
            if (employee !== null) {
                if (shiftEmployeeMap[shiftId] === undefined) {
                    shiftEmployeeMap[shiftId] = [];
                }
                shiftEmployeeMap[shiftId].push(employee._id);
            }
        }
        
        const shiftIds = Object.keys(shiftEmployeeMap);
        for (let i = 0; i < shiftIds.length; i = i + 1) {
            const shiftId = shiftIds[i];
            const employeeIds = shiftEmployeeMap[shiftId];
            
            await database.collection('shifts').updateOne(
                { shiftId: shiftId },
                { $set: { employees: employeeIds } }
            );
            
            console.log("Updated shift " + shiftId);
        }
        
        await database.collection('employees').updateMany({}, { $unset: { employeeId: "" } });
        await database.collection('shifts').updateMany({}, { $unset: { shiftId: "" } });
        await database.collection('assignments').drop();
        console.log("Migration completed");
        
    } else {
        console.log("Data already in new format");
    }
    
    console.log("Database setup completed");
    
    await client.close();
    console.log("Disconnected from MongoDB");
}

transformDatabase().catch(function(error) {
    console.error("Connection error details:");
    console.error(error.message);
    console.log("\nTroubleshooting tips:");
    console.log("1. Check your internet connection");
    console.log("2. Try using a VPN if available");
    console.log("3. Make sure your IP is whitelisted in MongoDB Atlas");
    console.log("4. Try the alternative connection string from Solution 1");
    process.exit(1);
});