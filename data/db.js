const { MongoClient, ObjectId } = require('mongodb');

class ScheduleDB {
    constructor(uri, dbName) {
        this.uri = uri;
        this.dbName = dbName;
        this.client = null;
        this.db = null;
    }
    
    async connect() {
        this.client = new MongoClient(this.uri);
        await this.client.connect();
        this.db = this.client.db(this.dbName);
        console.log("Connected to MongoDB");
    }
    
    async disconnect() {
        if (this.client) {
            await this.client.close();
            console.log("Disconnected from MongoDB");
        }
    }
    


    async getAllEmployees() {
        return await this.db.collection('employees').find({}).toArray();
    }
    
    async getEmployeeById(id) {
        return await this.db.collection('employees').findOne({ _id: new ObjectId(id) });
    }
    
    async createEmployee(employeeData) {
        const result = await this.db.collection('employees').insertOne(employeeData);
        return result.insertedId;
    }
    
    async updateEmployee(id, employeeData) {
        const result = await this.db.collection('employees').updateOne(
            { _id: new ObjectId(id) },
            { $set: employeeData }
        );
        return result.modifiedCount > 0;
    }
    
    async deleteEmployee(id) {
        const result = await this.db.collection('employees').deleteOne({ _id: new ObjectId(id) });
        return result.deletedCount > 0;
    }
    


    async getAllShifts() {
        return await this.db.collection('shifts').find({}).toArray();
    }
    
    async getShiftById(id) {
        return await this.db.collection('shifts').findOne({ _id: new ObjectId(id) });
    }
    
    async createShift(shiftData) {
        shiftData.employees = [];
        const result = await this.db.collection('shifts').insertOne(shiftData);
        return result.insertedId;
    }
    
    async updateShift(id, shiftData) {
        const result = await this.db.collection('shifts').updateOne(
            { _id: new ObjectId(id) },
            { $set: shiftData }
        );
        return result.modifiedCount > 0;
    }
    
    async deleteShift(id) {
        const result = await this.db.collection('shifts').deleteOne({ _id: new ObjectId(id) });
        return result.deletedCount > 0;
    }
    


    async getEmployeesForShift(shiftId) {
        const shift = await this.db.collection('shifts').findOne({ _id: new ObjectId(shiftId) });
        if (!shift || !shift.employees) return [];
        
        const employees = await this.db.collection('employees')
            .find({ _id: { $in: shift.employees } })
            .toArray();
        return employees;
    }
    
    async assignEmployeeToShift(shiftId, employeeId) {
        const result = await this.db.collection('shifts').updateOne(
            { _id: new ObjectId(shiftId) },
            { $addToSet: { employees: new ObjectId(employeeId) } }
        );
        return result.modifiedCount > 0;
    }
    
    async removeEmployeeFromShift(shiftId, employeeId) {
        const result = await this.db.collection('shifts').updateOne(
            { _id: new ObjectId(shiftId) },
            { $pull: { employees: new ObjectId(employeeId) } }
        );
        return result.modifiedCount > 0;
    }
    
    async getShiftsForEmployee(employeeId) {
        const shifts = await this.db.collection('shifts')
            .find({ employees: new ObjectId(employeeId) })
            .toArray();
        return shifts;
    }
    


    async getUserByUsername(username) {
        return await this.db.collection('users').findOne({ username: username });
    }
    
    async createUser(username, hashedPassword) {
        const result = await this.db.collection('users').insertOne({
            username: username,
            password: hashedPassword
        });
        return result.insertedId;
    }
    

    // Security 
    async addSecurityLog(logEntry) {
        const result = await this.db.collection('security_log').insertOne(logEntry);
        return result.insertedId;
    }
}

module.exports = ScheduleDB;