const dns = require('dns');

console.log("=== DNS Configuration Fix ===\n");

// Set custom DNS servers (Google DNS)
console.log("Setting DNS servers to Google DNS (8.8.8.8, 8.8.4.4)...");

// Note: dns.setServers requires an array of IP addresses
dns.setServers(['8.8.8.8', '8.8.4.4']);

// Check current DNS servers
const currentServers = dns.getServers();
console.log("Current DNS servers:");
for (let i = 0; i < currentServers.length; i = i + 1) {
    console.log("  - " + currentServers[i]);
}
console.log("");

// Test DNS resolution with new servers
console.log("Testing DNS resolution for MongoDB Atlas...");
const hostname = 'cluster0.r8jix2o.mongodb.net';

dns.resolve(hostname, (err, addresses) => {
    if (err) {
        console.log("DNS Resolution FAILED:", err.message);
        console.log("\nThis might be due to network restrictions.");
        console.log("Try using a VPN or mobile hotspot.");
    } else {
        console.log("DNS Resolution SUCCESSFUL!");
        console.log("IP Addresses found:");
        for (let i = 0; i < addresses.length; i = i + 1) {
            console.log("  - " + addresses[i]);
        }
        console.log("\nYou can now run your MongoDB connection!");
    }
});

// Test SRV record resolution
dns.resolveSrv('_mongodb._tcp.cluster0.r8jix2o.mongodb.net', (err, records) => {
    if (err) {
        console.log("\nSRV Record Resolution FAILED:", err.message);
        console.log("This is causing the ECONNREFUSED error.");
        console.log("\nAlternative solution: Use the standard connection string");
        console.log("(without mongodb+srv://) as shown below:");
    } else {
        console.log("\nSRV Record Resolution SUCCESSFUL!");
        console.log("Records found:");
        for (let i = 0; i < records.length; i = i + 1) {
            console.log("  - " + records[i].name + ":" + records[i].port);
        }
    }
});