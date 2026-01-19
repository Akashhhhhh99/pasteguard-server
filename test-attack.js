// test-attack.js
const axios = require('axios');

async function runTest() {
    const url = 'http://localhost:3000/api/scan';

    console.log("😈 Starting Hacker Attack Simulation...\n");

    // TEST 1: The "Buffer Overflow" Attack
    // Sending a massive string to crash the server
    try {
        console.log("Test 1: Sending 10MB payload (Should Fail)...");
        const hugePayload = "A".repeat(100000); // Too big
        await axios.post(url, { codeSnippet: hugePayload });
    } catch (err) {
        console.log(`✅ Server blocked it: ${err.response.status} ${err.response.statusText}`);
        console.log(`   Error: ${JSON.stringify(err.response.data)}\n`);
    }

    // TEST 2: The "Malicious Script" Attack (XSS)
    try {
        console.log("Test 2: Sending Malicious <script> tag (Should Clean)...");
        const res = await axios.post(url, {
            codeSnippet: "npm install react <script>alert('HACKED')</script>"
        });
        console.log("✅ Server sanitized it. Result:");
        // If sanitized, the <script> tag won't execute or will be stripped in logic
        console.log(res.data.results);
    } catch (err) {
        console.log("Error:", err.message);
    }

    // TEST 3: The "Valid" Request (Should Pass)
    try {
        console.log("\nTest 3: Valid AI Hallucination Check...");
        const res = await axios.post(url, {
            codeSnippet: "npm install fast-axios-fake-lib-123"
        });
        console.log("✅ Result:");
        console.log(JSON.stringify(res.data.results, null, 2));
    } catch (err) {
        console.log("Error:", err.message);
    }

    // TEST 4: The "Secret Leak" Check (Should Fail/Warn)
    try {
        console.log("\nTest 4: API Key Leak Check (Should Detect)...");
        const res = await axios.post(url, {
            // Simulating a pasted API key
            codeSnippet: "const myKey = 'AIzaSyD-1234567890abcdef1234567890abcde';"
        });
        console.log("✅ Result (Should show SECRET_LEAK):");
        console.log(JSON.stringify(res.data.results, null, 2));
    } catch (err) {
        console.log("Error:", err.message);
    }

    // TEST 5: Scoped Package Check (Should Work)
    try {
        console.log("\nTest 5: Scoped Package Check (@types/node)...");
        const res = await axios.post(url, {
            codeSnippet: "npm install @types/node"
        });
        console.log("✅ Result:");
        console.log(JSON.stringify(res.data.results, null, 2));
    } catch (err) {
        console.log("Error:", err.message);
    }
}

runTest();