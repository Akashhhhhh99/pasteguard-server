// server.js - OWASP Hardened Backend (FINAL PRODUCTION VERSION)
require('dotenv').config(); // Load secrets first
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const { z } = require('zod'); // Strict Validation
const xss = require('xss');   // Sanitization
const axios = require('axios');

const app = express();

// --- DEFENSE LAYER 1: HEADERS & SIZE ---
// Helmet hides that you are using Express (prevents targeting)
app.use(helmet());

// Limit body size to 10kb. If a hacker sends 1GB to crash RAM, we block it.
app.use(express.json({ limit: '10kb' }));

// Allow frontend access
app.use(cors());

// [CRITICAL] Serve the frontend files (index.html)
app.use(express.static('public'));

// --- DEFENSE LAYER 2: RATE LIMITING (DDoS Protection) ---
// If one IP hits us > 100 times in 15 mins, ban them for 15 mins.
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    standardHeaders: true,
    legacyHeaders: false,
    message: { status: "error", message: "Too many requests. You are blocked." }
});
app.use('/api/', limiter);

// --- DEFENSE LAYER 3: STRICT INPUT VALIDATION (Zod) ---
// We define EXACTLY what we accept. Anything else is rejected.
const scanSchema = z.object({
    codeSnippet: z.string()
        .min(1, "Code cannot be empty")
        .max(5000, "Code is too long (Max 5000 chars)")
});

// --- THE LOGIC: "The Brain" ---
async function checkNpmRegistry(pkgName) {
    try {
        // We check the real NPM registry
        const url = `https://registry.npmjs.org/${pkgName}`;
        const response = await axios.get(url);
        const data = response.data;

        // Logic: Is it too new? (Malware is often < 30 days old)
        const createdDate = new Date(data.time.created);
        const ageInDays = (new Date() - createdDate) / (1000 * 60 * 60 * 24);

        if (ageInDays < 30) {
            return {
                name: pkgName,
                status: 'WARNING',
                details: `Suspicious: Only ${Math.floor(ageInDays)} days old!`
            };
        }
        return { name: pkgName, status: 'SAFE', details: 'Verified Package' };

    } catch (error) {
        if (error.response && error.response.status === 404) {
            return {
                name: pkgName,
                status: 'DANGER',
                details: 'DOES NOT EXIST. AI Hallucination likely.'
            };
        }
        return { name: pkgName, status: 'UNKNOWN', details: 'Registry Error' };
    }
}

// --- THE API ROUTE ---
app.post('/api/scan', async (req, res) => {
    try {
        // 1. Validate Input (Zod)
        const validation = scanSchema.safeParse(req.body);
        if (!validation.success) {
            return res.status(400).json({ error: validation.error.errors[0].message });
        }

        // 2. Sanitize Input (XSS) - Strip malicious scripts
        const rawCode = validation.data.codeSnippet;
        const cleanCode = xss(rawCode);

        // 3. Extract Packages (Regex)
        // Captures: npm install x, import x, require('x')
        // Supports scoped packages like @types/node
        const pkgRegex = /npm install ([\w@\/-]+)|import .* from ['"]([\w@\/-]+)['"]|require\(['"]([\w@\/-]+)['"]\)/g;
        let match;
        const packagesToCheck = new Set();

        while ((match = pkgRegex.exec(rawCode)) !== null) {
            // match[1] = npm install, match[2] = import, match[3] = require
            if (match[1]) packagesToCheck.add(match[1]);
            if (match[2]) packagesToCheck.add(match[2]);
            if (match[3]) packagesToCheck.add(match[3]);
        }

        // 4. Secret Scanning (Security Leak Check)
        const secretPatterns = [
            { name: "Generic API Key", regex: /api_key\s*=\s*['"][a-zA-Z0-9]{20,}['"]/i },
            { name: "AWS Access Key", regex: /AKIA[0-9A-Z]{16}/ },
            { name: "Google API Key", regex: /AIza[0-9A-Za-z-_]{35}/ },
            { name: "Private Token", regex: /private_key\s*=\s*['"][^'"]+['"]/i }
        ];

        const foundSecrets = [];
        secretPatterns.forEach(check => {
            if (check.regex.test(rawCode)) {
                foundSecrets.push({
                    name: "SECRET_LEAK",
                    status: "CRITICAL",
                    details: `Potential ${check.name} detected! Do not commit this.`
                });
            }
        });

        // 5. Check NPM Packages
        const packageResults = await Promise.all(
            Array.from(packagesToCheck).map(pkg => checkNpmRegistry(pkg))
        );

        // Combine results
        const allResults = [...foundSecrets, ...packageResults];

        // 6. Send Response
        res.json({
            success: true,
            scanned_count: packagesToCheck.size,
            leaks_found: foundSecrets.length,
            results: allResults
        });

    } catch (error) {
        console.error("Server Error:", error);
        res.status(500).json({ error: "Internal Server Error" });
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🛡️  PasteGuard Server running on port ${PORT}`));