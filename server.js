// server.js - CLOUD READY VERSION
require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const { z } = require('zod');
const xss = require('xss');
const axios = require('axios');
const path = require('path'); // <--- [IMPORTANT] The GPS for Cloud

const app = express();

// Allow the website to run scripts (Cloud requirement)
app.use(helmet({
  contentSecurityPolicy: false,
}));

app.use(express.json({ limit: '10kb' }));
app.use(cors());

// [FIXED] Force the server to find 'public' folder on Linux
app.use(express.static(path.join(__dirname, 'public')));

// [FIXED] Explicitly serve index.html for the homepage
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// --- RATE LIMITING ---
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    standardHeaders: true,
    legacyHeaders: false,
    message: { status: "error", message: "Too many requests. You are blocked." }
});
app.use('/api/', limiter);

// --- INPUT VALIDATION ---
const scanSchema = z.object({
    codeSnippet: z.string().min(1).max(5000)
});

// --- LOGIC ---
async function checkNpmRegistry(pkgName) {
    try {
        const url = `https://registry.npmjs.org/${pkgName}`;
        const response = await axios.get(url);
        const data = response.data;
        const createdDate = new Date(data.time.created);
        const ageInDays = (new Date() - createdDate) / (1000 * 60 * 60 * 24);

        if (ageInDays < 30) {
            return { name: pkgName, status: 'WARNING', details: `Suspicious: Only ${Math.floor(ageInDays)} days old!` };
        }
        return { name: pkgName, status: 'SAFE', details: 'Verified Package' };
    } catch (error) {
        if (error.response && error.response.status === 404) {
            return { name: pkgName, status: 'DANGER', details: 'DOES NOT EXIST. AI Hallucination likely.' };
        }
        return { name: pkgName, status: 'UNKNOWN', details: 'Registry Error' };
    }
}

// --- API ROUTE ---
app.post('/api/scan', async (req, res) => {
    try {
        const validation = scanSchema.safeParse(req.body);
        if (!validation.success) return res.status(400).json({ error: validation.error.errors[0].message });

        const cleanCode = xss(validation.data.codeSnippet);
        const pkgRegex = /npm install ([\w@\/-]+)|import .* from ['"]([\w@\/-]+)['"]|require\(['"]([\w@\/-]+)['"]\)/g;
        let match;
        const packagesToCheck = new Set();

        while ((match = pkgRegex.exec(cleanCode)) !== null) {
            if (match[1]) packagesToCheck.add(match[1]);
            if (match[2]) packagesToCheck.add(match[2]);
            if (match[3]) packagesToCheck.add(match[3]);
        }

        // Secret Scanning Logic
        const secretPatterns = [
            { name: "Generic API Key", regex: /api_key\s*=\s*['"][a-zA-Z0-9]{20,}['"]/i },
            { name: "AWS Access Key", regex: /AKIA[0-9A-Z]{16}/ },
            { name: "Google API Key", regex: /AIza[0-9A-Za-z-_]{35}/ },
            { name: "Private Token", regex: /private_key\s*=\s*['"][^'"]+['"]/i }
        ];
        
        const foundSecrets = [];
        secretPatterns.forEach(check => {
            if (check.regex.test(cleanCode)) {
                foundSecrets.push({ name: "SECRET_LEAK", status: "CRITICAL", details: `Potential ${check.name} detected!` });
            }
        });

        const packageResults = await Promise.all(Array.from(packagesToCheck).map(pkg => checkNpmRegistry(pkg)));
        const allResults = [...foundSecrets, ...packageResults];

        res.json({ success: true, results: allResults });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: "Internal Server Error" });
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🛡️  PasteGuard Live on port ${PORT}`));
