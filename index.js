require('dotenv').config();
const http = require('http');
const httpProxy = require('http-proxy');
const axios = require('axios');

const proxy = httpProxy.createProxyServer({});
const PORT = process.env.PORT || 8080;
const ADMIN_KEY = process.env.ADMIN_KEY || "change-me-for-safety";

/**
 * MALWARE FILTER
 * Checks if the requested domain is on a known malicious list.
 */
const maliciousDomains = ['evil.com', 'phishingsite.net']; // Example list
const isSafe = (url) => {
    return !maliciousDomains.some(domain => url.includes(domain));
};

const server = http.createServer((req, res) => {
    // 1. SECURITY: Block malicious sites
    if (!isSafe(req.url)) {
        res.writeHead(403);
        return res.end('Access Denied: Malware signature detected.');
    }

    // 2. AUTHENTICATION: Check for the owner's key
    if (req.headers['x-proxy-token'] !== ADMIN_KEY) {
        res.writeHead(401);
        return res.end('Unauthorized: Invalid proxy token.');
    }

    proxy.web(req, res, { target: req.url, changeOrigin: true });
});

/**
 * 3. ANONYMITY & LOCATION SPOOFING
 * Intercepts the request to inject "Null Island" (Ocean) headers.
 */
proxy.on('proxyReq', (proxyReq) => {
    proxyReq.removeHeader('X-Forwarded-For');
    proxyReq.removeHeader('X-Real-IP');
    
    // Set Ocean Coordinates
    proxyReq.setHeader('X-Location', '0.0, 0.0'); 
    proxyReq.setHeader('X-Forwarded-For', '0.0.0.0');
    
    // Generic User-Agent to prevent fingerprinting
    proxyReq.setHeader('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/91.0.4472.124 Safari/537.36');
});

server.listen(PORT, () => {
    console.log(`Oceanic Proxy is live on port ${PORT}`);
});
