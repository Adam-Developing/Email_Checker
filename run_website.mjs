#!/usr/bin/env node
import http from 'http';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { exec } from 'child_process';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

let frontendDir = path.join(__dirname, 'Frontend');
if (!fs.existsSync(frontendDir)) {
    if (fs.existsSync(path.join(__dirname, 'Website', 'index.html'))) {
        frontendDir = __dirname;
    }
}

const MIME_TYPES = {
    '.html': 'text/html; charset=UTF-8',
    '.js': 'text/javascript; charset=UTF-8',
    '.mjs': 'text/javascript; charset=UTF-8',
    '.css': 'text/css; charset=UTF-8',
    '.json': 'application/json; charset=UTF-8',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.gif': 'image/gif',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon',
    '.eml': 'message/rfc822',
};

const server = http.createServer((req, res) => {
    // CORS headers
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');

    let reqPath = decodeURIComponent(req.url.split('?')[0]);
    if (reqPath === '/' || reqPath === '/Website' || reqPath === '/Website/') {
        res.writeHead(302, { 'Location': '/Website/index.html' });
        return res.end();
    }

    const safePath = path.normalize(reqPath).replace(/^(\.\.[/\\])+/, '');
    const filePath = path.join(frontendDir, safePath);

    fs.stat(filePath, (err, stats) => {
        if (err || !stats.isFile()) {
            res.writeHead(404, { 'Content-Type': 'text/plain; charset=UTF-8' });
            return res.end('404 Not Found');
        }

        const ext = path.extname(filePath).toLowerCase();
        const contentType = MIME_TYPES[ext] || 'application/octet-stream';

        res.writeHead(200, { 'Content-Type': contentType });
        const stream = fs.createReadStream(filePath);
        stream.pipe(res);
    });
});

const PORT = 3000;
server.listen(PORT, '127.0.0.1', () => {
    const targetUrl = `http://127.0.0.1:${PORT}/Website/index.html`;
    console.log('='.repeat(64));
    console.log('  Email Security Analyser - Node.js Website Server');
    console.log('='.repeat(64));
    console.log(` Serving directory : ${frontendDir}`);
    console.log(` Local URL         : ${targetUrl}`);
    console.log(` Backend expected  : http://127.0.0.1:8080`);
    console.log('-'.repeat(64));
    console.log(' Opening website in your default browser...');
    console.log(' Press Ctrl+C to stop.');
    console.log('='.repeat(64));

    // Open browser on Windows
    exec(`start "" "${targetUrl}"`);
});
