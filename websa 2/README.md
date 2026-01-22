Prerequisites
Before starting, ensure you have:

Node.js (v18+ recommended)
npm (included with Node.js)
A modern web browser


Verify installation:

node -v
npm -v

⚙️ Backend Setup (Security Auditor API)
Navigate to the backend directory

cd websa
cd backend


Install backend dependencies

npm install


This installs all required packages including:
express
axios
helmet
cors
express-rate-limit

Start the backend server

node server.js
If successful, you should see:

Security Auditor API running on port 3001
Health check: http://localhost:3001/api/health
✅ Backend is now running at:

http://localhost:3001

1️⃣ Open a new terminal

(Leave the backend running)

2️⃣ Navigate to the frontend directory:

cd websa

3️⃣ Install frontend dependencies:

npm install

This installs:
React
lucide-react
Tailwind CSS (if configured)
Other required frontend packages

4️⃣ Start the frontend development server

npm start

5️⃣ Open the app in your browser
The terminal will display something like:

Local: http://localhost:3000
Open that URL in your browser to access the application.

🔗 Frontend ↔ Backend Communication
The frontend sends scan requests to:

POST http://localhost:3001/api/scan
The backend responds with:
Security headers analysis
SSL/TLS details
Cookie security flags
Vulnerability indicators
Overall security score & recommendations


⚠️ The backend must be running before starting a scan from the frontend.

⚠️ Disclaimer
This tool performs non-intrusive, passive security checks and is intended for:
Educational use
Portfolio demonstrations
Security awareness
Always ensure you have permission before scanning third-party websites.



Author
Omogbolahan Sambakiu 
LinkedIn: https://linkedin.com/in/omogbolahan-sambakiu
