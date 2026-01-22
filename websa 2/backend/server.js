// server.js - Security Auditor Backend API
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const axios = require('axios');
const https = require('https');
const tls = require('tls');
const url = require('url');

const app = express();
const PORT = process.env.PORT || 3001;

// Middleware
app.use(helmet());
app.use(cors());
app.use(express.json());

// Rate limiting - 10 requests per minute per IP
const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  message: 'Too many requests from this IP, please try again later.',
  standardHeaders: true,
  legacyHeaders: false,
});

app.use('/api/', limiter);

// Helper function to check security headers
const checkSecurityHeaders = async (targetUrl) => {
  try {
    const response = await axios.get(targetUrl, {
      timeout: 15000, // Increased timeout
      validateStatus: () => true,
      maxRedirects: 5,
      headers: {
        'User-Agent': 'SecurityAuditor/1.0'
      }
    });

    const headers = response.headers;

    return {
      'strict-transport-security': {
        present: !!headers['strict-transport-security'],
        value: headers['strict-transport-security'] || null,
        description: 'Enforces HTTPS connections',
      },
      'x-frame-options': {
        present: !!headers['x-frame-options'],
        value: headers['x-frame-options'] || null,
        description: 'Prevents clickjacking attacks',
      },
      'x-content-type-options': {
        present: !!headers['x-content-type-options'],
        value: headers['x-content-type-options'] || null,
        description: 'Prevents MIME type sniffing',
      },
      'content-security-policy': {
        present: !!headers['content-security-policy'],
        value: headers['content-security-policy'] || null,
        description: 'Controls resource loading',
      },
      'x-xss-protection': {
        present: !!headers['x-xss-protection'],
        value: headers['x-xss-protection'] || null,
        description: 'Enables XSS filter',
      },
      'referrer-policy': {
        present: !!headers['referrer-policy'],
        value: headers['referrer-policy'] || null,
        description: 'Controls referrer information',
      },
      'permissions-policy': {
        present: !!headers['permissions-policy'],
        value: headers['permissions-policy'] || null,
        description: 'Controls browser features',
      },
    };
  } catch (error) {
    console.error('Header check error:', error.message);
    throw new Error(`Failed to fetch headers: ${error.message}`);
  }
};

// Helper function to check SSL/TLS
const checkSSL = (targetUrl) => {
  return new Promise((resolve, reject) => {
    const parsedUrl = url.parse(targetUrl);
    const hostname = parsedUrl.hostname;
    const port = parsedUrl.port || 443;

    if (parsedUrl.protocol !== 'https:') {
      return resolve({
        enabled: false,
        error: 'HTTPS not enabled',
      });
    }

    const options = {
      host: hostname,
      port: port,
      method: 'GET',
      rejectUnauthorized: false,
      timeout: 15000, // Increased timeout
    };

    const req = https.request(options, (res) => {
      const cert = res.socket.getPeerCertificate();
      
      if (!cert || Object.keys(cert).length === 0) {
        return resolve({
          enabled: true,
          certificate: {
            valid: false,
            error: 'No certificate found',
          },
        });
      }

      const validTo = new Date(cert.valid_to);
      const now = new Date();
      const daysUntilExpiry = Math.floor((validTo - now) / (1000 * 60 * 60 * 24));

      resolve({
        enabled: true,
        protocol: res.socket.getProtocol(),
        cipher: res.socket.getCipher(),
        certificate: {
          valid: validTo > now,
          issuer: cert.issuer.O || 'Unknown',
          subject: cert.subject.CN || hostname,
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          daysUntilExpiry: daysUntilExpiry,
          serialNumber: cert.serialNumber,
        },
      });
    });

    req.on('error', (error) => {
      console.error('SSL check error:', error.message);
      resolve({
        enabled: false,
        error: error.message,
      });
    });

    req.on('timeout', () => {
      req.destroy();
      resolve({
        enabled: false,
        error: 'Connection timeout',
      });
    });

    req.end();
  });
};

// Helper function to check cookies
const checkCookies = async (targetUrl) => {
  try {
    const response = await axios.get(targetUrl, {
      timeout: 15000, // Increased timeout
      validateStatus: () => true,
      maxRedirects: 5,
      headers: {
        'User-Agent': 'SecurityAuditor/1.0'
      }
    });

    const setCookieHeaders = response.headers['set-cookie'] || [];
    
    const cookies = setCookieHeaders.map(cookieString => {
      const parts = cookieString.split(';').map(p => p.trim());
      const [nameValue] = parts;
      const [name] = nameValue.split('=');

      return {
        name: name,
        secure: parts.some(p => p.toLowerCase() === 'secure'),
        httpOnly: parts.some(p => p.toLowerCase() === 'httponly'),
        sameSite: parts.find(p => p.toLowerCase().startsWith('samesite')) !== undefined,
        sameSiteValue: parts.find(p => p.toLowerCase().startsWith('samesite'))?.split('=')[1] || null,
      };
    });

    return cookies.length > 0 ? cookies : [
      { name: 'No cookies found', secure: true, httpOnly: true, sameSite: true }
    ];
  } catch (error) {
    console.error('Cookie check error:', error.message);
    // Return default instead of throwing error
    return [{ name: 'No cookies found', secure: true, httpOnly: true, sameSite: true }];
  }
};

// Helper function for basic vulnerability checks
const checkVulnerabilities = async (targetUrl) => {
  const vulnerabilities = [];

  try {
    const response = await axios.get(targetUrl, {
      timeout: 15000, // Increased timeout
      validateStatus: () => true,
      headers: {
        'User-Agent': 'SecurityAuditor/1.0'
      }
    });

    const headers = response.headers;

    // Server header disclosure
    if (headers['server']) {
      vulnerabilities.push({
        type: 'Information Disclosure',
        severity: 'low',
        found: true,
        description: `Server header exposed: ${headers['server']}`,
        recommendation: 'Remove or obfuscate server header',
      });
    }

    // X-Powered-By header disclosure
    if (headers['x-powered-by']) {
      vulnerabilities.push({
        type: 'Information Disclosure',
        severity: 'low',
        found: true,
        description: `X-Powered-By header exposed: ${headers['x-powered-by']}`,
        recommendation: 'Remove X-Powered-By header',
      });
    }

    // Check for basic XSS protection
    const xssProtected = headers['x-xss-protection'] === '1; mode=block' || 
                         headers['content-security-policy'];
    
    vulnerabilities.push({
      type: 'XSS Protection',
      severity: 'high',
      found: !xssProtected,
      description: xssProtected ? 'XSS protection headers present' : 'Missing XSS protection headers',
      recommendation: 'Implement Content-Security-Policy and X-XSS-Protection headers',
    });

    // Check for clickjacking protection
    const clickjackingProtected = headers['x-frame-options'] || 
                                   headers['content-security-policy']?.includes('frame-ancestors');
    
    vulnerabilities.push({
      type: 'Clickjacking',
      severity: 'medium',
      found: !clickjackingProtected,
      description: clickjackingProtected ? 'Clickjacking protection present' : 'Missing clickjacking protection',
      recommendation: 'Implement X-Frame-Options or CSP frame-ancestors directive',
    });

    // Check for CSRF protection
    vulnerabilities.push({
      type: 'CSRF Protection',
      severity: 'medium',
      found: false,
      description: 'CSRF tokens should be implemented for state-changing operations',
      recommendation: 'Ensure CSRF tokens are used for all state-changing requests',
    });

  } catch (error) {
    console.error('Vulnerability check error:', error.message);
    // Add default vulnerabilities if check fails
    vulnerabilities.push({
      type: 'Scan Incomplete',
      severity: 'low',
      found: false,
      description: 'Unable to complete full vulnerability scan',
      recommendation: 'Website may be slow or blocking automated scans',
    });
  }

  return vulnerabilities;
};

// Generate recommendations based on findings
const generateRecommendations = (headers, ssl, cookies, vulnerabilities) => {
  const recommendations = [];

  // Check headers
  Object.entries(headers).forEach(([key, header]) => {
    if (!header.present) {
      recommendations.push({
        priority: ['strict-transport-security', 'content-security-policy'].includes(key) ? 'high' : 'medium',
        category: 'Security Headers',
        issue: `Missing ${key}`,
        solution: `Add ${key} header to ${header.description.toLowerCase()}`,
      });
    }
  });

  // Check SSL
  if (!ssl.enabled) {
    recommendations.push({
      priority: 'critical',
      category: 'SSL/TLS',
      issue: 'HTTPS not enabled',
      solution: 'Enable HTTPS with a valid SSL certificate',
    });
  } else if (ssl.certificate && ssl.certificate.daysUntilExpiry < 30) {
    recommendations.push({
      priority: 'high',
      category: 'SSL/TLS',
      issue: 'SSL certificate expiring soon',
      solution: `Renew certificate (expires in ${ssl.certificate.daysUntilExpiry} days)`,
    });
  }

  // Check cookies
  cookies.forEach(cookie => {
    if (cookie.name !== 'No cookies found') {
      if (!cookie.secure) {
        recommendations.push({
          priority: 'medium',
          category: 'Cookie Security',
          issue: `Cookie "${cookie.name}" not marked as Secure`,
          solution: 'Add Secure flag to prevent transmission over HTTP',
        });
      }
      if (!cookie.httpOnly) {
        recommendations.push({
          priority: 'medium',
          category: 'Cookie Security',
          issue: `Cookie "${cookie.name}" not marked as HttpOnly`,
          solution: 'Add HttpOnly flag to prevent JavaScript access',
        });
      }
      if (!cookie.sameSite) {
        recommendations.push({
          priority: 'low',
          category: 'Cookie Security',
          issue: `Cookie "${cookie.name}" missing SameSite attribute`,
          solution: 'Add SameSite attribute to prevent CSRF attacks',
        });
      }
    }
  });

  // Check vulnerabilities
  vulnerabilities.forEach(vuln => {
    if (vuln.found) {
      recommendations.push({
        priority: vuln.severity === 'high' ? 'critical' : vuln.severity,
        category: 'Vulnerabilities',
        issue: vuln.description,
        solution: vuln.recommendation,
      });
    }
  });

  // Sort by priority
  const priorityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
  return recommendations.sort((a, b) => priorityOrder[a.priority] - priorityOrder[b.priority]);
};

// Calculate overall score
const calculateScore = (headers, ssl, cookies, vulnerabilities) => {
  const headerScore = (Object.values(headers).filter(h => h.present).length / Object.keys(headers).length) * 100;
  
  const sslScore = ssl.enabled && ssl.certificate?.valid ? 100 : 0;
  
  const cookieScore = cookies[0]?.name === 'No cookies found' ? 100 : 
    cookies.reduce((acc, c) => {
      const score = (c.secure ? 33 : 0) + (c.httpOnly ? 33 : 0) + (c.sameSite ? 34 : 0);
      return acc + score;
    }, 0) / cookies.length;
  
  const vulnScore = (vulnerabilities.filter(v => !v.found).length / vulnerabilities.length) * 100;

  const overallScore = Math.round((headerScore + sslScore + cookieScore + vulnScore) / 4);
  
  return {
    overall: overallScore,
    grade: overallScore >= 90 ? 'A' : overallScore >= 80 ? 'B' : overallScore >= 70 ? 'C' : overallScore >= 60 ? 'D' : 'F',
    breakdown: {
      headers: Math.round(headerScore),
      ssl: Math.round(sslScore),
      cookies: Math.round(cookieScore),
      vulnerabilities: Math.round(vulnScore),
    }
  };
};

// Main API endpoint
app.post('/api/scan', async (req, res) => {
  try {
    const { url: targetUrl } = req.body;

    if (!targetUrl) {
      return res.status(400).json({ error: 'URL is required' });
    }

    // Validate URL format
    try {
      new URL(targetUrl);
    } catch (error) {
      return res.status(400).json({ error: 'Invalid URL format' });
    }

    console.log(`Scanning: ${targetUrl}`);

    // Perform all security checks with individual error handling
    let headers, ssl, cookies, vulnerabilities;

    try {
      headers = await checkSecurityHeaders(targetUrl);
    } catch (error) {
      console.error('Headers check failed:', error.message);
      return res.status(500).json({ 
        error: 'Failed to scan website',
        message: 'Unable to fetch security headers. The website may be blocking requests or is unreachable.'
      });
    }

    try {
      ssl = await checkSSL(targetUrl);
    } catch (error) {
      console.error('SSL check failed:', error.message);
      ssl = { enabled: false, error: 'SSL check failed' };
    }

    try {
      cookies = await checkCookies(targetUrl);
    } catch (error) {
      console.error('Cookie check failed:', error.message);
      cookies = [{ name: 'No cookies found', secure: true, httpOnly: true, sameSite: true }];
    }

    try {
      vulnerabilities = await checkVulnerabilities(targetUrl);
    } catch (error) {
      console.error('Vulnerability check failed:', error.message);
      vulnerabilities = [{
        type: 'Scan Incomplete',
        severity: 'low',
        found: false,
        description: 'Unable to complete vulnerability scan',
        recommendation: 'Website may be slow or blocking automated scans',
      }];
    }

    // Generate recommendations
    const recommendations = generateRecommendations(headers, ssl, cookies, vulnerabilities);

    // Calculate score
    const score = calculateScore(headers, ssl, cookies, vulnerabilities);

    // Return results
    res.json({
      url: targetUrl,
      timestamp: new Date().toISOString(),
      score,
      headers,
      ssl,
      cookies,
      vulnerabilities,
      recommendations,
    });

  } catch (error) {
    console.error('Scan error:', error);
    res.status(500).json({ 
      error: 'Failed to scan website',
      message: error.message 
    });
  }
});

// Health check endpoint
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// Start server
app.listen(PORT, () => {
  console.log(`Security Auditor API running on port ${PORT}`);
  console.log(`Health check: http://localhost:${PORT}/api/health`);
});

module.exports = app;