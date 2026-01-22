import { useState } from 'react';
import { Shield, Lock, AlertTriangle, CheckCircle, XCircle, Globe, Search, FileText, Server, Eye } from 'lucide-react';

function App() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState(null);
  const [error, setError] = useState(null);

  const handleScan = async () => {
    if (!url) return;

    setLoading(true);
    setError(null);
    setResults(null);

    {/* OMOGBOLAHAN WEB SCANNER */}

    try {
      const response = await fetch('http://localhost:3001/api/scan', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ url }),
      });

      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.error || 'Scan failed');
      }

      const data = await response.json();
      
      // Transform backend data to match frontend structure
      const transformedResults = {
        url: data.url,
        timestamp: data.timestamp,
        overallScore: data.score.overall,
        grade: data.score.grade,
        securityHeaders: Object.entries(data.headers).map(([key, header]) => ({
          name: key,
          present: header.present,
          description: header.description,
          value: header.value
        })),
        sslInfo: {
          enabled: data.ssl.enabled,
          version: data.ssl.protocol || 'TLS 1.3',
          certificate: {
            valid: data.ssl.certificate?.valid || false,
            issuer: data.ssl.certificate?.issuer || 'Unknown',
            expiryDays: data.ssl.certificate?.daysUntilExpiry || 0,
          },
          grade: data.score.grade,
        },
        cookies: data.cookies.length > 0 && data.cookies[0].name !== 'No cookies found' 
          ? data.cookies 
          : [{ name: 'No cookies detected', secure: true, httpOnly: true, sameSite: true }],
        vulnerabilities: data.vulnerabilities.map(v => ({
          type: v.type,
          severity: v.severity,
          found: v.found,
          description: v.description,
        })),
        recommendations: data.recommendations,
      };

      setResults(transformedResults);
    } catch (err) {
      setError(err.message);
      console.error('Scan failed:', err);
    } finally {
      setLoading(false);
    }
  };

  const getScoreColor = (score) => {
    if (score >= 90) return 'text-green-400';
    if (score >= 80) return 'text-blue-400';
    if (score >= 70) return 'text-yellow-400';
    if (score >= 60) return 'text-orange-400';
    return 'text-red-400';
  };

  const getGradeColor = (grade) => {
    if (grade === 'A') return 'bg-green-500';
    if (grade === 'B') return 'bg-blue-500';
    if (grade === 'C') return 'bg-yellow-500';
    if (grade === 'D') return 'bg-orange-500';
    return 'bg-red-500';
  };

  const getPriorityColor = (priority) => {
    if (priority === 'critical') return 'bg-red-500/20 text-red-400 border-red-500/30';
    if (priority === 'high') return 'bg-orange-500/20 text-orange-400 border-orange-500/30';
    if (priority === 'medium') return 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30';
    return 'bg-blue-500/20 text-blue-400 border-blue-500/30';
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-gray-900 via-purple-950 to-gray-900 text-white p-6">
      <div className="max-w-7xl mx-auto">
        {/* Header */}
        <div className="text-center mb-12">
          <div className="flex items-center justify-center gap-3 mb-4">
            <Shield className="w-12 h-12 text-purple-400" />
            <h1 className="text-5xl font-bold bg-gradient-to-r from-purple-400 to-pink-400 bg-clip-text text-transparent">
              Samba Web Assessment
            </h1>
          </div>
          <p className="text-gray-400 text-lg">
            Comprehensive website security analysis and vulnerability assessment
          </p>
        </div>

        {/* Scan Input */}
        <div className="mb-12">
          <div className="bg-white/5 backdrop-blur-sm rounded-2xl p-8 border border-purple-500/20">
            <div className="flex gap-4">
              <div className="flex-1 relative">
                <Globe className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-gray-400" />
                <input
                  type="url"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handleScan()}
                  placeholder="https://example.com"
                  className="w-full pl-12 pr-4 py-4 bg-white/5 border border-purple-500/30 rounded-xl text-white placeholder-gray-500 focus:outline-none focus:border-purple-500"
                />
              </div>
              <button
                onClick={handleScan}
                disabled={loading}
                className="px-8 py-4 bg-purple-600 hover:bg-purple-700 disabled:bg-purple-800 disabled:cursor-not-allowed rounded-xl font-semibold transition flex items-center gap-2"
              >
                {loading ? (
                  <>
                    <div className="w-5 h-5 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                    Scanning...
                  </>
                ) : (
                  <>
                    <Search className="w-5 h-5" />
                    Scan Website
                  </>
                )}
              </button>
            </div>
          </div>
        </div>

        {/* Error Message */}
        {error && (
          <div className="mb-8 bg-red-500/20 border border-red-500/30 rounded-2xl p-6">
            <div className="flex items-center gap-3">
              <AlertTriangle className="w-6 h-6 text-red-400" />
              <div>
                <p className="font-semibold text-red-400">Scan Error</p>
                <p className="text-red-300 text-sm">{error}</p>
              </div>
            </div>
          </div>
        )}

        {/* Results */}
        {results && (
          <div className="space-y-6">
            {/* Overall Score */}
            <div className="bg-white/5 backdrop-blur-sm rounded-2xl p-8 border border-purple-500/20">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-2xl font-bold mb-2">Overall Security Score</h2>
                  <p className="text-gray-400">{results.url}</p>
                  <p className="text-sm text-gray-500 mt-1">
                    Scanned on {new Date(results.timestamp).toLocaleString()}
                  </p>
                </div>
                <div className="text-center">
                  <div className={`text-6xl font-bold ${getScoreColor(results.overallScore)} mb-2`}>
                    {results.overallScore}
                  </div>
                  <div className={`${getGradeColor(results.grade)} px-6 py-2 rounded-lg text-2xl font-bold`}>
                    Grade {results.grade}
                  </div>
                </div>
              </div>
            </div>

            {/* Security Headers */}
            <div className="bg-white/5 backdrop-blur-sm rounded-2xl p-8 border border-purple-500/20">
              <div className="flex items-center gap-3 mb-6">
                <Server className="w-6 h-6 text-purple-400" />
                <h3 className="text-2xl font-bold">Security Headers</h3>
              </div>
              <div className="space-y-3">
                {results.securityHeaders.map((header, idx) => (
                  <div key={idx} className="flex items-center justify-between p-4 bg-white/5 rounded-lg">
                    <div className="flex items-center gap-3">
                      {header.present ? (
                        <CheckCircle className="w-5 h-5 text-green-400" />
                      ) : (
                        <XCircle className="w-5 h-5 text-red-400" />
                      )}
                      <div>
                        <p className="font-semibold">{header.name}</p>
                        <p className="text-sm text-gray-400">{header.description}</p>
                        {header.value && (
                          <p className="text-xs text-gray-500 mt-1 font-mono break-all">{header.value}</p>
                        )}
                      </div>
                    </div>
                    <span className={`px-3 py-1 rounded-full text-sm ${
                      header.present ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'
                    }`}>
                      {header.present ? 'Present' : 'Missing'}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            {/* SSL/TLS */}
            <div className="bg-white/5 backdrop-blur-sm rounded-2xl p-8 border border-purple-500/20">
              <div className="flex items-center gap-3 mb-6">
                <Lock className="w-6 h-6 text-purple-400" />
                <h3 className="text-2xl font-bold">SSL/TLS Security</h3>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="p-4 bg-white/5 rounded-lg">
                  <p className="text-gray-400 mb-1">HTTPS Enabled</p>
                  <p className={`text-2xl font-bold ${results.sslInfo.enabled ? 'text-green-400' : 'text-red-400'}`}>
                    {results.sslInfo.enabled ? 'Yes' : 'No'}
                  </p>
                </div>
                <div className="p-4 bg-white/5 rounded-lg">
                  <p className="text-gray-400 mb-1">TLS Version</p>
                  <p className="text-2xl font-bold">{results.sslInfo.version}</p>
                </div>
                <div className="p-4 bg-white/5 rounded-lg">
                  <p className="text-gray-400 mb-1">Certificate Valid</p>
                  <p className={`text-2xl font-bold ${results.sslInfo.certificate.valid ? 'text-green-400' : 'text-red-400'}`}>
                    {results.sslInfo.certificate.valid ? 'Yes' : 'No'}
                  </p>
                </div>
                <div className="p-4 bg-white/5 rounded-lg">
                  <p className="text-gray-400 mb-1">Days Until Expiry</p>
                  <p className={`text-2xl font-bold ${results.sslInfo.certificate.expiryDays < 30 ? 'text-orange-400' : 'text-green-400'}`}>
                    {results.sslInfo.certificate.expiryDays}
                  </p>
                </div>
              </div>
            </div>



            {/* Cookie Security */}
            <div className="bg-white/5 backdrop-blur-sm rounded-2xl p-8 border border-purple-500/20">
              <div className="flex items-center gap-3 mb-6">
                <Eye className="w-6 h-6 text-purple-400" />
                <h3 className="text-2xl font-bold">Cookie Security</h3>
              </div>
              <div className="space-y-3">
                {results.cookies.map((cookie, idx) => (
                  <div key={idx} className="p-4 bg-white/5 rounded-lg">
                    <p className="font-semibold mb-3">{cookie.name}</p>
                    <div className="flex gap-2">
                      <span className={`px-3 py-1 rounded-full text-sm ${
                        cookie.secure ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'
                      }`}>
                        {cookie.secure ? '✓' : '✗'} Secure
                      </span>
                      <span className={`px-3 py-1 rounded-full text-sm ${
                        cookie.httpOnly ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'
                      }`}>
                        {cookie.httpOnly ? '✓' : '✗'} HttpOnly
                      </span>
                      <span className={`px-3 py-1 rounded-full text-sm ${
                        cookie.sameSite ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'
                      }`}>
                        {cookie.sameSite ? '✓' : '✗'} SameSite
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Vulnerabilities */}
            <div className="bg-white/5 backdrop-blur-sm rounded-2xl p-8 border border-purple-500/20">
              <div className="flex items-center gap-3 mb-6">
                <AlertTriangle className="w-6 h-6 text-purple-400" />
                <h3 className="text-2xl font-bold">Vulnerability Scan</h3>
              </div>
              <div className="space-y-3">
                {results.vulnerabilities.map((vuln, idx) => (
                  <div key={idx} className="flex items-center justify-between p-4 bg-white/5 rounded-lg">
                    <div className="flex items-center gap-3">
                      {!vuln.found ? (
                        <CheckCircle className="w-5 h-5 text-green-400" />
                      ) : (
                        <AlertTriangle className="w-5 h-5 text-red-400" />
                      )}
                      <div>
                        <p className="font-semibold">{vuln.type}</p>
                        <p className="text-sm text-gray-400">{vuln.description}</p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className={`px-3 py-1 rounded-full text-xs uppercase ${
                        vuln.severity === 'high' ? 'bg-red-500/20 text-red-400' :
                        vuln.severity === 'medium' ? 'bg-yellow-500/20 text-yellow-400' :
                        'bg-blue-500/20 text-blue-400'
                      }`}>
                        {vuln.severity}
                      </span>
                      <span className={`px-3 py-1 rounded-full text-sm ${
                        !vuln.found ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'
                      }`}>
                        {!vuln.found ? 'Secure' : 'Vulnerable'}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Recommendations */}
            {results.recommendations.length > 0 && (
              <div className="bg-white/5 backdrop-blur-sm rounded-2xl p-8 border border-purple-500/20">
                <div className="flex items-center gap-3 mb-6">
                  <FileText className="w-6 h-6 text-purple-400" />
                  <h3 className="text-2xl font-bold">Security Recommendations</h3>
                </div>
                <div className="space-y-3">
                  {results.recommendations.map((rec, idx) => (
                    <div key={idx} className={`p-4 rounded-lg border ${getPriorityColor(rec.priority)}`}>
                      <div className="flex items-start justify-between mb-2">
                        <p className="font-semibold">{rec.issue}</p>
                        <span className="px-3 py-1 rounded-full text-xs uppercase font-semibold">
                          {rec.priority}
                        </span>
                      </div>
                      <p className="text-sm text-gray-400 mb-1">Category: {rec.category}</p>
                      <p className="text-sm text-gray-300">{rec.solution}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {/* Footer Info */}
        {!results && !error && (
          <div className="text-center text-gray-500 mt-12">
            <p className="mb-4">Enter a website URL to begin security audit</p>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 max-w-4xl mx-auto">
              <div className="p-4 bg-white/5 rounded-lg">
                <Server className="w-8 h-8 mx-auto mb-2 text-purple-400" />
                <p className="text-sm">Security Headers</p>
              </div>
              <div className="p-4 bg-white/5 rounded-lg">
                <Lock className="w-8 h-8 mx-auto mb-2 text-purple-400" />
                <p className="text-sm">SSL/TLS Analysis</p>
              </div>
              <div className="p-4 bg-white/5 rounded-lg">
                <Eye className="w-8 h-8 mx-auto mb-2 text-purple-400" />
                <p className="text-sm">Cookie Security</p>
              </div>
              <div className="p-4 bg-white/5 rounded-lg">
                <AlertTriangle className="w-8 h-8 mx-auto mb-2 text-purple-400" />
                <p className="text-sm">Vulnerability Scan</p>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default App;

