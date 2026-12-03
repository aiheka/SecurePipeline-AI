import React, { useState } from 'react';
import { VulnerabilityRow } from './components/VulnerabilityRow';

const SAMPLE_CODE = `import boto3

# Real production key (High Entropy + src/ path -> High AI Confidence)
s3 = boto3.client("s3", aws_access_key_id="AKIAIOSFODNN7EXAMPLE99X")

# Fake test placeholder (Low Entropy + dummy word -> Low AI Confidence)
TEST_API_KEY = "DUMMY_KEY_123456"

# Unsafe SQL query
def get_user(user_id):
    query = "SELECT * FROM users WHERE id = " + user_id
    return query
`;

export default function App() {
  const [codeText, setCodeText] = useState(SAMPLE_CODE);
  const [filePath, setFilePath] = useState('src/api/payments.py');
  const [findings, setFindings] = useState([]);
  const [scanning, setScanning] = useState(false);

  const handleScan = async () => {
    setScanning(true);
    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code_text: codeText, file_path: filePath }),
      });
      const data = await res.json();
      setFindings(data.findings || []);
    } catch (err) {
      alert('Scan failed. Make sure the backend terminal is running on port 8000.');
    } finally {
      setScanning(false);
    }
  };

  const realCount = findings.filter((f) => (f.ai_confidence_score ?? 0) >= 0.5).length;
  const falsePositiveCount = findings.length - realCount;

  return (
    <div className="min-h-screen bg-[#0A0D0E] text-white">
      {/* Top Header */}
      <header className="bg-[#13191B] border-b border-[#232F33]">
        <div className="max-w-6xl mx-auto px-6 py-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <div className="flex items-center gap-2.5">
              <span className="h-2.5 w-2.5 rounded-full bg-[#14B8A6]" />
              <h1 className="font-[family-name:var(--font-display)] text-2xl sm:text-[26px] font-bold tracking-tight text-white">
                SecurePipeline AI
              </h1>
            </div>
            <p className="text-sm text-[#A1B0B5] mt-1">
              ML-driven vulnerability triage and automated code remediation
            </p>
          </div>

          <span className="inline-flex items-center gap-2 text-xs font-medium text-[#14B8A6] bg-[#0A0D0E] border border-[#232F33] px-3.5 py-1.5 rounded-full self-start sm:self-auto">
            <span className="w-1.5 h-1.5 rounded-full bg-[#14B8A6]" />
            Triage Engine Active
          </span>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-6 py-8 space-y-6">
        {/* Metric Cards */}
        <section aria-label="Scan summary" className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div className="bg-[#13191B] rounded-xl border border-[#232F33] p-5">
            <h2 className="text-xs font-medium uppercase tracking-wider text-[#A1B0B5]">
              Total Findings
            </h2>
            <p className="font-[family-name:var(--font-display)] text-2xl font-bold text-white mt-2 tabular-nums">
              {findings.length}
            </p>
            <p className="text-xs text-[#A1B0B5] mt-1">Detected rule matches</p>
          </div>

          <div className="bg-[#13191B] rounded-xl border border-[#232F33] p-5">
            <h2 className="text-xs font-medium uppercase tracking-wider text-[#A1B0B5]">
              Likely Real Threats
            </h2>
            <p className="font-[family-name:var(--font-display)] text-2xl font-bold text-rose-400 mt-2 tabular-nums">
              {realCount}
            </p>
            <p className="text-xs text-[#A1B0B5] mt-1">Confidence at or above 50.0%</p>
          </div>

          <div className="bg-[#13191B] rounded-xl border border-[#232F33] p-5">
            <h2 className="text-xs font-medium uppercase tracking-wider text-[#A1B0B5]">
              Likely False Positives
            </h2>
            <p className="font-[family-name:var(--font-display)] text-2xl font-bold text-[#14B8A6] mt-2 tabular-nums">
              {falsePositiveCount}
            </p>
            <p className="text-xs text-[#A1B0B5] mt-1">Confidence below 50.0%</p>
          </div>
        </section>

        {/* Source Code Inspector Card */}
        <section aria-label="Code scanner input" className="bg-[#13191B] rounded-xl border border-[#232F33] overflow-hidden">
          <div className="p-4 sm:p-5 border-b border-[#232F33] flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
            <h2 className="font-[family-name:var(--font-display)] text-lg font-bold text-white">
              Source Code Inspector
            </h2>

            <div className="flex flex-col sm:flex-row sm:items-center gap-3 flex-1 lg:max-w-2xl justify-end">
              <div className="flex items-center gap-2.5 flex-1 bg-[#0A0D0E] border border-[#232F33] focus-within:border-[#14B8A6] rounded-lg px-3.5 py-2 transition-colors">
                <label htmlFor="file-path-input" className="text-xs font-medium text-[#A1B0B5] whitespace-nowrap">
                  File Path
                </label>
                <span className="text-[#232F33]">|</span>
                <input
                  id="file-path-input"
                  type="text"
                  value={filePath}
                  onChange={(e) => setFilePath(e.target.value)}
                  className="font-mono text-xs text-white bg-transparent focus:outline-none w-full"
                  placeholder="src/api/payments.py"
                />
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setFilePath('src/api/payments.py')}
                  className={`text-xs font-mono font-medium px-3 py-2 rounded-lg border transition-colors cursor-pointer ${
                    filePath.startsWith('src/')
                      ? 'bg-[#14B8A6]/15 text-[#14B8A6] border-[#14B8A6]/50'
                      : 'bg-[#0A0D0E] text-[#A1B0B5] border-[#232F33] hover:text-white'
                  }`}
                >
                  src/
                </button>
                <button
                  type="button"
                  onClick={() => setFilePath('tests/test_payments.py')}
                  className={`text-xs font-mono font-medium px-3 py-2 rounded-lg border transition-colors cursor-pointer ${
                    filePath.startsWith('tests/')
                      ? 'bg-[#14B8A6]/15 text-[#14B8A6] border-[#14B8A6]/50'
                      : 'bg-[#0A0D0E] text-[#A1B0B5] border-[#232F33] hover:text-white'
                  }`}
                >
                  tests/
                </button>
                <button
                  type="button"
                  onClick={handleScan}
                  disabled={scanning}
                  className="px-4 py-2 rounded-lg text-xs font-semibold text-[#0A0D0E] bg-[#14B8A6] hover:bg-[#2DD4BF] disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
                >
                  {scanning ? 'Scanning...' : 'Run AI Scan'}
                </button>
              </div>
            </div>
          </div>

          <div className="p-4 sm:p-5 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium uppercase tracking-wider text-[#A1B0B5]">
                Target Code Buffer
              </span>
              <span className="font-mono text-xs text-[#A1B0B5] tabular-nums">
                {codeText.split('\n').length} lines
              </span>
            </div>
            <textarea
              rows={10}
              value={codeText}
              onChange={(e) => setCodeText(e.target.value)}
              spellCheck="false"
              className="w-full font-mono text-xs leading-relaxed text-white bg-[#0A0D0E] p-4 rounded-lg border border-[#232F33] focus:border-[#14B8A6] focus:outline-none resize-y transition-colors"
            />
          </div>
        </section>

        {/* Triage Findings Table */}
        <section aria-label="Vulnerability triage results" className="bg-[#13191B] rounded-xl border border-[#232F33] overflow-hidden">
          <div className="px-6 py-4 border-b border-[#232F33] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1">
            <h2 className="font-[family-name:var(--font-display)] text-lg font-bold text-white">
              Triage Findings
            </h2>
            <span className="text-xs text-[#A1B0B5]">
              Ranked by ML confidence score
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-[#0A0D0E]/70 text-xs font-medium uppercase tracking-wider text-[#A1B0B5] border-b border-[#232F33]">
                <tr>
                  <th className="p-4">Rule & Summary</th>
                  <th className="p-4">Location</th>
                  <th className="p-4">Severity</th>
                  <th className="p-4">AI Confidence</th>
                  <th className="p-4 text-right">Remediation</th>
                </tr>
              </thead>
              <tbody>
                {findings.length === 0 ? (
                  <tr>
                    <td colSpan="5" className="p-10 text-center text-sm text-[#A1B0B5]">
                      Select a file path and click <span className="font-semibold text-[#14B8A6]">Run AI Scan</span> to evaluate findings.
                    </td>
                  </tr>
                ) : (
                  findings.map((vuln, idx) => (
                    <VulnerabilityRow key={`${vuln.rule_id}-${idx}`} vuln={vuln} />
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      </main>
    </div>
  );
}