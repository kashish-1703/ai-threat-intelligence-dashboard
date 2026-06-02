import { useState } from "react";
import "./App.css";

function App() {
  const [text, setText] = useState("");
  const [url, setUrl] = useState("");
  const [result, setResult] = useState("");
  const [stats, setStats] = useState(null);
  const [history, setHistory] = useState([]);

  async function analyzeThreat() {
    const response = await fetch("http://127.0.0.1:5000/analyze", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ text, url }),
    });

    const data = await response.json();
    setResult(data);
    fetchStats();
    fetchHistory();
  }

  async function fetchStats() {
    const response = await fetch("http://127.0.0.1:5000/stats");
    const data = await response.json();
    setStats(data);
  }

  async function fetchHistory() {
    const response = await fetch("http://127.0.0.1:5000/history");
    const data = await response.json();
    setHistory(data);
  }

  return (
    <div className="container">
      <h1>AI Threat Intelligence Dashboard</h1>
      <p>Analyze suspicious messages and URLs for phishing risk.</p>

      <textarea
        placeholder="Paste suspicious email or message..."
        value={text}
        onChange={(e) => setText(e.target.value)}
      />

      <input
        type="text"
        placeholder="Enter suspicious URL..."
        value={url}
        onChange={(e) => setUrl(e.target.value)}
      />

      <button onClick={analyzeThreat}>Analyze Threat</button>

      {result && (
        <div className="result-card">
          <h2
            className={
              result.risk_level === "High Risk"
              ? "high-risk"
              : result.risk_level === "Medium Risk"
              ? "medium-risk"
              : "low-risk"
            }
          >
            {result.risk_level}
          </h2>
          <p>Risk Score: {result.risk_score}</p>

          <h3>ML Prediction</h3>
          <p>{result.ml_prediction}</p>

          <h3>ML Confidence</h3>
          <p>{result.ml_confidence}%</p>

          <h3>Flagged Keywords</h3>
          <ul>
            {result.flagged_keywords.map((word, index) => (
              <li key={index}>{word}</li>
            ))}
          </ul>

          <h3>URL Warnings</h3>
          <ul>
            {result.url_warnings.map((warning, index) => (
              <li key={index}>{warning}</li>
            ))}
          </ul>
        </div>
      )}

      {stats && (
        <div className="stats-card">
          <h2>Dashboard Stats</h2>
          <p>Total Scans: {stats.total_scans}</p>
          <p>High Risk: {stats.high_risk_scans}</p>
          <p>Medium Risk: {stats.medium_risk_scans}</p>
          <p>Low Risk: {stats.low_risk_scans}</p>
          <p>Average Risk Score: {stats.average_risk_score}</p>
        </div>
      )}

      {history.length > 0 && (
        <div className="history-card">
          <h2>Scan History</h2>

          {history.map((scan) => (
            <div key={scan.id} className="history-item">
              <p><strong>Scan #{scan.id}</strong></p>
              <p>Risk Level: {scan.risk_level}</p>
              <p>ML Prediction: {scan.ml_prediction}</p>
              <p>Risk Score: {scan.risk_score}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default App;