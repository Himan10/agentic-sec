import { useState } from 'react';

const API_BASE = '/api/v1';

interface ConvertResponse {
  rule_id?: string;
  status: string;
  sigma_yaml?: string;
  error?: string;
  source_format?: string;
  conversion_time_ms?: number;
}

export default function ConversionPage() {
  // Get Sigma for Rule
  const [sigmaRuleId, setSigmaRuleId] = useState('');
  const [sigmaLoading, setSigmaLoading] = useState(false);
  const [sigmaResult, setSigmaResult] = useState<ConvertResponse | null>(null);
  const [sigmaError, setSigmaError] = useState<string | null>(null);
  const [sigmaForceRefresh, setSigmaForceRefresh] = useState(false);

  // Convert by Rule ID
  const [ruleId, setRuleId] = useState('');
  const [convertLoading, setConvertLoading] = useState(false);
  const [convertResult, setConvertResult] = useState<ConvertResponse | null>(null);
  const [convertError, setConvertError] = useState<string | null>(null);

  // Convert Direct (paste rule JSON)
  const [ruleJson, setRuleJson] = useState('');
  const [directLoading, setDirectLoading] = useState(false);
  const [directResult, setDirectResult] = useState<ConvertResponse | null>(null);
  const [directError, setDirectError] = useState<string | null>(null);

  const convertById = async () => {
    if (!ruleId.trim()) {
      setConvertError('Please enter a Rule ID');
      return;
    }

    setConvertLoading(true);
    setConvertError(null);
    setConvertResult(null);

    try {
      const response = await fetch(`${API_BASE}/testing/convert/${ruleId.trim()}`);
      
      if (!response.ok) {
        const data = await response.json();
        throw new Error(data.detail || 'Conversion failed');
      }

      const data = await response.json();
      setConvertResult(data);
    } catch (err) {
      setConvertError(err instanceof Error ? err.message : 'Conversion failed');
    } finally {
      setConvertLoading(false);
    }
  };

  const convertDirect = async () => {
    if (!ruleJson.trim()) {
      setDirectError('Please enter rule JSON');
      return;
    }

    let parsed;
    try {
      parsed = JSON.parse(ruleJson);
    } catch {
      setDirectError('Invalid JSON format');
      return;
    }

    setDirectLoading(true);
    setDirectError(null);
    setDirectResult(null);

    try {
      const response = await fetch(`${API_BASE}/testing/convert-direct`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rule: parsed }),
      });

      if (!response.ok) {
        const data = await response.json();
        throw new Error(data.detail || 'Conversion failed');
      }

      const data = await response.json();
      setDirectResult(data);
    } catch (err) {
      setDirectError(err instanceof Error ? err.message : 'Conversion failed');
    } finally {
      setDirectLoading(false);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  // Get Sigma for Rule by ID
  const getSigmaForRule = async () => {
    if (!sigmaRuleId.trim()) {
      setSigmaError('Please enter a Rule ID');
      return;
    }

    setSigmaLoading(true);
    setSigmaError(null);
    setSigmaResult(null);

    try {
      const url = sigmaForceRefresh 
        ? `${API_BASE}/testing/convert/${sigmaRuleId.trim()}?force_refresh=true`
        : `${API_BASE}/testing/convert/${sigmaRuleId.trim()}`;
      const response = await fetch(url);
      
      if (!response.ok) {
        const data = await response.json();
        throw new Error(data.detail || 'Conversion failed');
      }

      const data = await response.json();
      setSigmaResult(data);
    } catch (err) {
      setSigmaError(err instanceof Error ? err.message : 'Conversion failed');
    } finally {
      setSigmaLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-gray-900">Rule Conversion</h1>
      <p className="text-gray-600">
        Convert detection rules from various formats (KQL, EQL, Lucene) to Sigma YAML format.
      </p>

      {/* Get Sigma for Rule */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <h2 className="text-lg font-semibold text-gray-900 mb-4">
          Get Sigma for Rule
        </h2>
        <p className="text-sm text-gray-600 mb-4">
          Enter a rule ID to retrieve its Sigma YAML representation.
        </p>

        <div className="space-y-4">
          <div className="flex gap-3">
            <input
              type="text"
              value={sigmaRuleId}
              onChange={e => setSigmaRuleId(e.target.value)}
              placeholder="Enter Rule ID (e.g., a1c2589e-0c8c-4ca8-9eb6-f83c4bbdbe8f)"
              className="flex-1 px-3 py-2 border border-gray-300 rounded text-sm font-mono"
            />
            <button
              onClick={getSigmaForRule}
              disabled={sigmaLoading}
              className="px-4 py-2 bg-green-600 text-white text-sm rounded hover:bg-green-700 disabled:opacity-50"
            >
              {sigmaLoading ? 'Loading...' : 'Get Sigma Rule'}
            </button>
          </div>

          <label className="flex items-center gap-2 text-sm text-gray-600">
            <input
              type="checkbox"
              checked={sigmaForceRefresh}
              onChange={e => setSigmaForceRefresh(e.target.checked)}
              className="rounded border-gray-300"
            />
            Force refresh (bypass cache, re-convert using LLM)
          </label>

          {sigmaError && (
            <div className="p-3 bg-red-50 border border-red-200 rounded text-red-700 text-sm">
              {sigmaError}
            </div>
          )}

          {sigmaResult && (
            <div className="space-y-3">
              <div className="flex items-center gap-4 text-sm">
                <span className={`px-2 py-1 rounded ${
                  sigmaResult.status === 'success' || sigmaResult.status === 'passthrough'
                    ? 'bg-green-100 text-green-700'
                    : 'bg-red-100 text-red-700'
                }`}>
                  {sigmaResult.status}
                </span>
                {sigmaResult.source_format && (
                  <span className="text-gray-500">
                    Source: {sigmaResult.source_format}
                  </span>
                )}
                {sigmaResult.conversion_time_ms && (
                  <span className="text-gray-500">
                    {sigmaResult.conversion_time_ms.toFixed(0)}ms
                  </span>
                )}
              </div>

              {sigmaResult.sigma_yaml && (
                <div className="relative">
                  <button
                    onClick={() => copyToClipboard(sigmaResult.sigma_yaml!)}
                    className="absolute top-2 right-2 px-2 py-1 bg-gray-100 text-gray-600 text-xs rounded hover:bg-gray-200"
                  >
                    Copy
                  </button>
                  <pre className="p-4 bg-black text-white text-xs rounded overflow-x-auto max-h-96" style={{backgroundColor: '#000', color: '#fff'}}>
                    {sigmaResult.sigma_yaml}
                  </pre>
                </div>
              )}

              {sigmaResult.error && (
                <div className="p-3 bg-red-50 border border-red-200 rounded text-red-700 text-sm">
                  {sigmaResult.error}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Convert by Rule ID */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <h2 className="text-lg font-semibold text-gray-900 mb-4">
          Convert by Rule ID
        </h2>
        <p className="text-sm text-gray-600 mb-4">
          Enter a rule ID from the catalog to convert it to Sigma format.
        </p>

        <div className="space-y-4">
          <div className="flex gap-3">
            <input
              type="text"
              value={ruleId}
              onChange={e => setRuleId(e.target.value)}
              placeholder="Enter Rule ID (e.g., a1c2589e-0c8c-4ca8-9eb6-f83c4bbdbe8f)"
              className="flex-1 px-3 py-2 border border-gray-300 rounded text-sm font-mono"
            />
            <button
              onClick={convertById}
              disabled={convertLoading}
              className="px-4 py-2 bg-blue-600 text-white text-sm rounded hover:bg-blue-700 disabled:opacity-50"
            >
              {convertLoading ? 'Converting...' : 'Convert'}
            </button>
          </div>

          {convertError && (
            <div className="p-3 bg-red-50 border border-red-200 rounded text-red-700 text-sm">
              {convertError}
            </div>
          )}

          {convertResult && (
            <div className="space-y-3">
              <div className="flex items-center gap-4 text-sm">
                <span className={`px-2 py-1 rounded ${
                  convertResult.status === 'success' || convertResult.status === 'passthrough'
                    ? 'bg-green-100 text-green-700'
                    : 'bg-red-100 text-red-700'
                }`}>
                  {convertResult.status}
                </span>
                {convertResult.source_format && (
                  <span className="text-gray-500">
                    Source: {convertResult.source_format}
                  </span>
                )}
                {convertResult.conversion_time_ms && (
                  <span className="text-gray-500">
                    {convertResult.conversion_time_ms.toFixed(0)}ms
                  </span>
                )}
              </div>

              {convertResult.sigma_yaml && (
                <div className="relative">
                  <button
                    onClick={() => copyToClipboard(convertResult.sigma_yaml!)}
                    className="absolute top-2 right-2 px-2 py-1 bg-gray-100 text-gray-600 text-xs rounded hover:bg-gray-200"
                  >
                    Copy
                  </button>
                  <pre className="p-4 bg-black text-white text-xs rounded overflow-x-auto max-h-96" style={{backgroundColor: '#000', color: '#fff'}}>
                    {convertResult.sigma_yaml}
                  </pre>
                </div>
              )}

              {convertResult.error && (
                <div className="p-3 bg-red-50 border border-red-200 rounded text-red-700 text-sm">
                  {convertResult.error}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Convert Direct */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <h2 className="text-lg font-semibold text-gray-900 mb-4">
          Convert Rule JSON Directly
        </h2>
        <p className="text-sm text-gray-600 mb-4">
          Paste rule JSON to convert it to Sigma format without saving to the database.
        </p>

        <div className="space-y-4">
          <div>
            <textarea
              value={ruleJson}
              onChange={e => setRuleJson(e.target.value)}
              placeholder={`{
  "title": "My Detection Rule",
  "description": "Detects suspicious activity",
  "query": "process.name: powershell.exe AND process.args: *-enc*",
  "query_language": "lucene"
}`}
              className="w-full h-40 px-3 py-2 border border-gray-300 rounded text-sm font-mono"
            />
          </div>

          <button
            onClick={convertDirect}
            disabled={directLoading}
            className="px-4 py-2 bg-blue-600 text-white text-sm rounded hover:bg-blue-700 disabled:opacity-50"
          >
            {directLoading ? 'Converting...' : 'Convert to Sigma'}
          </button>

          {directError && (
            <div className="p-3 bg-red-50 border border-red-200 rounded text-red-700 text-sm">
              {directError}
            </div>
          )}

          {directResult && (
            <div className="space-y-3">
              <div className="flex items-center gap-4 text-sm">
                <span className={`px-2 py-1 rounded ${
                  directResult.status === 'success' || directResult.status === 'passthrough'
                    ? 'bg-green-100 text-green-700'
                    : 'bg-red-100 text-red-700'
                }`}>
                  {directResult.status}
                </span>
                {directResult.conversion_time_ms && (
                  <span className="text-gray-500">
                    {directResult.conversion_time_ms.toFixed(0)}ms
                  </span>
                )}
              </div>

              {directResult.sigma_yaml && (
                <div className="relative">
                  <button
                    onClick={() => copyToClipboard(directResult.sigma_yaml!)}
                    className="absolute top-2 right-2 px-2 py-1 bg-gray-100 text-gray-600 text-xs rounded hover:bg-gray-200"
                  >
                    Copy
                  </button>
                  <pre className="p-4 bg-black text-white text-xs rounded overflow-x-auto max-h-96" style={{backgroundColor: '#000', color: '#fff'}}>
                    {directResult.sigma_yaml}
                  </pre>
                </div>
              )}

              {directResult.error && (
                <div className="p-3 bg-red-50 border border-red-200 rounded text-red-700 text-sm">
                  {directResult.error}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* API Reference */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <h2 className="text-lg font-semibold text-gray-900 mb-4">API Reference</h2>
        <div className="space-y-3 text-sm">
          <div>
            <code className="bg-gray-100 px-2 py-1 rounded">GET /api/v1/testing/convert/{'{rule_id}'}</code>
            <p className="text-gray-600 mt-1">Convert a rule by ID to Sigma format</p>
          </div>
          <div>
            <code className="bg-gray-100 px-2 py-1 rounded">POST /api/v1/testing/convert</code>
            <p className="text-gray-600 mt-1">Convert rule by ID (POST body: {`{"rule_id": "..."}`})</p>
          </div>
          <div>
            <code className="bg-gray-100 px-2 py-1 rounded">POST /api/v1/testing/convert-direct</code>
            <p className="text-gray-600 mt-1">Convert rule JSON directly to Sigma format</p>
          </div>
          <div>
            <code className="bg-gray-100 px-2 py-1 rounded">POST /api/v1/testing/batch-convert</code>
            <p className="text-gray-600 mt-1">Batch convert multiple rules</p>
          </div>
        </div>
      </div>
    </div>
  );
}
