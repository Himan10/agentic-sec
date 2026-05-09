import { useState, useRef } from 'react';

const API_BASE = '/api/v1';

interface IngestionResult {
  total_files: number;
  ingested: number;
  failed: number;
  skipped: number;
  errors: Array<{ file: string; error: string }>;
}

export default function IngestionPage() {
  // File upload state
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<IngestionResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (files) {
      setSelectedFiles(Array.from(files));
      setResult(null);
      setError(null);
    }
  };

  const clearFiles = () => {
    setSelectedFiles([]);
    setResult(null);
    setError(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const uploadFiles = async () => {
    if (selectedFiles.length === 0) {
      setError('Please select at least one file');
      return;
    }

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const formData = new FormData();
      selectedFiles.forEach(file => {
        formData.append('files', file);
      });

      const response = await fetch(`${API_BASE}/ingestion/upload`, {
        method: 'POST',
        body: formData,
      });

      if (!response.ok) {
        const data = await response.json();
        throw new Error(data.detail || 'Upload failed');
      }

      const data = await response.json();
      setResult(data);
      clearFiles();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-gray-900">Rule Ingestion</h1>

      {/* File Upload */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <h2 className="text-lg font-semibold text-gray-900 mb-4">
          Upload Rule Files
        </h2>
        <p className="text-sm text-gray-600 mb-4">
          Upload Sigma (.yml, .yaml), Sentinel (.yaml), or Elastic (.toml) rule files.
          You can select multiple files at once.
        </p>

        <div className="space-y-4">
          {/* File Input */}
          <div>
            <input
              ref={fileInputRef}
              type="file"
              multiple
              accept=".yml,.yaml,.toml"
              onChange={handleFileSelect}
              className="block w-full text-sm text-gray-500
                file:mr-4 file:py-2 file:px-4
                file:rounded file:border-0
                file:text-sm file:font-medium
                file:bg-blue-50 file:text-blue-700
                hover:file:bg-blue-100
                cursor-pointer"
            />
          </div>

          {/* Selected Files List */}
          {selectedFiles.length > 0 && (
            <div className="border border-gray-200 rounded p-3">
              <div className="flex justify-between items-center mb-2">
                <span className="text-sm font-medium text-gray-700">
                  Selected Files ({selectedFiles.length})
                </span>
                <button
                  onClick={clearFiles}
                  className="text-xs text-red-600 hover:text-red-800"
                >
                  Clear All
                </button>
              </div>
              <ul className="text-sm text-gray-600 space-y-1 max-h-40 overflow-y-auto">
                {selectedFiles.map((file, i) => (
                  <li key={i} className="flex justify-between">
                    <span className="font-mono text-xs">{file.name}</span>
                    <span className="text-gray-400 text-xs">
                      {(file.size / 1024).toFixed(1)} KB
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Upload Button */}
          <button
            onClick={uploadFiles}
            disabled={loading || selectedFiles.length === 0}
            className="px-4 py-2 bg-blue-600 text-white text-sm rounded hover:bg-blue-700 disabled:opacity-50"
          >
            {loading ? 'Uploading...' : `Upload ${selectedFiles.length} File${selectedFiles.length !== 1 ? 's' : ''}`}
          </button>

          {/* Error */}
          {error && (
            <div className="p-3 bg-red-50 border border-red-200 rounded text-red-700 text-sm">
              {error}
            </div>
          )}

          {/* Result */}
          {result && (
            <div className="p-4 bg-green-50 border border-green-200 rounded">
              <h3 className="font-medium text-green-800 mb-2">Ingestion Complete</h3>
              <div className="grid grid-cols-4 gap-4 text-sm">
                <div>
                  <span className="text-gray-600">Total:</span>{' '}
                  <span className="font-medium">{result.total_files}</span>
                </div>
                <div>
                  <span className="text-gray-600">Ingested:</span>{' '}
                  <span className="font-medium text-green-600">{result.ingested}</span>
                </div>
                <div>
                  <span className="text-gray-600">Failed:</span>{' '}
                  <span className="font-medium text-red-600">{result.failed}</span>
                </div>
                <div>
                  <span className="text-gray-600">Skipped:</span>{' '}
                  <span className="font-medium text-yellow-600">{result.skipped}</span>
                </div>
              </div>
              {result.errors.length > 0 && (
                <div className="mt-3">
                  <span className="text-sm text-gray-600">Errors:</span>
                  <ul className="mt-1 text-xs text-red-600 list-disc list-inside">
                    {result.errors.slice(0, 5).map((err, i) => (
                      <li key={i}>{err.file}: {err.error}</li>
                    ))}
                    {result.errors.length > 5 && (
                      <li>...and {result.errors.length - 5} more</li>
                    )}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Supported Formats */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <h2 className="text-lg font-semibold text-gray-900 mb-4">Supported Formats</h2>
        <div className="grid grid-cols-3 gap-4 text-sm">
          <div className="p-3 bg-gray-50 rounded">
            <span className="font-medium">Sigma</span>
            <p className="text-gray-600 text-xs mt-1">.yml, .yaml files with logsource & detection</p>
          </div>
          <div className="p-3 bg-gray-50 rounded">
            <span className="font-medium">Sentinel</span>
            <p className="text-gray-600 text-xs mt-1">.yaml files with KQL queries</p>
          </div>
          <div className="p-3 bg-gray-50 rounded">
            <span className="font-medium">Elastic</span>
            <p className="text-gray-600 text-xs mt-1">.toml files with EQL/ES|QL queries</p>
          </div>
        </div>
      </div>

      {/* API Reference */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <h2 className="text-lg font-semibold text-gray-900 mb-4">API Reference</h2>
        <div className="space-y-3 text-sm">
          <div>
            <code className="bg-gray-100 px-2 py-1 rounded">POST /api/v1/ingestion/upload</code>
            <p className="text-gray-600 mt-1">Upload and ingest rule files (multipart/form-data)</p>
          </div>
          <div>
            <code className="bg-gray-100 px-2 py-1 rounded">POST /api/v1/ingestion</code>
            <p className="text-gray-600 mt-1">Ingest rules from a server directory path</p>
          </div>
          <div>
            <code className="bg-gray-100 px-2 py-1 rounded">POST /api/v1/ingestion/files</code>
            <p className="text-gray-600 mt-1">Ingest specific files by server path</p>
          </div>
        </div>
      </div>
    </div>
  );
}
