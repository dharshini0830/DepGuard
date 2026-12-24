
"use client";

import { useEffect, useState } from "react";

type Scan = {
  id: number;
  projectName: string;
  totalPackages: number;
  vulnerabilityCount: number;
  createdAt: string;
};

type VersionChange = {
  name: string;
  oldVersion: string;
  newVersion: string;
};

type ComparisonResult = {
  success: boolean;
  projectName: string;
  oldScan: {
    id: number;
    createdAt: string;
    totalPackages: number;
    vulnerabilityCount: number;
  };
  newScan: {
    id: number;
    createdAt: string;
    totalPackages: number;
    vulnerabilityCount: number;
  };
  changes: {
    added: { name: string; version: string }[];
    removed: { name: string; version: string }[];
    versionChanged: VersionChange[];
    newlyDiscoveredVulnerabilities: string[];
    resolvedVulnerabilities: string[];
  };
  summary: {
    added: number;
    removed: number;
    versionChanged: number;
    newlyDiscoveredVulnerabilities: number;
    resolvedVulnerabilities: number;
  };
};

export default function ComparePage() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [oldScanId, setOldScanId] = useState("");
  const [newScanId, setNewScanId] = useState("");
  const [result, setResult] = useState<ComparisonResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [comparing, setComparing] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    async function fetchScans() {
      try {
        const response = await fetch("/api/scans");
        const data = await response.json();

        if (!response.ok || !data.success) {
          throw new Error(data.error || "Unable to load scans.");
        }

        const scanList: Scan[] = data.scans;
        setScans(scanList);

        if (scanList.length >= 2) {
          const firstScan = scanList[0];
          const secondScan = scanList.find(
            (scan) =>
              scan.projectName === firstScan.projectName &&
              scan.id !== firstScan.id
          );

          if (secondScan) {
            setOldScanId(String(secondScan.id));
            setNewScanId(String(firstScan.id));
          }
        }
      } catch (err) {
        setError(
          err instanceof Error ? err.message : "Unable to load scans."
        );
      } finally {
        setLoading(false);
      }
    }

    fetchScans();
  }, []);

  const selectedOldScan = scans.find(
    (scan) => String(scan.id) === oldScanId
  );

  const availableNewScans = scans.filter(
    (scan) =>
      scan.projectName === selectedOldScan?.projectName &&
      String(scan.id) !== oldScanId
  );

  async function handleCompare() {
    if (!oldScanId || !newScanId) {
      setError("Please select two scans from the same project.");
      return;
    }

    setComparing(true);
    setError("");
    setResult(null);

    try {
      const response = await fetch(
        `/api/scans/compare?oldScanId=${oldScanId}&newScanId=${newScanId}`
      );

      const data = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.error || "Comparison failed.");
      }

      setResult(data as ComparisonResult);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Comparison failed."
      );
    } finally {
      setComparing(false);
    }
  }

  function formatDate(date: string) {
    return new Date(date).toLocaleString();
  }

  return (
    <main className="min-h-screen bg-slate-950 px-6 py-10 text-white">
      <div className="mx-auto max-w-5xl">

        <nav className="mb-10 flex flex-wrap items-center justify-between gap-4">
          <h1 className="text-3xl font-bold text-cyan-400">
            DepGuard
          </h1>

          <div className="flex gap-3">
            <a
              href="/"
              className="rounded-lg border border-slate-700 px-4 py-2 text-sm hover:bg-slate-800"
            >
              Dashboard
            </a>

            <a
              href="/history"
              className="rounded-lg border border-cyan-500 px-4 py-2 text-sm text-cyan-400 hover:bg-cyan-500 hover:text-slate-950"
            >
              Scan History
            </a>
          </div>
        </nav>

        <section className="mb-10">
          <h2 className="text-4xl font-bold">
            Scan Comparison
          </h2>

          <p className="mt-3 text-slate-400">
            Compare two scans to identify dependency changes
            and newly discovered or resolved vulnerabilities.
          </p>
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900 p-6">
          <h3 className="mb-6 text-xl font-semibold">
            Select Scans
          </h3>

          {loading ? (
            <p className="text-slate-400">Loading scans...</p>
          ) : scans.length < 2 ? (
            <p className="text-yellow-400">
              At least two scans are required.
            </p>
          ) : (
            <div className="grid gap-6 md:grid-cols-2">

              <div>
                <label className="mb-2 block text-sm text-slate-300">
                  Previous Scan
                </label>

                <select
                  value={oldScanId}
                  onChange={(event) => {
                    const selectedId = event.target.value;
                    const selected = scans.find(
                      (scan) => String(scan.id) === selectedId
                    );

                    setOldScanId(selectedId);
                    setResult(null);

                    const matchingScan = scans.find(
                      (scan) =>
                        scan.projectName === selected?.projectName &&
                        String(scan.id) !== selectedId
                    );

                    setNewScanId(
                      matchingScan ? String(matchingScan.id) : ""
                    );
                  }}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-white"
                >
                  <option value="">Select previous scan</option>

                  {scans.map((scan) => (
                    <option key={scan.id} value={scan.id}>
                      #{scan.id} - {scan.projectName} -{" "}
                      {formatDate(scan.createdAt)}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="mb-2 block text-sm text-slate-300">
                  New Scan
                </label>

                <select
                  value={newScanId}
                  onChange={(event) => {
                    setNewScanId(event.target.value);
                    setResult(null);
                  }}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-white"
                >
                  <option value="">Select new scan</option>

                  {availableNewScans.map((scan) => (
                    <option key={scan.id} value={scan.id}>
                      #{scan.id} - {scan.projectName} -{" "}
                      {formatDate(scan.createdAt)}
                    </option>
                  ))}
                </select>
              </div>

            </div>
          )}

          <button
            onClick={handleCompare}
            disabled={
              loading ||
              comparing ||
              !oldScanId ||
              !newScanId
            }
            className="mt-6 rounded-lg bg-cyan-500 px-6 py-3 font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {comparing ? "Comparing..." : "Compare Scans"}
          </button>

          {error && (
            <p className="mt-4 text-sm text-red-400">{error}</p>
          )}
        </section>

        {result && (
          <>
            <section className="mt-10 grid gap-5 md:grid-cols-2">
              <div className="rounded-xl border border-slate-800 bg-slate-900 p-6">
                <p className="text-sm text-slate-400">Previous Scan</p>
                <h3 className="mt-2 text-xl font-bold">
                  Scan #{result.oldScan.id}
                </h3>
                <p className="mt-2 text-sm text-slate-400">
                  {formatDate(result.oldScan.createdAt)}
                </p>
                <p className="mt-4">
                  Packages: {result.oldScan.totalPackages}
                </p>
                <p>
                  Vulnerabilities: {result.oldScan.vulnerabilityCount}
                </p>
              </div>

              <div className="rounded-xl border border-cyan-700 bg-slate-900 p-6">
                <p className="text-sm text-slate-400">New Scan</p>
                <h3 className="mt-2 text-xl font-bold text-cyan-400">
                  Scan #{result.newScan.id}
                </h3>
                <p className="mt-2 text-sm text-slate-400">
                  {formatDate(result.newScan.createdAt)}
                </p>
                <p className="mt-4">
                  Packages: {result.newScan.totalPackages}
                </p>
                <p>
                  Vulnerabilities: {result.newScan.vulnerabilityCount}
                </p>
              </div>
            </section>

            <section className="mt-10">
              <h3 className="mb-5 text-2xl font-bold">
                Comparison Summary
              </h3>

              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                {[
                  {
                    title: "Added Dependencies",
                    value: result.summary.added,
                    color: "text-green-400",
                  },
                  {
                    title: "Removed Dependencies",
                    value: result.summary.removed,
                    color: "text-red-400",
                  },
                  {
                    title: "Version Changes",
                    value: result.summary.versionChanged,
                    color: "text-cyan-400",
                  },
                  {
                    title: "New Vulnerabilities",
                    value: result.summary.newlyDiscoveredVulnerabilities,
                    color: "text-orange-400",
                  },
                  {
                    title: "Resolved Vulnerabilities",
                    value: result.summary.resolvedVulnerabilities,
                    color: "text-green-400",
                  },
                ].map((item) => (
                  <div
                    key={item.title}
                    className="rounded-xl border border-slate-800 bg-slate-900 p-5"
                  >
                    <p className="text-sm text-slate-400">
                      {item.title}
                    </p>
                    <p className={`mt-3 text-3xl font-bold ${item.color}`}>
                      {item.value}
                    </p>
                  </div>
                ))}
              </div>
            </section>

            <section className="mt-10 rounded-xl border border-slate-800 bg-slate-900 p-6">
              <h3 className="mb-5 text-xl font-bold">
                Detailed Changes
              </h3>

              <div className="mb-6">
                <h4 className="mb-3 font-semibold text-green-400">
                  Added Dependencies
                </h4>
                {result.changes.added.length === 0 ? (
                  <p className="text-sm text-slate-500">None</p>
                ) : (
                  result.changes.added.map((pkg) => (
                    <p key={pkg.name} className="mb-2 text-sm">
                      {pkg.name} - {pkg.version}
                    </p>
                  ))
                )}
              </div>

              <div className="mb-6">
                <h4 className="mb-3 font-semibold text-red-400">
                  Removed Dependencies
                </h4>
                {result.changes.removed.length === 0 ? (
                  <p className="text-sm text-slate-500">None</p>
                ) : (
                  result.changes.removed.map((pkg) => (
                    <p key={pkg.name} className="mb-2 text-sm">
                      {pkg.name} - {pkg.version}
                    </p>
                  ))
                )}
              </div>

              <div className="mb-6">
                <h4 className="mb-3 font-semibold text-cyan-400">
                  Version Changes
                </h4>
                {result.changes.versionChanged.length === 0 ? (
                  <p className="text-sm text-slate-500">None</p>
                ) : (
                  result.changes.versionChanged.map((pkg) => (
                    <div
                      key={pkg.name}
                      className="mb-3 rounded-lg border border-slate-700 p-3"
                    >
                      <p className="font-semibold">{pkg.name}</p>
                      <p className="mt-1 text-sm text-slate-400">
                        {pkg.oldVersion} → {pkg.newVersion}
                      </p>
                    </div>
                  ))
                )}
              </div>

              <div className="mb-6">
                <h4 className="mb-3 font-semibold text-orange-400">
                  Newly Discovered Vulnerabilities
                </h4>
                {result.changes.newlyDiscoveredVulnerabilities.length === 0 ? (
                  <p className="text-sm text-slate-500">None</p>
                ) : (
                  result.changes.newlyDiscoveredVulnerabilities.map((id) => (
                    <p key={id} className="mb-2 text-sm">{id}</p>
                  ))
                )}
              </div>

              <div>
                <h4 className="mb-3 font-semibold text-green-400">
                  Resolved Vulnerabilities
                </h4>
                {result.changes.resolvedVulnerabilities.length === 0 ? (
                  <p className="text-sm text-slate-500">None</p>
                ) : (
                  result.changes.resolvedVulnerabilities.map((id) => (
                    <p key={id} className="mb-2 text-sm">{id}</p>
                  ))
                )}
              </div>
            </section>
          </>
        )}
      </div>
    </main>
  );
}
