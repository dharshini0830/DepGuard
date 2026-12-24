
"use client";

import { useState, type ChangeEvent } from "react";
import {
  getSeverity,
  getCvssScore,
  getRiskPriority,
  getRemediationRecommendation,
} from "../../lib/osv";
import DependencyGraph from "../../components/DependencyGraph";
import { generateSbom } from "@/lib/sbom";

type ScanResult = {
  success: boolean;
  projectName: string;
  lockfileVersion: number;
  totalPackages: number;
  directCount: number;
  transitiveCount: number;

  packages: {
    name: string;
    version: string;
    hasValidVersion: boolean;
    scanStatus: "Completed" | "Failed" | "Skipped";
    scanError?: string;

    vulnerabilities: {
      id: string;
      summary?: string;
      details?: string;

      severity?: {
        type: string;
        score: string;
      }[];

      affected?: {
        package: {
          name: string;
          ecosystem: string;
        };

        ranges?: {
          type: string;
          events: {
            introduced?: string;
            fixed?: string;
            last_affected?: string;
            limit?: string;
          }[];
        }[];

        versions?: string[];
      }[];

      references?: {
        type: string;
        url: string;
      }[];
    }[];

    dependencyType: "Direct" | "Transitive";
    path: string;
    dependencies: string[];

    dependencyRelationships: {
      name: string;
      path: string | null;
    }[];
  }[];
};

export default function UploadPage() {
  const [file, setFile] = useState<File | null>(null);
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);

  function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    const selectedFile = event.target.files?.[0];

    setFile(null);
    setResult(null);
    setMessage("");

    if (!selectedFile) return;

    if (selectedFile.name !== "package-lock.json") {
      setMessage("Please select a package-lock.json file.");
      return;
    }

    if (selectedFile.size > 5 * 1024 * 1024) {
      setMessage("File size must be less than 5 MB.");
      return;
    }

    setFile(selectedFile);
    setMessage("File selected successfully!");
  }

  const handleExportSbom = () => {
  if (!result) {
    return;
  }

  const sbom = generateSbom({
    projectName: result.projectName,
    packages: result.packages,
  });

  const blob = new Blob(
    [JSON.stringify(sbom, null, 2)],
    { type: "application/json" }
  );

  const url = URL.createObjectURL(blob);

  const link = document.createElement("a");
  link.href = url;
  link.download = `${result.projectName}-sbom.json`;

  document.body.appendChild(link);
  link.click();

  document.body.removeChild(link);
  URL.revokeObjectURL(url);
};

  async function handleScan() {
    console.log("SCAN BUTTON CLICKED");
    console.log("Selected file:", file?.name);

    if (!file) {
      setMessage("Please select a file first.");
      return;
    }

    setLoading(true);
    setResult(null);
    setMessage("Analyzing your dependencies...");

    try {
      const formData = new FormData();
      formData.append("file", file);

      console.log("Sending file to backend...");

      const response = await fetch("/api/scan", {
        method: "POST",
        body: formData,
      });

      console.log("Server status:", response.status);

      const responseText = await response.text();

      console.log("Server response:", responseText);

      let data;

      try {
        data = JSON.parse(responseText);
      } catch {
        throw new Error(
          "Backend did not return valid JSON. Check the VS Code terminal."
        );
      }

      if (!response.ok) {
        throw new Error(data.error || "Scan failed.");
      }

      const expressPackage = data.packages?.find(
        (pkg: { name: string }) => pkg.name === "express"
      );

      console.log("Express package from DepGuard:", expressPackage);

      console.log(
        "Express dependency count from DepGuard:",
        expressPackage?.dependencies?.length
      );

      console.log(
        "Express -> Accepts relationship:",
        expressPackage?.dependencyRelationships?.find(
          (dep: { name: string; path: string | null }) =>
            dep.name === "accepts"
        )
      );

      const parentA = data.packages?.find(
        (pkg: { name: string }) => pkg.name === "parent-a"
      );

      const parentB = data.packages?.find(
        (pkg: { name: string }) => pkg.name === "parent-b"
      );

      console.log("Parent A:", parentA);
      console.log("Parent B:", parentB);

      setResult(data);
      setMessage("Dependency analysis completed successfully!");
    } catch (error) {
      console.error("SCAN ERROR:", error);

      setMessage(
        error instanceof Error
          ? error.message
          : "Something went wrong."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="min-h-screen bg-slate-950 px-6 py-16 text-white">
      <div className="mx-auto max-w-4xl">
        <h1 className="text-3xl font-bold text-cyan-400">
          DepGuard Security Scan
        </h1>

        <p className="mt-3 text-slate-400">
          Upload your Node.js project's package-lock.json file.
        </p>

        <div className="mt-10 rounded-xl border border-slate-700 bg-slate-900 p-8">
          <label className="mb-3 block font-semibold">
            Select package-lock.json
          </label>

          <input
            type="file"
            accept=".json,application/json"
            onChange={handleFileChange}
            className="w-full rounded-lg border border-slate-700 p-4 text-sm"
          />

          {message && (
            <p className="mt-4 text-sm text-cyan-400">{message}</p>
          )}

          <button
            disabled={!file || loading}
            onClick={handleScan}
            className="mt-8 w-full rounded-lg bg-cyan-500 px-6 py-3 font-semibold text-slate-950 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {loading ? "Scanning..." : "Start Security Scan"}
          </button>
        </div>

        {result && (
          <section className="mt-10 rounded-xl border border-slate-700 bg-slate-900 p-8">
            <h2 className="text-2xl font-bold text-cyan-400">
              Dependency Analysis Results
            </h2>

            <p className="mt-3 text-slate-300">
              Project: {result.projectName}
            </p>

            {/* Summary Cards */}
            <div className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-4 lg:grid-cols-7">
              <div className="rounded-lg bg-slate-800 p-5">
                <p className="text-sm text-slate-400">Total Packages</p>
                <p className="mt-2 text-3xl font-bold">
                  {result.totalPackages}
                </p>
              </div>

              <div className="rounded-lg bg-slate-800 p-5">
                <p className="text-sm text-slate-400">Direct</p>
                <p className="mt-2 text-3xl font-bold text-cyan-400">
                  {result.directCount}
                </p>
              </div>

              <div className="rounded-lg bg-slate-800 p-5">
                <p className="text-sm text-slate-400">Transitive</p>
                <p className="mt-2 text-3xl font-bold text-purple-400">
                  {result.transitiveCount}
                </p>
              </div>

              <div className="rounded-lg bg-slate-800 p-5">
                <p className="text-sm text-slate-400">Vulnerabilities</p>
                <p className="mt-2 text-3xl font-bold text-red-400">
                  {result.packages.reduce(
                    (total, pkg) => total + pkg.vulnerabilities.length,
                    0
                  )}
                </p>
              </div>

              <div className="rounded-lg bg-slate-800 p-5">
                <p className="text-sm text-slate-400">Completed</p>
                <p className="mt-2 text-3xl font-bold text-green-400">
                  {result.packages.filter(
                    (pkg) => pkg.scanStatus === "Completed"
                  ).length}
                </p>
              </div>

              <div className="rounded-lg bg-slate-800 p-5">
                <p className="text-sm text-slate-400">Failed</p>
                <p className="mt-2 text-3xl font-bold text-red-400">
                  {result.packages.filter(
                    (pkg) => pkg.scanStatus === "Failed"
                  ).length}
                </p>
              </div>

              <div className="rounded-lg bg-slate-800 p-5">
                <p className="text-sm text-slate-400">Skipped</p>
                <p className="mt-2 text-3xl font-bold text-yellow-400">
                  {result.packages.filter(
                    (pkg) => pkg.scanStatus === "Skipped"
                  ).length}
                </p>
              </div>
            </div>

            <h3 className="mt-8 text-lg font-semibold">
              Detected Packages
            </h3>

            {/* Unresolved Dependencies Warning */}
            {result.packages.some((pkg) =>
              pkg.dependencyRelationships.some(
                (dep) => dep.path === null
              )
            ) && (
              <div className="mb-6 rounded-xl border border-red-500/40 bg-red-500/10 p-5">
                <h3 className="text-lg font-bold text-red-400">
                  ⚠ Unresolved Dependencies
                </h3>

                {result.packages.flatMap((pkg) =>
                  pkg.dependencyRelationships
                    .filter((dep) => dep.path === null)
                    .map((dep) => (
                      <div
                        key={`${pkg.path}-${dep.name}`}
                        className="mt-3 rounded-lg bg-slate-900 p-3"
                      >
                        <p className="font-semibold text-white">
                          {dep.name}
                        </p>

                        <p className="text-sm text-slate-400">
                          Required by: {pkg.name}
                        </p>

                        <p className="text-sm text-red-400">
                          Package not found in lockfile
                        </p>
                      </div>
                    ))
                )}
              </div>
            )}

            {/* Missing Package Version Warning */}
            {result.packages.some(
              (pkg) => !pkg.hasValidVersion
            ) && (
              <div className="mb-6 rounded-lg border border-yellow-400 bg-yellow-50 p-4">
                <h3 className="font-semibold text-yellow-800">
                  Missing Package Version
                </h3>

                <p className="mt-1 text-sm text-yellow-700">
                  Some packages are missing version information.
                </p>

                <ul className="mt-2 list-disc pl-5 text-sm text-yellow-800">
                  {result.packages
                    .filter((pkg) => !pkg.hasValidVersion)
                    .map((pkg) => (
                      <li key={pkg.path}>
                        {pkg.name} — Version unavailable
                      </li>
                    ))}
                </ul>
              </div>
            )}

            {/* Package Table */}
            <div className="mt-4 overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-700 text-slate-400">
                  <tr>
                    <th className="p-3">Package</th>
                    <th className="p-3">Version</th>
                    <th className="p-3">Type</th>
                    <th className="p-3">Scan Status</th>
                  </tr>
                </thead>

                <tbody>
                  {result.packages.map((pkg, index) => (
                    <tr
                      key={`${pkg.path}-${index}`}
                      className="border-b border-slate-800"
                    >
                      <td className="p-3">{pkg.name}</td>
                      <td className="p-3">{pkg.version}</td>
                      <td className="p-3">{pkg.dependencyType}</td>

                      <td className="p-3">
                        <span
                          title={pkg.scanError || ""}
                          className={`rounded-md px-3 py-1 text-xs font-semibold ${
                            pkg.scanStatus === "Completed"
                              ? "bg-green-500/20 text-green-400"
                              : pkg.scanStatus === "Failed"
                              ? "bg-red-500/20 text-red-400"
                              : "bg-yellow-500/20 text-yellow-400"
                          }`}
                        >
                          {pkg.scanStatus}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Dependency Graph */}
            <section className="mt-8 rounded-xl border border-cyan-500/30 bg-slate-950 p-6">
              <h2 className="mb-2 text-xl font-bold text-cyan-400">
                Interactive Dependency Graph
              </h2>

              <p className="mb-5 text-sm text-slate-400">
                Explore the actual package relationships in your project.
              </p>

              <DependencyGraph
                packages={result.packages}
                projectName={result.projectName}
              />
            </section>
          
            {/* Detected Vulnerabilities */}
            {result.packages.some(
              (pkg) => pkg.vulnerabilities.length > 0
            ) && (
              <section className="mt-8 rounded-xl border border-red-500/30 bg-slate-950 p-6">
                <h2 className="mb-4 text-xl font-bold text-red-400">
                  Detected Vulnerabilities
                </h2>

                {/* Sort by highest risk priority first */}
                {result.packages
                  .flatMap((pkg) =>
                    pkg.vulnerabilities.map((vulnerability) => ({
                      pkg,
                      vulnerability,
                    }))
                  )
                  .sort((a, b) => {
                    const priorityDifference =
                      getRiskPriority(b.vulnerability) -
                      getRiskPriority(a.vulnerability);

                    if (priorityDifference !== 0) {
                      return priorityDifference;
                    }

                    return (
                      (getCvssScore(b.vulnerability) ?? 0) -
                      (getCvssScore(a.vulnerability) ?? 0)
                    );
                  })
                  .map(({ pkg, vulnerability }) => {
                    const fixedVersions = (
                      vulnerability.affected || []
                    ).flatMap((affectedPackage) =>
                      (affectedPackage.ranges || []).flatMap(
                        (range) =>
                          range.events
                            .filter((event) => event.fixed)
                            .map((event) => event.fixed as string)
                      )
                    );

                    const uniqueFixedVersions = [
                      ...new Set(fixedVersions),
                    ];

                    const severity = getSeverity(vulnerability);
                    const cvssScore = getCvssScore(vulnerability);
                    const riskPriority = getRiskPriority(vulnerability);

                    const severityColor = {
                      Critical:
                        "bg-red-500/20 text-red-400 border-red-500/40",
                      High:
                        "bg-orange-500/20 text-orange-400 border-orange-500/40",
                      Medium:
                        "bg-yellow-500/20 text-yellow-400 border-yellow-500/40",
                      Low:
                        "bg-green-500/20 text-green-400 border-green-500/40",
                      Unknown:
                        "bg-slate-500/20 text-slate-400 border-slate-500/40",
                    }[severity];

                    return (
                      <div
                        key={`${pkg.path}-${vulnerability.id}`}
                        className="mb-4 rounded-lg border border-slate-700 p-4"
                      >
                        <div className="flex flex-wrap items-center gap-3">
                          <p className="font-semibold text-white">
                            {vulnerability.id}
                          </p>

                          <span
                            className={`rounded-md border px-3 py-1 text-xs font-bold ${severityColor}`}
                          >
                            {severity}
                          </span>
                        </div>

                        <div className="mt-3 flex flex-wrap gap-4 text-sm">
                          <p className="text-slate-300">
                            CVSS Score:{" "}
                            <span className="font-semibold text-white">
                              {cvssScore !== null
                                ? cvssScore.toFixed(1)
                                : "Not provided"}
                            </span>
                          </p>

                          <p className="text-slate-300">
                            DepGuard Risk Priority:{" "}
                            <span className="font-bold text-cyan-400">
                              {riskPriority}/100
                            </span>
                          </p>
                        </div>

                        <p className="mt-2 text-sm text-slate-300">
                          Package: {pkg.name}@{pkg.version}
                        </p>

                        <p className="mt-2 text-sm text-slate-300">
                          {vulnerability.summary ||
                            "No summary available"}
                        </p>

                        <p className="mt-3 text-sm text-red-400">
                          Fixed version:{" "}
                          {uniqueFixedVersions.length > 0
                            ? uniqueFixedVersions.join(", ")
                            : "Not provided by OSV"}
                        </p>

                        <p className="mt-2 text-sm text-cyan-400">
                          Recommendation:{" "}
                          {getRemediationRecommendation(vulnerability)}
                        </p>

                        {/* Advisory References */}
                        {vulnerability.references &&
                          vulnerability.references.length > 0 && (
                            <div className="mt-3">
                              <p className="mb-2 text-sm font-semibold text-slate-300">
                                Advisory References:
                              </p>

                              <ul className="list-inside list-disc space-y-1">
                                {vulnerability.references.map(
                                  (reference, index) => (
                                    <li
                                      key={`${reference.url}-${index}`}
                                    >
                                      <a
                                        href={reference.url}
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        className="break-all text-sm text-cyan-400 underline hover:text-cyan-300"
                                      >
                                        {reference.type}: {reference.url}
                                      </a>
                                    </li>
                                  )
                                )}
                              </ul>
                            </div>
                          )}
                      </div>
                    );
                  })}
              </section>
            )}

            {/* Package-Level Remediation Summary */}
            <section className="mt-8 rounded-xl border border-cyan-500/30 bg-slate-950 p-6">
              <h2 className="mb-4 text-xl font-bold text-cyan-400">
                Package-Level Remediation Summary
              </h2>

              <button
                onClick={handleExportSbom}
                className="mb-5 rounded-lg bg-cyan-600 px-5 py-2 font-semibold text-white hover:bg-cyan-500"
              >
                Download SBOM (CycloneDX JSON)
              </button>

              {result.packages
                .filter((pkg) => pkg.vulnerabilities.length > 0)
                .map((pkg) => {
                  const fixedVersions = [
                    ...new Set(
                      pkg.vulnerabilities.flatMap((vulnerability) =>
                        (vulnerability.affected || []).flatMap(
                          (affectedPackage) =>
                            (affectedPackage.ranges || []).flatMap((range) =>
                              range.events
                                .filter((event) => event.fixed)
                                .map((event) => event.fixed as string)
                            )
                        )
                      )
                    ),
                  ];

                  const highestPriority = Math.max(
                    ...pkg.vulnerabilities.map((vulnerability) =>
                      getRiskPriority(vulnerability)
                    )
                  );

                  const highestSeverity = pkg.vulnerabilities
                    .map((vulnerability) => getSeverity(vulnerability))
                    .sort(
                      (a, b) =>
                        getRiskPriority({ severity: [{ type: "CVSS_V3", score: "9.0" }] } as any) -
                        getRiskPriority({ severity: [{ type: "CVSS_V3", score: "9.0" }] } as any)
                    )[0];

                  return (
                    <div
                      key={pkg.path}
                      className="mb-4 rounded-lg border border-slate-700 bg-slate-900 p-4"
                    >
                      <h3 className="font-bold text-white">
                        {pkg.name}@{pkg.version}
                      </h3>

                      <p className="mt-2 text-sm text-slate-300">
                        Vulnerabilities found: {pkg.vulnerabilities.length}
                      </p>

                      <p className="mt-2 text-sm text-slate-300">
                        Highest risk priority: {highestPriority}/100
                      </p>

                      <p className="mt-2 text-sm text-slate-300">
                        Fixed versions available:{" "}
                        {fixedVersions.length > 0
                          ? fixedVersions.join(", ")
                          : "No fixed version available"}
                      </p>

                      <p className="mt-2 text-sm text-cyan-400">
                        Recommended action:{" "}
                        {fixedVersions.length > 0
                          ? "Review and upgrade to a suitable fixed version. Test compatibility."
                          : "Monitor the advisory and consider replacing or removing the package."}
                      </p>
                    </div>
                  );
                })}

              {result.packages.every(
                (pkg) => pkg.vulnerabilities.length === 0
              ) && (
                <p className="text-sm text-slate-400">
                  No vulnerable packages require remediation.
                </p>
              )}
            </section>

            {/* Scan Result Messages */}

            {/* Case 1: Some vulnerability lookups failed */}
            {result.packages.some(
              (pkg) => pkg.scanStatus === "Failed"
            ) && (
              <div className="mt-8 rounded-lg border border-red-500/40 bg-red-500/10 p-5">
                <p className="font-semibold text-red-400">
                  Incomplete Scan: Some vulnerability lookups failed.
                </p>
                <p className="mt-2 text-sm text-slate-300">
                  DepGuard could not check every package against the OSV
                  vulnerability database. Review failed packages and retry
                  the scan before relying on these results.
                </p>
              </div>
            )}

            {/* Case 2: All lookups completed and no vulnerabilities found */}
            {result.packages.every(
              (pkg) => pkg.scanStatus === "Completed"
            ) &&
              result.packages.every(
                (pkg) => pkg.vulnerabilities.length === 0
              ) && (
                <div className="mt-8 rounded-lg border border-green-500/40 bg-green-500/10 p-5">
                  <p className="font-semibold text-green-400">
                    No vulnerabilities were returned for the scanned packages.
                  </p>
                  <p className="mt-2 text-sm text-slate-300">
                    This does not guarantee that the project is completely
                    secure. Continue monitoring dependencies for new advisories.
                  </p>
                </div>
              )}

            {/* Case 3: Some packages were skipped */}
            {result.packages.some(
              (pkg) => pkg.scanStatus === "Skipped"
            ) && (
              <div className="mt-8 rounded-lg border border-yellow-500/40 bg-yellow-500/10 p-5">
                <p className="font-semibold text-yellow-400">
                  Some packages were skipped.
                </p>
                <p className="mt-2 text-sm text-slate-300">
                  Packages without valid version information could not be
                  checked. Review their package details before relying on
                  the scan results.
                </p>
              </div>
            )}
          </section>
        )}
      </div>
    </main>
  );
}
