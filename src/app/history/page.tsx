
"use client";

import {
  getSeverity,
  getCvssScore,
  getFixedVersions,
  type OsvVulnerability,
} from "@/lib/osv";
import jsPDF from "jspdf";
import autoTable from "jspdf-autotable";
import { useEffect, useState } from "react";

type Severity = "Critical" | "High" | "Medium" | "Low" | "Unknown";

type Scan = {
  id: number;
  projectName: string;
  totalPackages: number;
  directDependencies: number;
  transitiveDependencies: number;
  vulnerabilityCount: number;
  completedPackages: number;
  failedPackages: number;
  skippedPackages: number;
  createdAt: string;
  severityCounts: Record<Severity, number>;
};

type Vulnerability = OsvVulnerability;

type PackageDetails = {
  name: string;
  version: string;
  path?: string;
  scanStatus: string;
  dependencyType?: string;
  vulnerabilities?: Vulnerability[];
};

type ScanDetails = Scan & {
  lockfileVersion?: number | null;
  packages: PackageDetails[];
};

function getSeverityStyle(severity: string) {
  switch (severity) {
    case "Critical":
      return "bg-red-950 text-red-300 border-red-700";
    case "High":
      return "bg-orange-950 text-orange-300 border-orange-700";
    case "Medium":
      return "bg-yellow-950 text-yellow-300 border-yellow-700";
    case "Low":
      return "bg-blue-950 text-blue-300 border-blue-700";
    default:
      return "bg-slate-800 text-slate-300 border-slate-600";
  }
}

export default function HistoryPage() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [searchTerm, setSearchTerm] = useState("");
  const [vulnerabilityFilter, setVulnerabilityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [dateSort, setDateSort] = useState("newest");

  const [selectedScan, setSelectedScan] = useState<ScanDetails | null>(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [detailsError, setDetailsError] = useState("");

  useEffect(() => {
    async function fetchScans() {
      try {
        const response = await fetch("/api/scans");

        if (!response.ok) {
          throw new Error("Failed to fetch scan history.");
        }

        const data = await response.json();
        setScans(data.scans);
      } catch {
        setError("Unable to load scan history.");
      } finally {
        setLoading(false);
      }
    }

    fetchScans();
  }, []);

  async function openScanDetails(scanId: number) {
    setSelectedScan(null);
    setDetailsError("");
    setDetailsLoading(true);

    try {
      const response = await fetch(`/api/scans/${scanId}`);

      if (!response.ok) {
        throw new Error("Failed to fetch scan details.");
      }

      const data = await response.json();

      setSelectedScan({
        ...data.scan,
        severityCounts: data.scan.severityCounts ?? {
          Critical: 0,
          High: 0,
          Medium: 0,
          Low: 0,
          Unknown: 0,
        },
      } as ScanDetails);
    } catch {
      setDetailsError("Unable to load scan details.");
    } finally {
      setDetailsLoading(false);
    }
  }

  
function downloadSecurityReport() {
  if (!selectedScan) return;

  const escapeCsv = (value: string) =>
    `"${value.replace(/"/g, '""')}"`;

  // Calculate severity counts
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let unknown = 0;

  selectedScan.packages.forEach((pkg) => {
    pkg.vulnerabilities?.forEach((vulnerability) => {
      const severity = getSeverity(vulnerability).toLowerCase();

      if (severity === "critical") critical++;
      else if (severity === "high") high++;
      else if (severity === "medium") medium++;
      else if (severity === "low") low++;
      else unknown++;
    });
  });

  const totalVulnerabilities =
    critical + high + medium + low + unknown;

  const vulnerablePackages = selectedScan.packages.filter(
    (pkg) => (pkg.vulnerabilities?.length ?? 0) > 0
  ).length;

  // Scan summary
  const summary = [
    ["DEPGuard Security Report"],
    ["Scan ID", String(selectedScan.id)],
    ["Project Name", selectedScan.projectName],
    ["Scan Date", new Date(selectedScan.createdAt).toLocaleString()],
    ["Total Packages", String(selectedScan.totalPackages)],
    ["Vulnerable Packages", String(vulnerablePackages)],
    ["Total Vulnerabilities", String(totalVulnerabilities)],
    ["Critical", String(critical)],
    ["High", String(high)],
    ["Medium", String(medium)],
    ["Low", String(low)],
    ["Unknown Severity", String(unknown)],
    [],
    ["VULNERABILITY DETAILS"],
  ];

  const headers = [
    "Scan ID",
    "Project Name",
    "Package Name",
    "Installed Version",
    "Dependency Type",
    "Package Path",
    "Vulnerability ID",
    "Vulnerability Summary",
    "Severity",
    "CVSS Score",
    "Fixed Versions",
  ];

  const rows: string[][] = [];

  selectedScan.packages.forEach((pkg) => {
    pkg.vulnerabilities?.forEach((vulnerability) => {
      rows.push([
        String(selectedScan.id),
        selectedScan.projectName,
        pkg.name,
        pkg.version,
        pkg.dependencyType ?? "Unknown",
        pkg.path ?? "Unknown",
        vulnerability.id ?? "Unknown",
        vulnerability.summary ?? "No summary available",
        getSeverity(vulnerability),
        String(getCvssScore(vulnerability) ?? "Not available"),
        getFixedVersions(vulnerability).join(" or ") ||
          "No fixed version available",
      ]);
    });
  });

  const csvContent = [
    ...summary.map((row) => row.map(escapeCsv).join(",")),
    headers.map(escapeCsv).join(","),
    ...rows.map((row) => row.map(escapeCsv).join(",")),
  ].join("\n");

  const blob = new Blob(
    ["\uFEFF" + csvContent],
    { type: "text/csv;charset=utf-8;" }
  );

  const url = URL.createObjectURL(blob);

  const link = document.createElement("a");
  link.href = url;
  link.download = `DepGuard_Security_Report_Scan_${selectedScan.id}.csv`;

  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);

  URL.revokeObjectURL(url);
}


function downloadPdfReport() {
  if (!selectedScan) return;

  const doc = new jsPDF();

  // Report title
  doc.setFontSize(20);
  doc.text("DepGuard Security Report", 14, 20);

  // Scan summary
  doc.setFontSize(11);
  doc.text(`Scan ID: ${selectedScan.id}`, 14, 35);
  doc.text(`Project: ${selectedScan.projectName}`, 14, 42);
  doc.text(
    `Total Packages: ${selectedScan.totalPackages}`,
    14,
    49
  );

  const vulnerablePackages = selectedScan.packages.filter(
    (pkg) => (pkg.vulnerabilities?.length ?? 0) > 0
  ).length;

  const vulnerabilities = selectedScan.packages.flatMap(
    (pkg) =>
      (pkg.vulnerabilities ?? []).map((vulnerability) => ({
        packageName: pkg.name,
        version: pkg.version,
        id: vulnerability.id ?? "Unknown",
        summary: vulnerability.summary ?? "No summary available",
        severity: getSeverity(vulnerability),
        cvss: String(
          getCvssScore(vulnerability) ?? "Not available"
        ),
        fixed: getFixedVersions(vulnerability).join(" or ") ||
          "No fixed version available",
      }))
  );

  doc.text(
    `Vulnerable Packages: ${vulnerablePackages}`,
    14,
    56
  );
  doc.text(
    `Total Vulnerabilities: ${vulnerabilities.length}`,
    14,
    63
  );
  doc.text(
    `Scan Date: ${new Date(selectedScan.createdAt).toLocaleString()}`,
    14,
    70
  );


// Severity summary
const severityCounts = {
  Critical: vulnerabilities.filter(
    (item) => item.severity === "Critical"
  ).length,
  High: vulnerabilities.filter(
    (item) => item.severity === "High"
  ).length,
  Medium: vulnerabilities.filter(
    (item) => item.severity === "Medium"
  ).length,
  Low: vulnerabilities.filter(
    (item) => item.severity === "Low"
  ).length,
  Unknown: vulnerabilities.filter(
    (item) => item.severity === "Unknown"
  ).length,
};

doc.setFontSize(12);
doc.text("Severity Summary", 14, 80);

doc.setFontSize(10);
doc.text(
  `Critical: ${severityCounts.Critical} | High: ${severityCounts.High} | Medium: ${severityCounts.Medium} | Low: ${severityCounts.Low} | Unknown: ${severityCounts.Unknown}`,
  14,
  88
);

const highestRisk =
  severityCounts.Critical > 0
    ? "Critical"
    : severityCounts.High > 0
      ? "High"
      : severityCounts.Medium > 0
        ? "Medium"
        : severityCounts.Low > 0
          ? "Low"
          : "None";

doc.text(`Overall Risk Level: ${highestRisk}`, 14, 96);



if (vulnerabilities.length > 0) {
  doc.setFontSize(12);
  doc.text("Remediation Recommendations", 14, 108);

  doc.setFontSize(9);

  const recommendations = [
    "1. Upgrade vulnerable packages to the fixed versions listed below.",
    "2. Review package compatibility before upgrading dependencies.",
    "3. Update the package-lock.json file after applying fixes.",
    "4. Run DepGuard again to verify that vulnerabilities are resolved.",
  ];

  doc.text(recommendations, 14, 116);
} else {
  doc.setFontSize(12);
  doc.text("Security Status", 14, 108);

  doc.setFontSize(10);
  doc.text(
    "No remediation required. No known vulnerabilities were detected in this scan.",
    14,
    116
  );
}




  // Vulnerability table
  autoTable(doc, {
    startY: 140,
    head: [[
      "Package",
      "Version",
      "Advisory ID",
      "Severity",
      "CVSS",
      "Fixed Version",
    ]],
    body: vulnerabilities.map((item) => [
      item.packageName,
      item.version,
      item.id,
      item.severity,
      item.cvss,
      item.fixed,
    ]),
    styles: {
      fontSize: 7,
      cellPadding: 3,
      overflow: "linebreak",
    },
    headStyles: {
      fillColor: [30, 64, 175],
      textColor: 255,
    },
    margin: {
      top: 15,
      bottom: 15,
    },
  });

  // Save PDF
  doc.save(
    `DepGuard_Security_Report_Scan_${selectedScan.id}.pdf`
  );
}


  function closeModal() {
    setSelectedScan(null);
    setDetailsError("");
    setDetailsLoading(false);
  }

  const filteredScans = scans
    .filter((scan) => {
      const matchesSearch = scan.projectName
        .toLowerCase()
        .includes(searchTerm.toLowerCase().trim());

      const matchesVulnerability =
        vulnerabilityFilter === "all" ||
        (vulnerabilityFilter === "vulnerable" &&
          scan.vulnerabilityCount > 0) ||
        (vulnerabilityFilter === "safe" &&
          scan.vulnerabilityCount === 0);

      const matchesStatus =
        statusFilter === "all" ||
        (statusFilter === "completed" && scan.completedPackages > 0) ||
        (statusFilter === "failed" && scan.failedPackages > 0) ||
        (statusFilter === "skipped" && scan.skippedPackages > 0);

      const matchesSeverity =
        severityFilter === "all" ||
        (scan.severityCounts?.[severityFilter as Severity] ?? 0) > 0;

      return (
        matchesSearch &&
        matchesVulnerability &&
        matchesStatus &&
        matchesSeverity
      );
    })
    .sort((a, b) => {
      const dateA = new Date(a.createdAt).getTime();
      const dateB = new Date(b.createdAt).getTime();

      return dateSort === "newest"
        ? dateB - dateA
        : dateA - dateB;
    });

  const vulnerablePackageCount =
    selectedScan?.packages.filter(
      (pkg) => (pkg.vulnerabilities?.length ?? 0) > 0
    ).length ?? 0;

  return (
    <main className="min-h-screen bg-slate-950 px-6 py-10 text-white">
      <div className="mx-auto max-w-6xl">
        <h1 className="mb-2 text-3xl font-bold">Scan History</h1>

        <p className="mb-8 text-slate-400">
          View your previously completed dependency security scans.
        </p>

        {loading && (
          <p className="text-slate-300">Loading scan history...</p>
        )}

        {error && <p className="text-red-400">{error}</p>}

        {!loading && !error && scans.length === 0 && (
          <p className="rounded-lg border border-slate-700 p-6 text-slate-400">
            No previous scans found.
          </p>
        )}

        {!loading && !error && scans.length > 0 && (
          <>
            <div className="mb-6 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search by project name..."
                className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-3 text-white outline-none placeholder:text-slate-500 focus:border-cyan-500"
              />

              <select
                value={vulnerabilityFilter}
                onChange={(e) => setVulnerabilityFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-3 text-white outline-none focus:border-cyan-500"
              >
                <option value="all">All Scans</option>
                <option value="vulnerable">Vulnerable Scans</option>
                <option value="safe">Safe Scans</option>
              </select>

              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-3 text-white outline-none focus:border-cyan-500"
              >
                <option value="all">All Statuses</option>
                <option value="completed">Completed</option>
                <option value="failed">Failed</option>
                <option value="skipped">Skipped</option>
              </select>

              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-3 text-white outline-none focus:border-cyan-500"
              >
                <option value="all">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Unknown">Unknown</option>
              </select>

              <select
                value={dateSort}
                onChange={(e) => setDateSort(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-3 text-white outline-none focus:border-cyan-500"
              >
                <option value="newest">Newest First</option>
                <option value="oldest">Oldest First</option>
              </select>

              <button
                type="button"
                onClick={() => {
                  setSearchTerm("");
                  setVulnerabilityFilter("all");
                  setStatusFilter("all");
                  setSeverityFilter("all");
                  setDateSort("newest");
                }}
                className="rounded-lg border border-slate-600 px-5 py-3 text-sm font-semibold text-slate-300 transition hover:bg-slate-800"
              >
                Clear
              </button>
            </div>

            <p className="mb-4 text-sm text-slate-400">
              Showing {filteredScans.length} of {scans.length} scans
            </p>

            {filteredScans.length === 0 ? (
              <p className="rounded-lg border border-slate-700 p-6 text-slate-400">
                No projects match your filters.
              </p>
            ) : (
              <div className="overflow-x-auto rounded-xl border border-slate-700">
                <table className="w-full text-left text-sm">
                  <thead className="bg-slate-800 text-slate-300">
                    <tr>
                      <th className="p-4">Project</th>
                      <th className="p-4">Total</th>
                      <th className="p-4">Direct</th>
                      <th className="p-4">Transitive</th>
                      <th className="p-4">Vulnerabilities</th>
                      <th className="p-4">Severity Summary</th>
                      <th className="p-4">Completed</th>
                      <th className="p-4">Failed</th>
                      <th className="p-4">Date</th>
                      <th className="p-4">Action</th>
                    </tr>
                  </thead>

                  <tbody>
                    {filteredScans.map((scan) => (
                      <tr
                        key={scan.id}
                        className="border-t border-slate-700 hover:bg-slate-900"
                      >
                        <td className="p-4 font-medium">
                          {scan.projectName}
                        </td>
                        <td className="p-4">{scan.totalPackages}</td>
                        <td className="p-4">{scan.directDependencies}</td>
                        <td className="p-4">{scan.transitiveDependencies}</td>
                        <td className="p-4 text-red-400">
                          {scan.vulnerabilityCount}
                        </td>
                        <td className="p-4">
                            <div className="flex min-w-[180px] flex-wrap gap-1">
                                {(["Critical", "High", "Medium", "Low", "Unknown"] as Severity[]).map(
                                (severity) => {
                                    const count = scan.severityCounts?.[severity] ?? 0;

                                    if (count === 0) return null;

                                    return (
                                    <span
                                        key={severity}
                                        className={`rounded-full border px-2 py-1 text-xs font-semibold ${getSeverityStyle(severity)}`}
                                    >
                                        {severity}: {count}
                                    </span>
                                    );
                                }
                                )}

                                {scan.vulnerabilityCount === 0 && (
                                <span className="text-xs text-green-400">
                                    No vulnerabilities
                                </span>
                                )}
                            </div>
                            </td>
                        <td className="p-4 text-green-400">
                          {scan.completedPackages}
                        </td>
                        <td className="p-4 text-red-400">
                          {scan.failedPackages}
                        </td>
                        <td className="p-4 text-slate-400">
                          {new Date(scan.createdAt).toLocaleString()}
                        </td>
                        <td className="p-4">
                          <button
                            type="button"
                            onClick={() => openScanDetails(scan.id)}
                            className="whitespace-nowrap rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white transition hover:bg-cyan-500"
                          >
                            View Details
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </div>

      {(detailsLoading || detailsError || selectedScan) && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4"
          onClick={closeModal}
        >
          <div
            className="max-h-[90vh] w-full max-w-4xl overflow-y-auto rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-6 flex items-center justify-between">
              <h2 className="text-2xl font-bold text-cyan-400">
                Scan Details
              </h2>

              <button
                type="button"
                onClick={closeModal}
                className="rounded-lg px-3 py-2 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                Close ✕
              </button>
            </div>

            {detailsLoading && (
              <p className="py-10 text-center text-slate-300">
                Loading scan details...
              </p>
            )}

            {detailsError && (
              <p className="py-6 text-red-400">{detailsError}</p>
            )}

            {selectedScan && (
              <>
                <div className="mb-6 grid grid-cols-2 gap-4 md:grid-cols-4">
                  <div className="rounded-lg bg-slate-800 p-4">
                    <p className="text-sm text-slate-400">Project</p>
                    <p className="mt-1 break-words font-semibold">
                      {selectedScan.projectName}
                    </p>
                  </div>

                  <div className="rounded-lg bg-slate-800 p-4">
                    <p className="text-sm text-slate-400">Total Packages</p>
                    <p className="mt-1 text-xl font-bold">
                      {selectedScan.totalPackages}
                    </p>
                  </div>

                  <div className="rounded-lg bg-slate-800 p-4">
                    <p className="text-sm text-slate-400">Vulnerabilities</p>
                    <p className="mt-1 text-xl font-bold text-red-400">
                      {selectedScan.vulnerabilityCount}
                    </p>
                  </div>

                  <div className="rounded-lg bg-slate-800 p-4">
                    <p className="text-sm text-slate-400">
                      Vulnerable Packages
                    </p>
                    <p className="mt-1 text-xl font-bold text-orange-400">
                      {vulnerablePackageCount}
                    </p>
                  </div>
                </div>

                <div className="mb-6 space-y-2 text-sm text-slate-400">
                  <p>Direct dependencies: {selectedScan.directDependencies}</p>
                  <p>Transitive dependencies: {selectedScan.transitiveDependencies}</p>
                  <p>Completed packages: {selectedScan.completedPackages}</p>
                  <p>Failed packages: {selectedScan.failedPackages}</p>
                  <p>Skipped packages: {selectedScan.skippedPackages}</p>
                  <p>Scan date: {new Date(selectedScan.createdAt).toLocaleString()}</p>

                  {selectedScan.lockfileVersion != null && (
                    <p>Lockfile version: {selectedScan.lockfileVersion}</p>
                  )}
                </div>
                
                <div className="mb-4 flex flex-wrap items-center justify-between gap-4">
                  <h3 className="text-xl font-semibold">
                    Package Details
                  </h3>

                  <div className="flex flex-wrap gap-3">
                    <button
                      type="button"
                      onClick={downloadSecurityReport}
                      className="rounded-lg bg-green-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-green-500"
                    >
                      Download Security Report (CSV)
                    </button>

                    <button
                      type="button"
                      onClick={downloadPdfReport}
                      className="rounded-lg bg-red-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-red-500"
                    >
                      Download Security Report (PDF)
                    </button>
                  </div>
                </div>


                <div className="space-y-4">
                  {selectedScan.packages?.map((pkg, index) => (
                    <div
                      key={`${pkg.name}-${pkg.path ?? index}`}
                      className={`rounded-lg border p-4 ${
                        (pkg.vulnerabilities?.length ?? 0) > 0
                          ? "border-red-800 bg-red-950/10"
                          : "border-slate-700 bg-slate-950"
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h4 className="font-semibold text-cyan-300">
                          {pkg.name}
                        </h4>

                        <span
                          className={`rounded-full px-3 py-1 text-xs ${
                            pkg.scanStatus === "Completed"
                              ? "bg-green-900 text-green-300"
                              : pkg.scanStatus === "Failed"
                                ? "bg-red-900 text-red-300"
                                : "bg-yellow-900 text-yellow-300"
                          }`}
                        >
                          {pkg.scanStatus}
                        </span>
                      </div>

                      <div className="mt-2 space-y-1 text-sm text-slate-400">
                        <p>Version: {pkg.version}</p>
                        {pkg.path && <p>Path: {pkg.path}</p>}
                        {pkg.dependencyType && (
                          <p>Dependency type: {pkg.dependencyType}</p>
                        )}
                      </div>

                      <div className="mt-4">
                        <p className="mb-2 text-sm font-semibold text-slate-300">
                          Vulnerabilities: {pkg.vulnerabilities?.length ?? 0}
                        </p>

                        {pkg.vulnerabilities?.map((vulnerability, vIndex) => {
                          const severity = getSeverity(vulnerability);
                          const cvssScore = getCvssScore(vulnerability);

                          return (
                            <div
                              key={vulnerability.id ?? vIndex}
                              className="mb-3 rounded-lg border border-red-900/60 bg-red-950/30 p-3"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <p className="font-semibold text-red-300">
                                  {vulnerability.id ?? "Unknown advisory"}
                                </p>

                                <span
                                  className={`rounded-full border px-3 py-1 text-xs font-semibold ${getSeverityStyle(severity)}`}
                                >
                                  {severity}
                                </span>
                              </div>

                              <p className="mt-2 text-sm text-slate-300">
                                {vulnerability.summary || "No summary available."}
                              </p>

                              <p className="mt-2 text-sm text-slate-400">
                                CVSS Score: {cvssScore ?? "Not available"}
                              </p>
                            </div>
                          );
                        })}

                        {(!pkg.vulnerabilities ||
                          pkg.vulnerabilities.length === 0) && (
                          <p className="text-sm text-green-400">
                            No vulnerabilities found.
                          </p>
                        )}
                      </div>
                    </div>
                  ))}

                  {(!selectedScan.packages ||
                    selectedScan.packages.length === 0) && (
                    <p className="text-slate-400">
                      No package details available.
                    </p>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </main>
  );
}
