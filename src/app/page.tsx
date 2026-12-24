
"use client";

import Link from "next/link";
import { useEffect, useState } from "react";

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
};

type SeverityCounts = {
  Critical: number;
  High: number;
  Medium: number;
  Low: number;
  Unknown: number;
};

export default function Home() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);

  const [severityCounts, setSeverityCounts] =
    useState<SeverityCounts>({
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
      Unknown: 0,
    });

  useEffect(() => {
    async function fetchDashboardData() {
      try {
        // Fetch overall scan statistics
        const response = await fetch("/api/scans");

        if (!response.ok) {
          throw new Error("Failed to fetch dashboard data");
        }

        const data = await response.json();
        setScans(data.scans);

        // Fetch vulnerability severity statistics
        const severityResponse = await fetch("/api/dashboard");

        if (!severityResponse.ok) {
          throw new Error("Failed to fetch severity statistics");
        }

        const severityData = await severityResponse.json();

        setSeverityCounts(severityData.severityCounts);
      } catch (error) {
        console.error("Dashboard error:", error);
      } finally {
        setLoading(false);
      }
    }

    fetchDashboardData();
  }, []);

  // Calculate dashboard statistics
  const totalScans = scans.length;

  const totalVulnerabilities = scans.reduce(
    (total, scan) => total + scan.vulnerabilityCount,
    0
  );

  const totalPackages = scans.reduce(
    (total, scan) => total + scan.totalPackages,
    0
  );

  const completedPackages = scans.reduce(
    (total, scan) => total + scan.completedPackages,
    0
  );

  const statistics = [
    {
      title: "Total Scans",
      value: totalScans,
      color: "text-cyan-400",
    },
    {
      title: "Vulnerabilities",
      value: totalVulnerabilities,
      color: "text-red-400",
    },
    {
      title: "Packages Scanned",
      value: totalPackages,
      color: "text-blue-400",
    },
    {
      title: "Completed Packages",
      value: completedPackages,
      color: "text-green-400",
    },
  ];

  // Vulnerability severity cards
  const severityStatistics = [
    { title: "Critical", color: "text-red-500" },
    { title: "High", color: "text-orange-400" },
    { title: "Medium", color: "text-yellow-400" },
    { title: "Low", color: "text-green-400" },
    { title: "Unknown", color: "text-slate-400" },
  ] as const;

  return (
    <main className="min-h-screen bg-slate-950 text-white">

      {/* Navigation Bar */}
      <nav className="flex flex-col gap-4 border-b border-slate-800 px-8 py-5 md:flex-row md:items-center md:justify-between">

        <h1 className="text-2xl font-bold text-cyan-400">
          DepGuard
        </h1>

        <div className="flex flex-wrap items-center gap-6">
          <p className="text-sm text-slate-400">
            Software Dependency Security Platform
          </p>

          <a
            href="/history"
            className="rounded-lg border border-cyan-500 px-4 py-2 text-sm font-semibold text-cyan-400 transition hover:bg-cyan-500 hover:text-slate-950"
          >
            Scan History
          </a>

<a
  href="/compare"
  className="rounded-lg border border-purple-500 px-4 py-2 text-sm font-semibold text-purple-400 transition hover:bg-purple-500 hover:text-slate-950"
>
  Compare Scans
</a>
        </div>

      </nav>

      {/* Hero Section */}
      <section className="mx-auto flex max-w-5xl flex-col items-center px-6 py-24 text-center">

        <div className="mb-6 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-4 py-2 text-sm text-cyan-300">
          Software Supply Chain Security
        </div>

        <h2 className="text-4xl font-bold leading-tight md:text-6xl">
          Secure Your Software
          <span className="block text-cyan-400">
            Dependencies
          </span>
        </h2>

        <p className="mt-6 max-w-2xl text-lg leading-8 text-slate-400">
          Analyze project dependencies, identify known security
          vulnerabilities, visualize package relationships and
          generate Software Bills of Materials.
        </p>

        <Link
          href="/upload"
          className="mt-10 inline-block rounded-lg bg-cyan-500 px-8 py-4 font-semibold text-slate-950 transition hover:bg-cyan-400"
        >
          Start Security Scan
        </Link>

      </section>

      {/* Dashboard Statistics */}
      <section className="mx-auto max-w-5xl px-6 pb-16">

        <h2 className="mb-6 text-2xl font-bold">
          Security Overview
        </h2>

        {loading ? (
          <p className="text-slate-400">
            Loading dashboard statistics...
          </p>
        ) : (
          <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">

            {statistics.map((stat) => (
              <div
                key={stat.title}
                className="rounded-xl border border-slate-800 bg-slate-900 p-6"
              >
                <p className="text-sm text-slate-400">
                  {stat.title}
                </p>

                <h3 className={`mt-3 text-3xl font-bold ${stat.color}`}>
                  {stat.value}
                </h3>
              </div>
            ))}

          </div>
        )}

      </section>

      {/* Vulnerability Severity Overview */}
      <section className="mx-auto max-w-5xl px-6 pb-16">

        <h2 className="mb-6 text-2xl font-bold">
          Vulnerability Severity Overview
        </h2>

        {loading ? (
          <p className="text-slate-400">
            Loading severity statistics...
          </p>
        ) : (
          <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-5">

            {severityStatistics.map((item) => (
              <div
                key={item.title}
                className="rounded-xl border border-slate-800 bg-slate-900 p-6"
              >
                <p className="text-sm text-slate-400">
                  {item.title}
                </p>

                <h3 className={`mt-3 text-3xl font-bold ${item.color}`}>
                  {severityCounts[item.title]}
                </h3>
              </div>
            ))}

          </div>
        )}

      </section>

      {/* Feature Section */}
      <section className="mx-auto grid max-w-5xl gap-6 px-6 pb-20 md:grid-cols-3">

        <div className="rounded-xl border border-slate-800 bg-slate-900 p-6">
          <h3 className="text-lg font-semibold text-cyan-400">
            Dependency Analysis
          </h3>
          <p className="mt-3 text-sm leading-6 text-slate-400">
            Identify direct and transitive dependencies in your project.
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900 p-6">
          <h3 className="text-lg font-semibold text-cyan-400">
            Vulnerability Detection
          </h3>
          <p className="mt-3 text-sm leading-6 text-slate-400">
            Discover known package vulnerabilities using OSV intelligence.
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900 p-6">
          <h3 className="text-lg font-semibold text-cyan-400">
            SBOM Generation
          </h3>
          <p className="mt-3 text-sm leading-6 text-slate-400">
            Generate a CycloneDX software component inventory.
          </p>
        </div>

      </section>

    </main>
  );
}
