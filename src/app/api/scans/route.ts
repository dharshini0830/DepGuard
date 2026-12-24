
import { prisma } from "@/lib/prisma";
import {
  getSeverity,
  type OsvVulnerability,
} from "@/lib/osv";

const severityLevels = [
  "Critical",
  "High",
  "Medium",
  "Low",
  "Unknown",
] as const;

export async function GET() {
  try {
    const scans = await prisma.scan.findMany({
      orderBy: {
        createdAt: "desc",
      },
      select: {
        id: true,
        projectName: true,
        totalPackages: true,
        directDependencies: true,
        transitiveDependencies: true,
        vulnerabilityCount: true,
        completedPackages: true,
        failedPackages: true,
        skippedPackages: true,
        createdAt: true,
        packages: true,
      },
    });

    const scansWithSeverity = scans.map((scan) => {
      const severityCounts: Record<string, number> = {
        Critical: 0,
        High: 0,
        Medium: 0,
        Low: 0,
        Unknown: 0,
      };

      const packages = Array.isArray(scan.packages)
        ? scan.packages
        : [];

      for (const pkg of packages) {
        if (
          typeof pkg !== "object" ||
          pkg === null ||
          !("vulnerabilities" in pkg)
        ) {
          continue;
        }

        const vulnerabilities = Array.isArray(pkg.vulnerabilities)
          ? pkg.vulnerabilities
          : [];

        for (const vulnerability of vulnerabilities) {
          const severity = getSeverity(
            vulnerability as OsvVulnerability
          );

          if (severityLevels.includes(
            severity as (typeof severityLevels)[number]
          )) {
            severityCounts[severity]++;
          }
        }
      }

      const { packages: _packages, ...scanSummary } = scan;

      return {
        ...scanSummary,
        severityCounts,
      };
    });

    return Response.json({
      success: true,
      totalScans: scansWithSeverity.length,
      scans: scansWithSeverity,
    });
  } catch (error) {
    console.error("Unable to retrieve scan history:", error);

    return Response.json(
      {
        success: false,
        error: "Unable to retrieve scan history.",
      },
      { status: 500 }
    );
  }
}
