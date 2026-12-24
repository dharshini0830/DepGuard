
import { prisma } from "@/lib/prisma";

type DependencyPackage = {
  name: string;
  version: string;
  vulnerabilities?: {
    id?: string;
    summary?: string;
  }[];
};

function getPackages(packages: unknown): DependencyPackage[] {
  if (!Array.isArray(packages)) {
    return [];
  }

  return packages.filter(
    (pkg): pkg is DependencyPackage =>
      typeof pkg === "object" &&
      pkg !== null &&
      "name" in pkg &&
      typeof pkg.name === "string" &&
      "version" in pkg &&
      typeof pkg.version === "string"
  );
}

export async function GET(request: Request) {
  try {
    const { searchParams } = new URL(request.url);

    const oldScanId = Number(searchParams.get("oldScanId"));
    const newScanId = Number(searchParams.get("newScanId"));

    if (
      !Number.isInteger(oldScanId) ||
      !Number.isInteger(newScanId) ||
      oldScanId <= 0 ||
      newScanId <= 0 ||
      oldScanId === newScanId
    ) {
      return Response.json(
        {
          success: false,
          error: "Provide two different valid scan IDs.",
        },
        { status: 400 }
      );
    }

    const [oldScan, newScan] = await Promise.all([
      prisma.scan.findUnique({ where: { id: oldScanId } }),
      prisma.scan.findUnique({ where: { id: newScanId } }),
    ]);

    if (!oldScan || !newScan) {
      return Response.json(
        {
          success: false,
          error: "One or both scans were not found.",
        },
        { status: 404 }
      );
    }

    if (oldScan.projectName !== newScan.projectName) {
      return Response.json(
        {
          success: false,
          error: "Both scans must belong to the same project.",
        },
        { status: 400 }
      );
    }

    const oldPackages = getPackages(oldScan.packages);
    const newPackages = getPackages(newScan.packages);

    const oldMap = new Map(
      oldPackages.map((pkg) => [pkg.name, pkg])
    );

    const newMap = new Map(
      newPackages.map((pkg) => [pkg.name, pkg])
    );

    const added = newPackages.filter(
      (pkg) => !oldMap.has(pkg.name)
    );

    const removed = oldPackages.filter(
      (pkg) => !newMap.has(pkg.name)
    );

    const versionChanged = newPackages
      .filter((pkg) => {
        const previous = oldMap.get(pkg.name);
        return previous && previous.version !== pkg.version;
      })
      .map((pkg) => ({
        name: pkg.name,
        oldVersion: oldMap.get(pkg.name)!.version,
        newVersion: pkg.version,
      }));

    const oldVulnerabilityIds = new Set(
      oldPackages.flatMap((pkg) =>
        (pkg.vulnerabilities ?? [])
          .map((vulnerability) => vulnerability.id)
          .filter((id): id is string => Boolean(id))
      )
    );

    const newVulnerabilityIds = new Set(
      newPackages.flatMap((pkg) =>
        (pkg.vulnerabilities ?? [])
          .map((vulnerability) => vulnerability.id)
          .filter((id): id is string => Boolean(id))
      )
    );

    const newlyDiscoveredVulnerabilities = [
      ...newVulnerabilityIds,
    ].filter((id) => !oldVulnerabilityIds.has(id));

    const resolvedVulnerabilities = [
      ...oldVulnerabilityIds,
    ].filter((id) => !newVulnerabilityIds.has(id));

    return Response.json({
      success: true,
      projectName: oldScan.projectName,
      oldScan: {
        id: oldScan.id,
        createdAt: oldScan.createdAt,
        totalPackages: oldScan.totalPackages,
        vulnerabilityCount: oldScan.vulnerabilityCount,
      },
      newScan: {
        id: newScan.id,
        createdAt: newScan.createdAt,
        totalPackages: newScan.totalPackages,
        vulnerabilityCount: newScan.vulnerabilityCount,
      },
      changes: {
        added,
        removed,
        versionChanged,
        newlyDiscoveredVulnerabilities,
        resolvedVulnerabilities,
      },
      summary: {
        added: added.length,
        removed: removed.length,
        versionChanged: versionChanged.length,
        newlyDiscoveredVulnerabilities:
          newlyDiscoveredVulnerabilities.length,
        resolvedVulnerabilities: resolvedVulnerabilities.length,
      },
    });
  } catch (error) {
    console.error("Scan comparison failed:", error);

    return Response.json(
      {
        success: false,
        error: "Unable to compare scans.",
      },
      { status: 500 }
    );
  }
}
