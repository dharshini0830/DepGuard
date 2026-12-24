
import {
  queryOsvBatch,
  OsvVulnerability,
  getFixedVersions,
} from "@/lib/osv";

import { prisma } from "@/lib/prisma";

type DependencyPackage = {
  name: string;
  version: string;
  hasValidVersion: boolean;
  scanStatus: "Completed" | "Failed" | "Skipped";
  scanError?: string;
  vulnerabilities: OsvVulnerability[];
  dependencyType: "Direct" | "Transitive";
  path: string;
  dependencies: string[];
  dependencyRelationships: {
    name: string;
    path: string | null;
  }[];
};

type LockfilePackage = {
  name?: string;
  version?: string;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
};

type NpmLockfile = {
  name?: string;
  lockfileVersion: number;
  packages: Record<string, LockfilePackage>;
};

// Find the installed path of a dependency
function resolveDependencyPath(
  parentPath: string,
  dependencyName: string,
  packagePaths: Set<string>
): string | null {
  let currentPath = parentPath;

  while (currentPath) {
    const candidate = `${currentPath}/node_modules/${dependencyName}`;

    if (packagePaths.has(candidate)) {
      return candidate;
    }

    const markerIndex = currentPath.lastIndexOf(
      "/node_modules/"
    );

    if (markerIndex === -1) {
      break;
    }

    currentPath = currentPath.substring(0, markerIndex);
  }

  const rootCandidate = `node_modules/${dependencyName}`;

  return packagePaths.has(rootCandidate)
    ? rootCandidate
    : null;
}

export async function POST(request: Request) {
  try {
    // 1. Receive uploaded file
    const formData = await request.formData();
    const file = formData.get("file");

    if (!(file instanceof File)) {
      return Response.json(
        { error: "No file uploaded." },
        { status: 400 }
      );
    }

    // 2. Validate file size
    if (file.size > 5 * 1024 * 1024) {
      return Response.json(
        { error: "File exceeds the 5 MB limit." },
        { status: 400 }
      );
    }

    // 3. Read and parse JSON
    const text = await file.text();
    const lockfile = JSON.parse(text) as NpmLockfile;

    // 4. Validate package-lock.json structure
    if (
      typeof lockfile.lockfileVersion !== "number" ||
      !lockfile.packages ||
      typeof lockfile.packages !== "object" ||
      Array.isArray(lockfile.packages)
    ) {
      return Response.json(
        {
          error: "Invalid package-lock.json structure.",
        },
        { status: 400 }
      );
    }

    // 5. Get root project information
    const root = lockfile.packages[""] || {};

    const directDependencies = {
      ...root.dependencies,
      ...root.devDependencies,
      ...root.optionalDependencies,
    };

    // 6. Collect all installed package paths
    const packagePaths = new Set<string>(
      Object.keys(lockfile.packages).filter(
        (path) => path !== ""
      )
    );

    // 7. Extract package information and relationships
    const packages: DependencyPackage[] = Object.entries(
      lockfile.packages
    )
      .filter(([path]) => path !== "")
      .map(([path, details]) => {
        const marker = "node_modules/";
        const index = path.lastIndexOf(marker);

        const name =
          details.name ||
          (index >= 0
            ? path.substring(index + marker.length)
            : path);

        const isDirect =
          path === `node_modules/${name}` &&
          Object.prototype.hasOwnProperty.call(
            directDependencies,
            name
          );

        const dependencies = [
          ...new Set([
            ...Object.keys(details.dependencies || {}),
            ...Object.keys(
              details.optionalDependencies || {}
            ),
          ]),
        ];

        const dependencyRelationships =
          dependencies.map((dependencyName) => ({
            name: dependencyName,
            path: resolveDependencyPath(
              path,
              dependencyName,
              packagePaths
            ),
          }));

        return {
          name,
          version: details.version || "Unknown",
          hasValidVersion: Boolean(details.version),

          scanStatus: details.version
            ? "Failed"
            : "Skipped",

          vulnerabilities: [],
          dependencyType: isDirect
            ? "Direct"
            : "Transitive",

          path,
          dependencies,
          dependencyRelationships,
        };
      });

    // 8. Check packages against OSV database
    const validPackages = packages.filter(
      (pkg) => pkg.hasValidVersion
    );

    for (const pkg of packages) {
      if (!pkg.hasValidVersion) {
        pkg.scanStatus = "Skipped";
      }
    }

    const batchLimit = 1000;

    for (
      let i = 0;
      i < validPackages.length;
      i += batchLimit
    ) {
      const batch = validPackages.slice(
        i,
        i + batchLimit
      );

      try {
        const queries = batch.map((pkg) => ({
          name: pkg.name,
          version: pkg.version,
        }));

        const vulnerabilityResults =
          await queryOsvBatch(queries);

        batch.forEach((pkg, index) => {
          const result = vulnerabilityResults[index];

          pkg.vulnerabilities =
            result.vulnerabilities;

          if (result.failedAdvisoryIds.length > 0) {
            pkg.scanStatus = "Failed";

            pkg.scanError =
              `Unable to retrieve details for advisory IDs: ${
                result.failedAdvisoryIds.join(", ")
              }`;
          } else {
            pkg.scanStatus = "Completed";
            pkg.scanError = undefined;
          }
        });

      } catch (error) {
        console.error(
          "OSV batch scan failed:",
          error
        );

        for (const pkg of batch) {
          pkg.vulnerabilities = [];
          pkg.scanStatus = "Failed";

          pkg.scanError =
            error instanceof Error
              ? error.message
              : "Unknown OSV batch lookup error";
        }
      }

      console.log(
        `OSV scan progress: ${Math.min(
          i + batch.length,
          validPackages.length
        )}/${validPackages.length}`
      );
    }

    // 9. Extract fixed versions
    for (const pkg of packages) {
      for (const vulnerability of pkg.vulnerabilities) {
        const fixedVersions =
          getFixedVersions(vulnerability);

        console.log(
          `${pkg.name}@${pkg.version}`,
          vulnerability.id,
          "Fixed versions:",
          fixedVersions
        );
      }
    }

    // 10. Calculate scan summary
    const projectName =
      root.name || "Uploaded Node.js Project";

    const directCount = packages.filter(
      (pkg) => pkg.dependencyType === "Direct"
    ).length;

    const transitiveCount = packages.filter(
      (pkg) => pkg.dependencyType === "Transitive"
    ).length;

    const vulnerabilityCount = packages.reduce(
      (total, pkg) => total + pkg.vulnerabilities.length,
      0
    );

    const completedPackages = packages.filter(
      (pkg) => pkg.scanStatus === "Completed"
    ).length;

    const failedPackages = packages.filter(
      (pkg) => pkg.scanStatus === "Failed"
    ).length;

    const skippedPackages = packages.filter(
      (pkg) => pkg.scanStatus === "Skipped"
    ).length;

    // 11. Save scan results in MySQL
    const savedScan = await prisma.scan.create({
      data: {
        projectName,
        lockfileVersion: lockfile.lockfileVersion,
        totalPackages: packages.length,
        directDependencies: directCount,
        transitiveDependencies: transitiveCount,
        vulnerabilityCount,
        completedPackages,
        failedPackages,
        skippedPackages,
        packages: JSON.parse(JSON.stringify(packages)),
      },
    });

    // 12. Return analysis results
    return Response.json({
      success: true,
      scanId: savedScan.id,
      projectName,
      lockfileVersion: lockfile.lockfileVersion,
      totalPackages: packages.length,
      directCount,
      transitiveCount,
      vulnerabilityCount,
      completedPackages,
      failedPackages,
      skippedPackages,
      packages,
    });

  } catch (error) {
    console.error(
      "Dependency parsing or database error:",
      error
    );

    return Response.json(
      {
        error:
          "Unable to process the uploaded lockfile or save scan results.",
      },
      { status: 500 }
    );
  }
}
