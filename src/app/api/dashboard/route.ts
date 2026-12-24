
import { prisma } from "@/lib/prisma";
import {
  getSeverity,
  OsvVulnerability,
} from "@/lib/osv";

export async function GET() {
  try {
    const scans = await prisma.scan.findMany({
      select: {
        packages: true,
      },
    });

    const severityCounts = {
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
      Unknown: 0,
    };

    for (const scan of scans) {
      const packages = scan.packages as {
        vulnerabilities?: OsvVulnerability[];
      }[];

      for (const pkg of packages) {
        for (const vulnerability of pkg.vulnerabilities || []) {
          const severity = getSeverity(vulnerability);

          severityCounts[severity]++;
        }
      }
    }

    return Response.json({
      success: true,
      severityCounts,
    });

  } catch (error) {
    console.error(
      "Dashboard severity calculation failed:",
      error
    );

    return Response.json(
      {
        success: false,
        error: "Unable to calculate vulnerability severity.",
      },
      { status: 500 }
    );
  }
}
