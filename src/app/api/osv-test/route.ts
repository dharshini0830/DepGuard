
import { queryOsv } from "../../../lib/osv";

export async function POST(request: Request) {
  try {
    const body = await request.json();

    const packageName = body.packageName;
    const version = body.version;

    if (
      typeof packageName !== "string" ||
      typeof version !== "string" ||
      !packageName.trim() ||
      !version.trim()
    ) {
      return Response.json(
        { error: "Package name and version are required." },
        { status: 400 }
      );
    }

    const vulnerabilities = await queryOsv(
      packageName,
      version
    );

    return Response.json({
      success: true,
      packageName,
      version,
      vulnerabilityCount: vulnerabilities.length,
      vulnerabilities,
    });
  } catch (error) {
    console.error("OSV test error:", error);

    return Response.json(
      { error: "Unable to query OSV database." },
      { status: 500 }
    );
  }
}
