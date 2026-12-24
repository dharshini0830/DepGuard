
import { prisma } from "@/lib/prisma";

export async function GET(
  request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;
    const scanId = Number(id);

    if (!Number.isInteger(scanId) || scanId <= 0) {
      return Response.json(
        {
          success: false,
          error: "Invalid scan ID.",
        },
        { status: 400 }
      );
    }

    const scan = await prisma.scan.findUnique({
      where: {
        id: scanId,
      },
    });

    if (!scan) {
      return Response.json(
        {
          success: false,
          error: "Scan not found.",
        },
        { status: 404 }
      );
    }

    return Response.json({
      success: true,
      scan,
    });

  } catch (error) {
    console.error("Unable to retrieve scan details:", error);

    return Response.json(
      {
        success: false,
        error: "Unable to retrieve scan details.",
      },
      { status: 500 }
    );
  }
}
