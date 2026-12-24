

export type OsvVulnerability = {
  id: string;
  summary?: string;
  details?: string;
  modified?: string;
  published?: string;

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
};


type OsvBatchResponse = {
  results: {
    vulns?: {
      id: string;
      modified?: string;
    }[];
  }[];
};

export function getFixedVersions(
  vulnerability: OsvVulnerability
): string[] {
  const fixedVersions = new Set<string>();

  for (const affectedPackage of vulnerability.affected || []) {
    for (const range of affectedPackage.ranges || []) {
      for (const event of range.events) {
        if (event.fixed) {
          fixedVersions.add(event.fixed);
        }
      }
    }
  }

  return Array.from(fixedVersions);
}

export function getRemediationRecommendation(
  vulnerability: OsvVulnerability
): string {
  const fixedVersions = getFixedVersions(vulnerability);

  if (fixedVersions.length === 0) {
    return "No fixed version is currently available. Monitor the security advisory for updates and consider removing or replacing the vulnerable package if necessary.";
  }

  return `Upgrade to a fixed version: ${fixedVersions.join(
    " or "
  )}. Review compatibility and test your application after upgrading.`;
}

function calculateCvss31(vector: string): number | null {
  const parts = vector.split("/");
  const metrics: Record<string, string> = {};

  if (parts[0] !== "CVSS:3.1") {
    return null;
  }

  for (const part of parts.slice(1)) {
    const [key, value] = part.split(":");

    if (!key || !value) {
      return null;
    }

    metrics[key] = value;
  }

  const required = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];

  if (required.some((key) => !metrics[key])) {
    return null;
  }

  const avValues: Record<string, number> = {
    N: 0.85,
    A: 0.62,
    L: 0.55,
    P: 0.2,
  };

  const acValues: Record<string, number> = {
    L: 0.77,
    H: 0.44,
  };

  const uiValues: Record<string, number> = {
    N: 0.85,
    R: 0.62,
  };

  const impactValues: Record<string, number> = {
    H: 0.56,
    L: 0.22,
    N: 0,
  };

  const av = avValues[metrics.AV];
  const ac = acValues[metrics.AC];
  const ui = uiValues[metrics.UI];

  const prValues =
    metrics.S === "U"
      ? { N: 0.85, L: 0.62, H: 0.27 }
      : metrics.S === "C"
      ? { N: 0.85, L: 0.68, H: 0.5 }
      : null;

  const pr = prValues?.[metrics.PR as "N" | "L" | "H"];

  const c = impactValues[metrics.C];
  const i = impactValues[metrics.I];
  const a = impactValues[metrics.A];

  if (
    [av, ac, ui, pr, c, i, a].some(
      (value) => value === undefined
    ) ||
    !["U", "C"].includes(metrics.S)
  ) {
    return null;
  }

  const impactSubScore =
    1 - (1 - c!) * (1 - i!) * (1 - a!);

  const impact =
    metrics.S === "U"
      ? 6.42 * impactSubScore
      : 7.52 * (impactSubScore - 0.029) -
        3.25 * Math.pow(impactSubScore - 0.02, 15);

  if (impact <= 0) {
    return 0;
  }

  const exploitability =
    8.22 * av! * ac! * pr! * ui!;

  const baseScore =
    metrics.S === "U"
      ? Math.min(impact + exploitability, 10)
      : Math.min(1.08 * (impact + exploitability), 10);

  return Math.ceil(baseScore * 10 - 0.000001) / 10;
}

export function getCvssScore(
  vulnerability: OsvVulnerability
): number | null {
  const scores = (vulnerability.severity || [])
    .map((item) => item.score.trim())
    .map((score) => {
      if (/^(10(\.0+)?|[0-9](\.\d+)?)$/.test(score)) {
        const numericScore = Number(score);

        return numericScore >= 0 && numericScore <= 10
          ? numericScore
          : null;
      }

      return calculateCvss31(score);
    })
    .filter((score): score is number => score !== null);

  if (scores.length === 0) {
    return null;
  }

  return Math.max(...scores);
}



export type VulnerabilitySeverity =
  | "Critical"
  | "High"
  | "Medium"
  | "Low"
  | "Unknown";

export function getSeverity(
  vulnerability: OsvVulnerability
): VulnerabilitySeverity {
  const score = getCvssScore(vulnerability);

  if (score === null) {
    return "Unknown";
  }

  if (score >= 9.0) return "Critical";
  if (score >= 7.0) return "High";
  if (score >= 4.0) return "Medium";
  if (score > 0) return "Low";

  return "Unknown";
}


export function getRiskPriority(
  vulnerability: OsvVulnerability
): number {
  const severity = getSeverity(vulnerability);

  const priorityScores: Record<VulnerabilitySeverity, number> = {
    Critical: 100,
    High: 75,
    Medium: 50,
    Low: 25,
    Unknown: 10,
  };

  return priorityScores[severity];
}


export async function queryOsv(
  packageName: string,
  version: string
): Promise<OsvVulnerability[]> {
    let response: Response | undefined;

    for (let attempt = 1; attempt <= 3; attempt++) {
    try {
        response = await fetch(
        "https://api.osv.dev/v1/query",
        {
            method: "POST",
            headers: {
            "Content-Type": "application/json",
            },
            body: JSON.stringify({
            package: {
                name: packageName,
                ecosystem: "npm",
            },
            version: version,
            }),
            cache: "no-store",
            signal: AbortSignal.timeout(20000),
        }
        );

        break;
    } catch (error) {
        console.error(
        `OSV request attempt ${attempt} failed for ${packageName}:`,
        error
        );

        if (attempt === 3) {
        throw error;
        }

        await new Promise((resolve) =>
        setTimeout(resolve, attempt * 1000)
        );
    }
    }

if (!response || !response.ok) {
  throw new Error(
    `OSV API request failed: ${response?.status ?? "No response"}`
  );
}

  if (!response.ok) {
    throw new Error(
      `OSV API request failed: ${response.status}`
    );
  }

  const data = (await response.json()) as {
    vulns?: OsvVulnerability[];
  };

async function fetchWithRetry(
  url: string,
  options: RequestInit,
  maxAttempts = 3
): Promise<Response> {
  let lastError: unknown;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const response = await fetch(url, {
        ...options,
        signal: AbortSignal.timeout(20000),
      });

      // Retry temporary server and rate-limit errors.
      if (
        (response.status === 429 || response.status >= 500) &&
        attempt < maxAttempts
      ) {
        await new Promise((resolve) =>
          setTimeout(resolve, attempt * 1000)
        );
        continue;
      }

      return response;
    } catch (error) {
      lastError = error;

      if (attempt === maxAttempts) {
        throw error;
      }

      await new Promise((resolve) =>
        setTimeout(resolve, attempt * 1000)
      );
    }
  }

  throw lastError instanceof Error
    ? lastError
    : new Error("OSV request failed after retries.");
}

  return data.vulns || [];
}


async function fetchWithRetry(
  url: string,
  options: RequestInit,
  maxAttempts = 3
): Promise<Response> {
  let lastError: unknown;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const response = await fetch(url, {
        ...options,
        signal: AbortSignal.timeout(20000),
      });

      // Retry temporary server and rate-limit errors.
      if (
        (response.status === 429 || response.status >= 500) &&
        attempt < maxAttempts
      ) {
        await new Promise((resolve) =>
          setTimeout(resolve, attempt * 1000)
        );
        continue;
      }

      return response;
    } catch (error) {
      lastError = error;

      if (attempt === maxAttempts) {
        throw error;
      }

      await new Promise((resolve) =>
        setTimeout(resolve, attempt * 1000)
      );
    }
  }

  throw lastError instanceof Error
    ? lastError
    : new Error("OSV request failed after retries.");
}

export type OsvBatchResult = {
  vulnerabilities: OsvVulnerability[];
  failedAdvisoryIds: string[];
};

export async function queryOsvBatch(
  packages: {
    name: string;
    version: string;
  }[]
): Promise<OsvBatchResult[]> {
  if (packages.length === 0) {
    return [];
  }

  if (packages.length > 1000) {
    throw new Error(
      "OSV batch API supports up to 1000 queries per request."
    );
  }

  // Step 1: Send package queries to OSV.
  const response = await fetchWithRetry(
    "https://api.osv.dev/v1/querybatch",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        queries: packages.map((pkg) => ({
          package: {
            name: pkg.name,
            ecosystem: "npm",
          },
          version: pkg.version,
        })),
      }),
      cache: "no-store",
    },
    3
  );

  if (!response.ok) {
    throw new Error(
      `OSV batch request failed: ${response.status}`
    );
  }

  const data =
    (await response.json()) as OsvBatchResponse;

  if (
    !Array.isArray(data.results) ||
    data.results.length !== packages.length
  ) {
    throw new Error("Invalid OSV batch response.");
  }

  // Step 2: Collect unique advisory IDs.
  const vulnerabilityIds = [
    ...new Set(
      data.results.flatMap((result) =>
        (result.vulns || []).map((vuln) => vuln.id)
      )
    ),
  ];

  // Step 3: Store successful and failed advisory lookups.
  const vulnerabilityMap = new Map<
    string,
    OsvVulnerability
  >();

  const failedIds = new Set<string>();

  const detailConcurrency = 5;

  for (
    let i = 0;
    i < vulnerabilityIds.length;
    i += detailConcurrency
  ) {
    const idBatch = vulnerabilityIds.slice(
      i,
      i + detailConcurrency
    );

    const results = await Promise.allSettled(
      idBatch.map(async (id) => {
        const detailResponse = await fetchWithRetry(
          `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`,
          {
            method: "GET",
            cache: "no-store",
          },
          3
        );

        if (!detailResponse.ok) {
          throw new Error(
            `Failed to retrieve advisory ${id}: ${detailResponse.status}`
          );
        }

        return (
          await detailResponse.json()
        ) as OsvVulnerability;
      })
    );

    results.forEach((result, index) => {
      const id = idBatch[index];

      if (result.status === "fulfilled") {
        vulnerabilityMap.set(
          id,
          result.value
        );
      } else {
        failedIds.add(id);
        console.error(
          `Failed to retrieve advisory ${id}:`,
          result.reason
        );
      }
    });
  }

  // Step 4: Return results separately for each package.
  return data.results.map((result) => {
    const packageIds = (result.vulns || []).map(
      (vuln) => vuln.id
    );

    const vulnerabilities = packageIds
      .map((id) => vulnerabilityMap.get(id))
      .filter(
        (
          vulnerability
        ): vulnerability is OsvVulnerability =>
          vulnerability !== undefined
      );

    const failedAdvisoryIds = packageIds.filter(
      (id) => failedIds.has(id)
    );

    return {
      vulnerabilities,
      failedAdvisoryIds,
    };
  });
}
