
export type SbomPackage = {
  name: string;
  version: string;
  dependencyType: "Direct" | "Transitive";
  path: string;
  dependencies: string[];
  dependencyRelationships: {
    name: string;
    path: string | null;
  }[];
};

export type SbomInput = {
  projectName: string;
  packages: SbomPackage[];
};

export function generateSbom(data: SbomInput) {
  const rootRef = `application-${data.projectName}`;

  const components = data.packages.map((pkg) => ({
    type: "library",
    "bom-ref": pkg.path,
    name: pkg.name,
    version: pkg.version,
    purl: `pkg:npm/${pkg.name
      .split("/")
      .map((part) =>
        part.startsWith("@")
          ? `%40${part.slice(1)}`
          : encodeURIComponent(part)
      )
      .join("/") }@${encodeURIComponent(pkg.version)}`,
    properties: [
      {
        name: "depguard:dependencyType",
        value: pkg.dependencyType,
      },
      {
        name: "depguard:installPath",
        value: pkg.path,
      },
    ],
  }));

  const dependencies = [
    {
      ref: rootRef,
      dependsOn: data.packages
        .filter((pkg) => pkg.dependencyType === "Direct")
        .map((pkg) => pkg.path),
    },

    ...data.packages.map((pkg) => ({
      ref: pkg.path,
      dependsOn: pkg.dependencyRelationships
        .filter(
          (relationship) =>
            relationship.path !== null &&
            data.packages.some(
              (target) => target.path === relationship.path
            )
        )
        .map((relationship) => relationship.path as string),
    })),
  ];

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,

    metadata: {
      component: {
        type: "application",
        "bom-ref": rootRef,
        name: data.projectName,
      },
    },

    components,
    dependencies,
  };
}
