
"use client";

import { useState } from "react";

import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  type Node,
  type Edge,
} from "@xyflow/react";

import "@xyflow/react/dist/style.css";

type DependencyPackage = {
  name: string;
  version: string;
  dependencyType: "Direct" | "Transitive";
  path: string;
  vulnerabilities: { id: string }[];
  dependencyRelationships: {
    name: string;
    path: string | null;
  }[];
};

type DependencyGraphProps = {
  packages: DependencyPackage[];
  projectName: string;
};

export default function DependencyGraph({
  packages,
  projectName,
}: DependencyGraphProps) {
  const [selectedPackage, setSelectedPackage] =
    useState<DependencyPackage | null>(null);

  const nodes: Node[] = [
    {
      id: "project-root",
      position: { x: 400, y: 0 },
      data: { label: projectName },
      style: {
        background: "#0891b2",
        color: "white",
        border: "2px solid #22d3ee",
        borderRadius: "8px",
        padding: "12px",
        width: 200,
        textAlign: "center",
      },
    },

    ...packages.map((pkg, index) => ({
      id: pkg.path,
      position: {
        x: (index % 4) * 260,
        y: 150 + Math.floor(index / 4) * 150,
      },
      data: {
        label: (
          <div className="flex flex-col gap-1">
            <span>
              {pkg.name}@{pkg.version}
            </span>

            <span className="text-xs opacity-80">
              {pkg.dependencyType} Dependency
            </span>

            {pkg.vulnerabilities.length > 0 && (
              <span className="text-xs font-semibold text-red-300">
                ⚠ {pkg.vulnerabilities.length} Vulnerabilities
              </span>
            )}
          </div>
        ),
      },
      style: {
        background:
          pkg.vulnerabilities.length > 0
            ? "#7f1d1d"
            : pkg.dependencyType === "Direct"
              ? "#164e63"
              : "#1e293b",
        color: "white",
        border:
          pkg.vulnerabilities.length > 0
            ? "2px solid #ef4444"
            : pkg.dependencyType === "Direct"
              ? "2px solid #22d3ee"
              : "1px solid #64748b",
        borderRadius: "8px",
        padding: "12px",
        width: 220,
        fontSize: "12px",
      },
    })),
  ];

  const edges: Edge[] = [
    ...packages
      .filter((pkg) => pkg.dependencyType === "Direct")
      .map((pkg) => ({
        id: `root-${pkg.path}`,
        source: "project-root",
        target: pkg.path,
        animated: false,
      })),

    ...packages.flatMap((pkg) =>
      pkg.dependencyRelationships
        .filter(
          (dependency) =>
            dependency.path !== null &&
            packages.some(
              (target) => target.path === dependency.path
            )
        )
        .map((dependency) => ({
          id: `${pkg.path}-${dependency.path}`,
          source: pkg.path,
          target: dependency.path as string,
          animated: false,
        }))
    ),
  ];

  return (
    <div className="w-full rounded-xl border border-slate-700 bg-slate-950 p-2">

      {/* Dependency Graph */}
      <div className="h-[650px] w-full">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          fitViewOptions={{ padding: 0.2 }}
          onNodeClick={(_, node) => {
            const selected = packages.find(
              (pkg) => pkg.path === node.id
            );

            setSelectedPackage(selected ?? null);
          }}
        >
          <Background />
          <Controls />
          <MiniMap />
        </ReactFlow>
      </div>

      {/* Selected Package Details */}
      {selectedPackage && (
        <div className="mt-4 rounded-xl border border-cyan-500/40 bg-slate-900 p-5 text-white">
          <div className="flex items-center justify-between">
            <h3 className="text-lg font-semibold text-cyan-400">
              Package Details
            </h3>

            <button
              onClick={() => setSelectedPackage(null)}
              className="rounded bg-slate-700 px-3 py-1 text-sm hover:bg-slate-600"
            >
              Close
            </button>
          </div>

          <p className="mt-3">
            <strong>Package:</strong> {selectedPackage.name}
          </p>

          <p>
            <strong>Version:</strong> {selectedPackage.version}
          </p>

          <p>
            <strong>Type:</strong> {selectedPackage.dependencyType}
          </p>

          <p>
            <strong>Vulnerabilities:</strong>{" "}
            {selectedPackage.vulnerabilities.length}
          </p>

          <p className="mt-2 break-all text-sm text-slate-400">
            <strong>Path:</strong> {selectedPackage.path}
          </p>

          {selectedPackage.vulnerabilities.length > 0 && (
            <div className="mt-3">
              <strong className="text-red-400">
                Vulnerability IDs:
              </strong>

              <ul className="mt-2 list-inside list-disc">
                {selectedPackage.vulnerabilities.map(
                  (vulnerability) => (
                    <li key={vulnerability.id}>
                      {vulnerability.id}
                    </li>
                  )
                )}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
