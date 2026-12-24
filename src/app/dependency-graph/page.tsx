export default function DependencyGraphPage() {
  return (
    <main className="min-h-screen bg-slate-950 p-8 text-white">
      <h1 className="text-3xl font-bold text-cyan-400">
        DepGuard Dependency Graph
      </h1>

      <p className="mt-3 text-slate-400">
        Upload your package-lock.json and run a scan to view
        your actual dependency graph.
      </p>

      <a
        href="/upload"
        className="mt-6 inline-block rounded-lg bg-cyan-500 px-5 py-3 font-semibold text-slate-950"
      >
        Go to Security Scan
      </a>
    </main>
  );
}