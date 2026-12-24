# DepGuard – Software Dependency Security Platform

## Overview
DepGuard is a web-based software dependency security platform that scans project dependencies to identify known security vulnerabilities. It helps developers understand dependency risks, explore package relationships, and identify safer package versions.

## Problem Statement
Modern software applications rely on multiple third-party packages. Vulnerabilities in direct and transitive dependencies can expose applications to security risks. Manually checking every package is time-consuming and difficult.

DepGuard simplifies this process by automating dependency analysis and vulnerability detection.

## Key Features
- **Dependency Scanning:** Upload a `package-lock.json` file to analyze project dependencies.
- **Direct and Transitive Analysis:** Identify direct and nested dependencies.
- **Vulnerability Detection:** Retrieve known security advisories using the OSV API.
- **Severity Analysis:** Display vulnerability severity, CVSS scores, and risk priorities.
- **Remediation Guidance:** Show recommended fixed versions.
- **Dependency Graph:** Visualize package relationships interactively.
- **Scan History:** Store and review previous scans.
- **Scan Comparison:** Compare scans to identify dependency and vulnerability changes.
- **SBOM Generation:** Export a CycloneDX 1.6 Software Bill of Materials.
- **Security Reports:** Export scan reports in CSV and PDF formats.
- **Dashboard:** View package statistics and vulnerability summaries.

## Technology Stack

| Category | Technology |
|---|---|
| Frontend | Next.js, React, TypeScript |
| Styling | Tailwind CSS |
| Backend | Next.js API Routes |
| Database | MySQL |
| ORM | Prisma |
| Vulnerability Database | OSV API |
| Dependency Visualization | React Flow |
| SBOM Standard | CycloneDX 1.6 |
| Reports | CSV, PDF |

## Project Structure

```text
frontend/
├── prisma/
│   ├── migrations/
│   └── schema.prisma
├── src/
│   ├── app/
│   │   ├── api/
│   │   ├── compare/
│   │   ├── dependency-graph/
│   │   ├── history/
│   │   ├── upload/
│   │   ├── layout.tsx
│   │   └── page.tsx
│   ├── components/
│   └── lib/
├── prisma.config.ts
├── package.json
└── README.md
```

## Installation and Setup

### Prerequisites
- Node.js
- npm
- MySQL
- Git

### 1. Clone the repository

```bash
git clone https://github.com/dharshini0830/DepGuard.git
cd DepGuard
```

### 2. Install dependencies

```bash
npm install
```

### 3. Configure environment variables

Create a `.env` file in the project root directory.

Add your MySQL connection string:

```env
DATABASE_URL="mysql://USERNAME:PASSWORD@localhost:3306/depguard_db"
```

Replace `USERNAME` and `PASSWORD` with your MySQL credentials.

Make sure the database `depguard_db` exists before running migrations.

**Security note:** Never upload your `.env` file or database credentials to GitHub.

### 4. Set up the database

Run the Prisma migrations:

```bash
npx prisma migrate deploy
npx prisma generate
```

### 5. Start the development server

```bash
npm run dev
```

Open `http://localhost:3000` in your browser.

## Application Screenshots

### 1. Dashboard
![DepGuard Dashboard](screenshots/dashboard.png)

### 2. New Dependency Scan
![New Scan](screenshots/newscan.png)

### 3. Vulnerability Scan Results
![Scan Results](screenshots/scanresult.png)

### 4. Dependency Graph
![Dependency Graph](screenshots/graph.png)

### 5. Scan History
![Scan History](screenshots/scanhistory.png)

## System Architecture

```mermaid
flowchart TD
    A["Developer"] --> B["Next.js Frontend"]
    B --> C["Upload package-lock.json"]
    C --> D["Next.js API Routes"]

    D --> E["Dependency Parser"]
    E --> F["Direct & Transitive Dependencies"]

    F --> G["OSV API"]
    G --> H["Vulnerability Analysis"]

    H --> I["Severity & CVSS Assessment"]
    I --> J["Remediation Recommendations"]

    D <--> K["Prisma ORM"]
    K <--> L[("MySQL Database")]

    J --> M["Security Dashboard"]
    J --> N["Dependency Graph"]
    J --> O["Scan History & Comparison"]
    J --> P["CSV / PDF Reports"]
    J --> Q["CycloneDX SBOM"]
``` 



## How It Works

1. Upload a project's `package-lock.json`.
2. DepGuard extracts package names and versions.
3. Dependencies are analyzed as direct and transitive packages.
4. Package information is checked against the OSV vulnerability database.
5. Vulnerabilities are classified by severity and risk.
6. Fixed versions and remediation recommendations are displayed.
7. Scan results are saved for history and comparison.
8. Users can visualize dependencies and export security reports.

## Future Enhancements
- Support for additional package ecosystems.
- Automated continuous dependency monitoring.
- CI/CD pipeline integration.
- Advanced vulnerability prioritization.
- Automated remediation suggestions.

## Disclaimer
DepGuard uses publicly available vulnerability information from OSV. A scan with no reported vulnerabilities does not guarantee that a project is completely secure.

## Author
Developed as a software security project focused on dependency analysis and vulnerability detection.