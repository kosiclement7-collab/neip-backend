# neip-backend
Node.js and Express API for Nigeria Energy Intelligence Platform

Nigeria Energy Intelligence Platform (NEIP)

1. Project Overview

The Nigeria Energy Intelligence Platform (NEIP) is a web-based energy data intelligence dashboard designed to demonstrate how electricity access, grid reliability, clean cooking access, and energy infrastructure projects can be explored across Nigeria's 36 states and the Federal Capital Territory.

The platform provides interactive visualisations, state-level analysis, energy project information, data quality monitoring, and an administrative dataset management system.

Important data notice: The current demonstration dataset contains synthetic illustrative data. It is not official Nigerian government statistics and should not be used for policy decisions.

2. Core Objectives

- Present energy indicators across Nigerian states.
- Visualise geographic differences in energy access.
- Support comparisons between states.
- Provide information about energy infrastructure projects.
- Enable administrators to upload and manage datasets.
- Maintain an audit trail of dataset uploads.
- Monitor data quality and completeness.

3. Technology Stack

Component| Technology
Frontend| React
Backend| Node.js and Express
Database| Supabase PostgreSQL
Authentication| Supabase Auth
Mapping| Leaflet
Geographic data| GeoJSON
Hosting| Vercel
Frontend development| CodePen

4. Main Features

Interactive Dashboard

- Energy access indicators.
- Grid reliability statistics.
- Clean cooking access statistics.
- State-level rankings.
- Interactive charts.

Geographic Intelligence

- Interactive map of Nigeria.
- State boundary visualisation.
- Choropleth mapping.
- Dynamic indicator selection.
- Clickable state profiles.

State Analysis

- Individual state profiles.
- State-to-state comparisons.
- Indicator breakdowns.
- CSV exports.

Energy Projects

- Energy infrastructure project records.
- Project coverage information.
- State-level project exploration.

Data Quality and Coverage

- Overall data completeness.
- Indicator completeness.
- State coverage.
- Data validation monitoring.

Administrative Data Management

- Administrator authentication.
- CSV dataset uploads.
- Upload validation.
- Upload audit trail.
- Accepted and rejected row reporting.
- Session management and logout.

5. Security

The backend implements:

- Authenticated administrator access.
- Role-based access control.
- Server-side session validation.
- Session revocation on logout.
- Protected administrative endpoints.
- CSV file type and size validation.
- Restricted database access through Row Level Security policies.

The Supabase service-role key must remain on the backend and must never be exposed in frontend code.

6. Data Methodology

The current dataset is synthetic demonstration data created to demonstrate the platform's analytical and visualisation capabilities.

All demonstration indicators should be interpreted as illustrative rather than official measurements.

Future versions can incorporate verified datasets from authoritative Nigerian energy-sector sources.

7. Deployment

The backend is deployed on Vercel.

Backend URL:
https://neip-backend.vercel.app

Health endpoint:
https://neip-backend.vercel.app/api/health

The frontend is currently hosted through CodePen.

8. Limitations and Future Improvements

- Integrate verified official Nigerian energy datasets.
- Expand historical reporting and trend analysis.
- Implement PostGIS-based spatial queries.
- Introduce more advanced geospatial analytics.
- Improve automated dataset validation.
- Add additional administrative reporting tools.

9. Project Status

NEIP is a working prototype demonstrating an integrated energy intelligence dashboard, geographic visualisation, database connectivity, data management, and administrative security.

Project classification: Demonstration prototype.

## 10. Local Setup

### Requirements
- Node.js
- npm
- Supabase project

### Backend Installation

1. Clone the repository.
2. Navigate to the backend directory.
3. Install dependencies:

```bash
npm install
```

4. Configure the environment variables using `.env.example`.
5. Start the backend using the configured start script:

```bash
npm start
```

### Deployment

The backend is deployed on Vercel. Configure the required environment variables in Vercel before deployment.

The frontend is currently hosted through CodePen.
