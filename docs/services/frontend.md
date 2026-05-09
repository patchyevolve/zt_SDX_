# Frontend: Enterprise Security Visualization Report

## 1. Overview
The **ZT-SDX Frontend** is a high-performance, React-based operational interface designed for SOC (Security Operations Center) analysts and organizational administrators. It provides a unified "Command Center" for identity management, secure data exchange, and AI-driven threat intelligence. The UI is built with a focus on **Information Density**, **Visual Hierarchy**, and **Frictionless Security**.

## 2. Design Philosophy: The "Command Center" Aesthetic
Unlike standard consumer applications, the ZT-SDX dashboard follows enterprise design principles:
- **High-Density Data**: Tables and cards are optimized to show critical security metadata (Risk Scores, Encryption Status, Hash Blocks) at a glance.
- **Visual Urgency**: A severity-based color palette (Slate/Blue/Zinc for normal, Amber/Red for threats) ensures that critical anomalies are immediately recognizable.
- **Glassmorphism & Depth**: Subtle background blurs and layered shadows create a modern, high-tech aesthetic that matches the system's AI-driven core.

## 3. Core Functional Modules

### 3.1 Security Command Center (Dashboard)
The primary entry point for all users:
- **System Pulse**: Real-time operational status of the IDS Engine, Risk Scorer, and Audit Chain.
- **Magnitude Indicators**: Polished stat cards showing managed assets, active threats, and the user's personal risk index.
- **Asset Activity**: A high-level view of recent file operations with integrated encryption indicators.

### 3.2 Threat Intelligence Feed (Alerts)
A dedicated environment for incident response:
- **Severity Segmentation**: Instant filtering by CRITICAL, HIGH, MEDIUM, and LOW threat levels.
- **Forensic Deep-Dive**: Expandable alert items provide detailed metadata including Trace IDs, Source Vectors (IP), and automated system recommendations.
- **Searchable Telemetry**: Full-text search across all alert attributes for rapid incident correlation.

### 3.3 Immutable Audit Explorer
The interface for the system's cryptographically chained log:
- **Integrity Banner**: A persistent visual indicator of the Audit Chain's health (Verified vs. Compromised).
- **Block Visualization**: Each log entry is presented as a "Hash Block," emphasizing the cryptographic link between events.
- **Non-Repudiation Proofs**: Direct access to SHA-256 hash strings and sequence IDs for forensic verification.

### 3.4 Asset Registry (Files)
The secure vault interface:
- **Multi-Level Sensitivity**: A streamlined upload panel for selecting PUBLIC to SECRET data classifications.
- **Stream Encryption Feedback**: Visual confirmation of AES-256-GCM encryption during the upload process.
- **Actionable Vault**: One-click sharing, secure downloading, and instant revocation of data access.

## 4. Technical Implementation
- **Architecture**: React (Vite) for optimized performance.
- **State Engine**: Lightweight React Context API for global auth and security state.
- **Security Interceptors**: Axios-based middleware for automatic JWT management and 403 (Risk-based denial) handling.
- **UX Motion**: CSS-based "Fade-In" entry animations and smooth transitions to reduce cognitive load during rapid navigation.

## 5. Security Hardening (UI Layer)
- **Automatic Sanitization**: All user-provided data is sanitized before rendering to prevent XSS.
- **Memory-Only Access Tokens**: Sensitive credentials are never persisted to `localStorage`.
- **Role-Based Views**: Component-level guarding ensures that features like the "Admin Panel" or "Audit Log" are physically absent from the DOM for non-authorized roles.
