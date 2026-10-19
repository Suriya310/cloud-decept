# Public-Disclosure & Conception Evidence Preservation Checklist
**Document Reference**: `patent/phase12/04_public_disclosure_evidence_checklist.md`
**Phase Baseline**: Phase 12 — Professional-Review Handoff
**Creation Date**: October 19, 2026
**Audience**: Inventors & Technical Team
**Status**: ACTIVE PRESERVATION DIRECTIVE

---

## 1. Evidence Preservation Directives

> [!IMPORTANT]
> **Strict Non-Destruction Rule**: DO NOT delete, rebase, rewrite, overwrite, or modify historical records, Git commit histories, old branches, emails, message threads, or local file timestamps. Fabricating or altering records destroys evidentiary credibility and can constitute inequitable conduct before patent offices.

The technical team must locate, archive, and create tamper-evident forensic copies of all materials listed in the checklist below.

---

## 2. Evidentiary Category Checklist

| # | Evidence Category | Target Artifact / Description | Preservation Action | Storage Location / Repository Pointer | Verification Status |
| :-: | :--- | :--- | :--- | :--- | :---: |
| 1 | **Git Repository History** | Complete local `.git` directory containing all historical commits, branch heads, tags, and commit messages. | Create a bare clone and a detached bundle archive (`git bundle create clouddecept_history.bundle --all`). Calculate SHA-256 hash. | Secure local backup / Cold storage | `PENDING INVENTOR ACTION` |
| 2 | **Repository Visibility History** | Platform logs indicating when the Git repository was created, when visibility was private, and if/when visibility changed to public. | Download GitHub/GitLab audit logs, organization events, and security logs showing visibility change timestamps. | Platform audit exports | `REQUIRES INVENTOR INPUT` |
| 3 | **Hackathon Submissions** | Submission receipts, confirmation emails, project overview pages submitted to hackathon platforms (Devpost, Devfolio, Taikai, etc.). | Export complete email headers (.eml format) and download complete HTML and PDF snapshots of the submission page. | Electronic evidence archive | `REQUIRES INVENTOR INPUT` |
| 4 | **Hackathon Event Terms** | Terms of Service, Competition Rules, Intellectual Property clauses, and FAQs for all hackathons entered. | Save official PDF/HTML copies of the rules and terms in effect on the date of entry. | Legal archive | `REQUIRES INVENTOR INPUT` |
| 5 | **Presentation Slides & Decks** | Pitch decks, slide presentations, PDF exports, and Google Slides/Keynote files used during project demonstrations. | Save original `.pptx`, `.key`, or `.pdf` files without re-saving (to preserve original filesystem metadata). Compute SHA-256. | Slide archive | `REQUIRES INVENTOR INPUT` |
| 6 | **Demo Video Recordings** | Screen recordings, video presentations, YouTube/Loom/Vimeo uploads, or hackathon pitch videos. | Download raw video files (.mp4), obtain upload timestamps, URL links, and privacy settings (public, unlisted, private). | Media archive | `REQUIRES INVENTOR INPUT` |
| 7 | **Dated System Diagrams** | Architecture diagrams, Whiteboard photos, Figma files, Excalidraw JSON, or PlantUML/Mermaid source files. | Export vector diagrams with creation timestamps. Preserve original EXIF metadata for any camera/phone photos of whiteboards. | Design archive | `REQUIRES INVENTOR INPUT` |
| 8 | **Engineering Notebooks & Memos** | Physical lab notebooks, dated Notion pages, Obsidian vaults, Google Docs, or text notes recording technical discussions. | Photograph physical notebook pages (showing dates and signatures); export version history reports for cloud documents. | Notebooks directory | `REQUIRES INVENTOR INPUT` |
| 9 | **Email & Communication Records** | Emails exchanged with mentors, judges, advisors, professors, employers, or between co-inventors discussing the system. | Export entire email threads with full RFC 822 internet headers intact (.eml or .msg format). | Communications archive | `REQUIRES INVENTOR INPUT` |
| 10 | **Messaging Platform Logs** | Slack, Discord, WhatsApp, or Telegram message threads discussing system design, problem statements, and implementation. | Export JSON/CSV logs of project channels with message IDs and timestamps. | Chat logs archive | `REQUIRES INVENTOR INPUT` |
| 11 | **Cloud Deployment Records** | AWS, GCP, Azure, or DigitalOcean deployment logs, container registry push timestamps, and billing invoices. | Download infrastructure billing records, audit trail logs (e.g. AWS CloudTrail), and container image digests. | Infrastructure archive | `REQUIRES INVENTOR INPUT` |
| 12 | **Honeypot Data Logs** | Authoritative ClickHouse logs, raw Cowrie JSON logs, and initial attacker interaction captures. | Preserve raw compressed logs with MD5/SHA-256 manifests. | Datasets directory | `REQUIRES INVENTOR INPUT` |
| 13 | **Social Media & Public Posts** | LinkedIn posts, Twitter/X tweets, Reddit threads, blog posts, Medium articles announcing the project or awards. | Capture Web Archive / Wayback Machine snapshots, full-page screenshots, and direct URL links with publication dates. | Public disclosure archive | `REQUIRES INVENTOR INPUT` |
| 14 | **Certificates & Awards** | Hackathon winner certificates, participation badges, prize notifications, or recognition letters. | Scan high-resolution PDF copies of certificates and save notification emails. | Awards archive | `REQUIRES INVENTOR INPUT` |
| 15 | **Signed Non-Disclosure Agreements** | Any NDAs executed with third parties, testers, or mentors prior to demonstrating the technology. | Collect countersigned PDF documents. | Confidential agreements archive | `REQUIRES INVENTOR INPUT` |

---

## 3. Protocol for Archiving Evidence

1. **Do Not Edit**: Opening and saving files in applications often updates the "Date Modified" filesystem timestamp. Always duplicate files using byte-for-byte read tools or preserve them in read-only zip/tar containers.
2. **Compute Cryptographic Hashes**: For every preserved file, compute its SHA-256 checksum and record it in an immutable `EVIDENCE_MANIFEST.csv` containing:
   `filename, sha256_checksum, byte_size, original_created_timestamp, source_device_or_platform`
3. **Store in Redundant Locations**: Keep one offline local encrypted drive copy and one access-controlled, write-once cloud storage copy.
4. **Deliver to Patent Counsel**: Provide the complete archive and hash manifest to patent counsel during the initial formal consultation.
