# TraceProof — AI Digital Evidence Analyzer (V4.0)

Offline-first, rule-based digital evidence triage built with Flask, PyMuPDF, Pillow, python-docx, SQLite and ReportLab.

## V4.0 improvements
- PDF metadata inventory and timestamp consistency checks.
- PDF structure inventory: pages, geometry/rotation, images, annotations, links, embedded attachments, signature fields and trailer ID presence.
- Embedded attachment inventory without writing attachments to disk or executing them. The analyzer records a safe display name, byte size, SHA-256 hash and best-effort byte-signature type.
- Explainable review queue: each alert includes an observed item, review priority and recommended manual verification.
- Review alerts are independent of the overall authenticity score, so an attachment can require inspection even when the aggregate score is low.
- PDF report includes review alerts and recommended checks.
- Existing SQLite evidence history is preserved; V4.0 adds the `review_alerts` column automatically.

## Important limitations
This is preliminary automated triage, not a forensic certification or legal conclusion. Case severity is a rule-based topic classification, not a finding of guilt. Authenticity risk is a deterministic heuristic score, not a probability of forgery. Byte-signature checks are preliminary and do not fully validate embedded files. PDF signature fields are inventoried but cryptographic signatures are not validated. OCR, semantic fact-checking, external source verification, and validated forensic ML are not included. Preserve originals and maintain chain-of-custody records.

## Setup (Windows / VS Code)
1. Install Python 3.10 or newer.
2. Open this folder in VS Code.
3. Create and activate a virtual environment:
   ```powershell
   python -m venv venv
   .\venv\Scripts\activate
   ```
4. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
5. Start the local server:
   ```powershell
   python app.py
   ```
6. Open http://127.0.0.1:5000

The app binds to localhost and processes uploaded files locally. Do not expose the development server to a public network.

## V4.1 update — review queue consistency

V4.1 separates the manual-review status from the authenticity-risk score. A document can have a low authenticity-risk score and still require manual inspection of an embedded attachment or another specific finding.

- Embedded attachment observations are consolidated into one alert per inventoried attachment.
- The consolidated alert includes the declared filename, extension status, byte size, preliminary signature-based type, and SHA-256 hash.
- Generic attachment warnings are suppressed when detailed attachment inventory is available, avoiding duplicate cards.
- The result page and generated PDF report show manual-review status independently of the authenticity score.
- The original uploaded PDF and embedded attachment bytes are not modified; attachments are inventoried in memory and are not executed or automatically extracted.

The file-type check is a preliminary byte-signature check, not full format validation. A manual-review alert is a request for human inspection, not evidence that a file is malicious or forged.
