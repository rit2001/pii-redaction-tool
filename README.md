# PII Redaction Tool

This command-line tool reads a searchable PDF, permanently removes detected personally identifiable information (PII) from its text layer, and places deterministic synthetic alternatives in the same visual regions. It was built for the supplied Red Herring Prospectus (RHP), while keeping each recognizer isolated so another PII type can be added without changing the PDF-writing pipeline.

## Approach

The detector is a high-precision hybrid:

- Regular expressions handle email addresses, phone numbers, SSNs, credit-card numbers, labeled dates of birth, and IPv4 addresses. Credit-card candidates must pass the Luhn checksum; IP octets are validated; dates are redacted only in birth-related context.
- A document-level entity catalog discovers people from role/promoter/contact context and organizations from legal suffixes such as `Limited`, `LLP`, and `Trust`. Exact repeated occurrences are then found with PDF-aware search.
- A layout recognizer uses postal-code, country/state, address vocabulary, and same-column geometry to capture multi-line physical addresses, including table cells and text fragmented across PDF blocks.
- PyMuPDF redaction annotations remove the original text from the content stream. Fake values are derived from a seeded SHA-256 mapping, so repeated originals receive the same replacement without storing a plaintext mapping.

The JSON report contains only aggregate counts and page numbers; it never logs original PII.

## Run

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python redact.py input.pdf output/redacted_output.pdf \
  --report output/redaction_report.json
```

Use `--seed <value>` when a different but repeatable set of fake values is desired. The input must contain a searchable text layer; image-only PDFs should be OCR-processed first.

## Evaluation

```bash
python -m unittest discover -s tests -v
```

The automated suite covers all nine required categories and includes negative controls for order numbers, ticket numbers, CINs, DINs, and ordinary document dates. An integration test reopens a generated PDF and confirms that original values are absent from the saved content stream.

For the supplied 128-page RHP, the final run produced **497 replacements**: 153 full names, 52 emails, 43 phone numbers, 206 company names, and 43 physical addresses. The document contained no detected SSNs, credit-card numbers, explicit dates of birth, or IP addresses; those recognizers were instead exercised with synthetic fixtures. I also performed a residual scan against every discovered source entity and regex match (zero originals remained), then rendered and visually reviewed pages 1, 4, 110, and 112 because they contain the densest and most complex PII layouts.

## Trade-offs

- Precision is favored for ambiguous numbers and dates: unlabeled business dates, CIN/DIN/SEBI identifiers, financial values, order numbers, and ticket numbers are intentionally not treated as PII.
- Name discovery requires role, promoter, honorific, or contact context. An unconstrained name in free-form prose may be missed, but ordinary capitalized phrases are less likely to be falsely redacted.
- Address detection is optimized for Indian postal formats and the supplied RHP. Adding country-specific postal patterns would improve international coverage.
- Text embedded only in images is outside the current scope. A production system should add OCR, language-specific NER, human review for low-confidence matches, encrypted audit storage, and a policy configuration layer.

## Files

- `redact.py` - detection, deterministic pseudonymization, PDF redaction, and reporting
- `tests/test_redactor.py` - required-category, false-positive, and PDF integration tests
- `output/redacted_output.pdf` - redacted assignment output
- `output/redaction_report.json` - privacy-safe aggregate audit report
