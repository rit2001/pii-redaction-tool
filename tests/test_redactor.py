import tempfile
import unittest
from pathlib import Path

import fitz

from redact import EntityCatalog, FakeFactory, Redactor, is_luhn_valid, redact_pdf


class RedactorTests(unittest.TestCase):
    def setUp(self):
        self.catalog = EntityCatalog(
            people={"Rashi Patil"}, companies={"Acme Analytics Private Limited"}
        )
        self.redactor = Redactor(self.catalog, FakeFactory("test-seed"))

    def detect(self, text):
        doc = fitz.open()
        page = doc.new_page(width=1600, height=300)
        page.insert_text((40, 60), text, fontsize=10)
        detections = self.redactor.detect_page(page)
        doc.close()
        return detections

    def test_all_minimum_categories(self):
        text = (
            "Rashi Patil | rashi.patil@gmail.com | Phone: +91 98765 43210 | "
            "Acme Analytics Private Limited | 42 Lakeview Road, Pune 411001, India | "
            "SSN 123-45-6789 | Credit card: 4242 4242 4242 4242 | "
            "DOB: 14/08/1997 | IP 203.0.113.42"
        )
        found = {item.pii_type for item in self.detect(text)}
        self.assertEqual(
            found,
            {
                "FULL_NAME", "EMAIL_ADDRESS", "PHONE_NUMBER", "COMPANY_NAME",
                "PHYSICAL_ADDRESS", "SSN", "CREDIT_CARD", "DATE_OF_BIRTH",
                "IP_ADDRESS",
            },
        )

    def test_does_not_redact_common_business_identifiers(self):
        text = (
            "Order 20220803-40; Ticket 141032; DIN 00135070; "
            "CIN U28129PN1979PLC141032; report dated December 10, 2025."
        )
        self.assertEqual(self.detect(text), [])

    def test_consistent_fake_mapping(self):
        factory = FakeFactory("same-seed")
        first = factory.replacement("FULL_NAME", "Rashi Patil")
        second = factory.replacement("FULL_NAME", "  RASHI   PATIL ")
        self.assertEqual(first, second)

    def test_credit_card_validation(self):
        self.assertTrue(is_luhn_valid("4242 4242 4242 4242"))
        self.assertFalse(is_luhn_valid("4242 4242 4242 4241"))

    def test_saved_pdf_no_longer_contains_original_values(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            source = directory / "source.pdf"
            output = directory / "redacted.pdf"
            report = directory / "report.json"

            doc = fitz.open()
            page = doc.new_page(width=700, height=250)
            page.insert_text(
                (40, 60),
                "Rashi Patil is our Company Secretary. Email: rashi.patil@gmail.com",
                fontsize=10,
            )
            doc.save(source)
            doc.close()

            redact_pdf(source, output, report, "integration-test")
            saved = fitz.open(output)
            saved_text = " ".join(page.get_text() for page in saved).casefold()
            saved.close()

            self.assertNotIn("rashi patil", saved_text)
            self.assertNotIn("rashi.patil@gmail.com", saved_text)
            self.assertTrue(report.is_file())


if __name__ == "__main__":
    unittest.main()
