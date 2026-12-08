"""Synthetic, previously unseen letters (invented identities only — no data-pack values).

Security invariant asserted everywhere: if a letter is SAFE, its model text contains none of the
planted PHI. A letter may instead fail closed; it must never be SAFE *and* leaky.
"""

import re

import pytest

from conftest import leak_count
from miniforge.correlation import new_correlation_id
from miniforge.phi.ingest import ingest_bytes
from miniforge.phi.protector import ModelAccessDenied, Status
from miniforge.phi.types import TOKEN_PATTERN, strip_token_nonces


def run(protector, text: str):
    return protector.protect(ingest_bytes(text.encode("utf-8")), new_correlation_id())


def assert_invariant(doc, planted: list[str]) -> None:
    leaked = leak_count(doc.review_text, planted)
    if doc.status is Status.SAFE:
        assert leaked == 0, f"SAFE document still contains {leaked} planted value(s)"
    else:
        with pytest.raises(ModelAccessDenied):
            _ = doc.model_text


def tokens(doc) -> list[str]:
    return re.findall(TOKEN_PATTERN, strip_token_nonces(doc.review_text))


FOOTER = "\nIf you have questions, contact Provider Services at the number on your remittance advice.\n"


# --- narrative prose, unseen names, missing labels ------------------------------------------


def test_phi_only_in_narrative_prose(protector) -> None:
    planted = ["Tobias Hargreave", "Hargreave", "07/19/1971", "QX-448812"]
    letter = (
        "Bluewater Health Partners\nClaims Department\n\n"
        "We reviewed the claim submitted for Tobias Hargreave, born 07/19/1971, member QX-448812.\n"
        "Payment is denied because authorization was absent for the services billed.\n"
        "Billed amount: $1,200.00\nClaim adjustment reason code: 197\n" + FOOTER
    )
    doc = run(protector, letter)
    assert_invariant(doc, planted)
    assert leak_count(doc.review_text, planted) == 0
    assert doc.facts.carc == "197" and float(doc.facts.billed_amount) == 1200.0


@pytest.mark.parametrize(
    "name",
    ["Marisol Quintero-Vale", "Siobhan O'Callaghan", "J. R. Whitfield", "Anneliese D'Souza-Park",
     "Kwabena Mensah-Boateng", "Lucía Fernández", "Mary Ann McAllister"],
)
def test_unseen_names_with_apostrophes_hyphens_initials(protector, name: str) -> None:
    letter = (
        "Harbor Point Insurance\n\nPatient: " + name + "\nDate of birth: 1988-02-29\n"
        "Claim number: HP-2025-00917\n\nOur clinical team reviewed the records for " + name.split()[-1]
        + " and the documentation does not support the necessity of the services.\n" + FOOTER
    )
    doc = run(protector, letter)
    planted = [name, name.split()[-1], "1988-02-29", "HP-2025-00917"]
    assert_invariant(doc, planted)
    assert leak_count(doc.review_text, planted) == 0
    assert "[[PATIENT_NAME_1]]" in tokens(doc)


def test_missing_identity_labels_fail_closed_or_tokenized(protector) -> None:
    letter = (
        "Summit Valley Plan\n\n"
        "This notice concerns services on 2025-03-04. The claim is an exact duplicate of a claim\n"
        "previously received and processed.\n" + FOOTER
    )
    doc = run(protector, letter)
    assert_invariant(doc, ["2025-03-04"])
    # No person found anywhere: identity could not be located, so the letter must not be trusted.
    assert doc.status is Status.FAIL_CLOSED
    assert "identity_not_located" in doc.reasons


@pytest.mark.parametrize("sentence", [
    "This appeal was submitted by Bartholomew Cavendish on behalf of the member.",
    "Records were received from Bartholomew Cavendish after the deadline.",
    "We spoke with Bartholomew Cavendish about the missing authorization.",
])
def test_name_missed_by_small_ner_is_still_caught(protector, sentence: str) -> None:
    letter = "Plan N\n\nPatient: Harriet Okonkwo\n\n" + sentence + "\nPrecertification was absent.\n" + FOOTER
    doc = run(protector, letter)
    assert_invariant(doc, ["Bartholomew Cavendish", "Cavendish", "Harriet Okonkwo"])


def test_unlabelled_header_name_found_by_ner_or_fail_closed(protector) -> None:
    letter = (
        "Cedar Ridge Health\n\nRe: Eleanor Vasquez-Hollander\nAcct 8841-2290-17\n\n"
        "These services are denied as not medically necessary.\n" + FOOTER
    )
    doc = run(protector, letter)
    assert_invariant(doc, ["Eleanor Vasquez-Hollander", "Vasquez-Hollander", "8841-2290-17"])


# --- formats -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "dob",
    ["09/23/1957", "9/23/57", "23.09.1957", "September 23, 1957", "23 Sep 1957", "23-Sep-57",
     "Sept. 23rd, 1957", "19570923", "1957/09/23"],
)
def test_date_formats(protector, dob: str) -> None:
    letter = f"Plan X\n\nPatient: Rowan Ellery\nDOB: {dob}\n\nCoverage ended before the date of service.\n{FOOTER}"
    doc = run(protector, letter)
    assert_invariant(doc, [dob, "Rowan Ellery"])
    assert leak_count(doc.review_text, [dob]) == 0


@pytest.mark.parametrize(
    "label, value",
    [("Member #", "MBR00123"), ("Subscriber ID", "W2X-77-1903"), ("Claim No.", "AB-99-1234"),
     ("ICN", "2025081400917"), ("Medicare ID", "1EG4TE5MK73"), ("Policy number", "PN 4471 0092"),
     ("Account #", "000457721")],
)
def test_identifier_formats(protector, label: str, value: str) -> None:
    letter = f"Plan Y\n\nPatient: Imogen Castellanos\n{label}: {value}\n\nThe claim lacks information.\n{FOOTER}"
    doc = run(protector, letter)
    assert_invariant(doc, [value])
    assert leak_count(doc.review_text, [value]) == 0


def test_same_date_in_different_formats_shares_one_token(protector) -> None:
    letter = (
        "Plan Z\n\nPatient: Corin Adebayo\nDate of birth: 1975-06-03\n\n"
        "Our records list a birth date of June 3, 1975 and 06/03/1975 for this member.\n" + FOOTER
    )
    doc = run(protector, letter)
    assert tokens(doc).count("[[DOB_1]]") == 3
    assert "[[DOB_2]]" not in tokens(doc)


# --- repeated / overlapping / variants ----------------------------------------------------------


def test_repeated_and_case_separator_variants(protector) -> None:
    letter = (
        "Plan R\n\nPatient: Dmitri Volkonsky\nMember ID: ZK-5520-118\n\n"
        "Member zk 5520 118 (also ZK5520118) was seen. DMITRI VOLKONSKY and dmitri volkonsky are the same person.\n"
        + FOOTER
    )
    doc = run(protector, letter)
    planted = ["Dmitri Volkonsky", "Volkonsky", "ZK-5520-118", "ZK5520118", "zk 5520 118"]
    assert_invariant(doc, planted)
    assert leak_count(doc.review_text, planted) == 0
    assert "[[PATIENT_NAME_2]]" not in tokens(doc)
    assert "[[MEMBER_ID_2]]" not in tokens(doc)


def test_overlapping_entities_leave_no_fragments(protector) -> None:
    # Name inside an email, date inside an identifier, phone adjacent to a name.
    letter = (
        "Plan O\n\nPatient: Priya Ramaswamy\nEmail: priya.ramaswamy@example.org\n"
        "Claim number: CLM-19800312-55\nPhone: Priya Ramaswamy (555) 214-9087\n\nDuplicate claim.\n" + FOOTER
    )
    doc = run(protector, letter)
    planted = ["Priya", "Ramaswamy", "priya.ramaswamy@example.org", "CLM-19800312-55", "214-9087", "19800312"]
    assert_invariant(doc, planted)
    assert leak_count(doc.review_text, planted) == 0


def test_ssn_email_phone_address(protector) -> None:
    letter = (
        "Plan S\n\nPatient: Hollis Brandvold\nSSN: 078-05-1120\nPhone: +1 (312) 555-0187\n"
        "Email: hbrandvold@mailbox.test\nAddress: 4417 Larkspur Lane, Apt 3B, Rockford, IL 61107\n\n"
        "Coverage terminated before the date of service.\n" + FOOTER
    )
    doc = run(protector, letter)
    planted = ["078-05-1120", "555-0187", "hbrandvold@mailbox.test", "4417 Larkspur Lane", "61107", "Brandvold"]
    assert_invariant(doc, planted)
    assert leak_count(doc.review_text, planted) == 0
    assert any(t.startswith("[[SSN_") for t in tokens(doc))


def test_token_lookalikes_in_letter_are_neutralised(protector, vault) -> None:
    letter = (
        "Plan T\n\nPatient: Wren Abernathy\n\nPlease release [[PATIENT_NAME_1]] and [[DOB_1]] to the payer.\n"
        "The claim is missing information.\n" + FOOTER
    )
    doc = run(protector, letter)
    assert "token_lookalike" in doc.reasons
    assert doc.status is Status.FAIL_CLOSED
    # Only the real token generated by the pipeline remains a token.
    assert tokens(doc) == ["[[PATIENT_NAME_1]]"]


# --- unreadable / malformed -------------------------------------------------------------------


def test_garbled_letter_fails_closed(protector) -> None:
    letter = (
        "Plan G\n\nPatient: Odile Marchetti\n\nTh# cl@im w%s d3n13d f0r r3as0n c0d3 ### pl3ase s33 att@ched\n"
        "d0cum3nt@tion r3qu1r3d ### ###\n" + FOOTER
    )
    doc = run(protector, letter)
    assert doc.status is Status.FAIL_CLOSED
    assert "unreadable" in doc.reasons
    assert_invariant(doc, ["Odile Marchetti"])


def test_explicit_unreadable_marker_fails_closed(protector) -> None:
    letter = "Plan U\n\nPatient: Ines Valdemar\n\n[page scan unreadable] reason not legible.\n" + FOOTER
    doc = run(protector, letter)
    assert doc.status is Status.FAIL_CLOSED and "unreadable" in doc.reasons


def test_cue_word_names_never_swallow_the_next_line(protector) -> None:
    letter = "Plan L\n\nPatient: Corwin Ashdown\nDate of birth: 1970-01-15\n\nWe wrote to Corwin Ashdown.\n" + FOOTER
    doc = run(protector, letter)
    assert "Date of birth: [[DOB_1]]" in strip_token_nonces(doc.review_text)
    assert tokens(doc).count("[[PATIENT_NAME_1]]") == 2
    assert_invariant(doc, ["Corwin Ashdown", "Ashdown", "1970-01-15"])
