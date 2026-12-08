"""Generic payer-letter vocabulary that is never patient-identifying.

Small NER models mislabel these words as persons/places. This list is domain vocabulary only:
it contains no patient data and no document-specific rules.
"""

DOMAIN_TERMS = frozenset(
    """
    provider providers services service claims claim department remittance denial denied notice
    health plan care medicare medicaid advantage program insurance benefits benefit member members
    patient patients appeals appeal billing corrections eligibility authorization authorisation
    precertification team clinical records record modifier procedure code codes reason adjustment
    carc payer plan's questions number advice amount billed date service of the and for your our
    this that inpatient outpatient level coverage policy human review timely filing
    automated systems work queue note
    invalid information missing general rules triage medical necessity necessary duplicate
    terminated draft retro write off small balance write-offs records attach
    """.split()
)
