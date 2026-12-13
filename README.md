# BEC Checker — rule-based detection of Business Email Compromise

Diploma project: *Research on Corporate Communication Protection Against BEC Attacks
and Development of an Intelligent Filtering Module* (Astana IT University).

This is the rule-based part of the module. It reads an `.eml` file, looks for typical
BEC warning signs, gives a **risk score from 0 to 100**, explains **why**, and makes a
decision: **ALLOW / REVIEW / QUARANTINE**. It understands Russian, Kazakh and English.

## Run on Windows

Open a terminal in this folder and run:

```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python evaluate.py
uvicorn app:app --reload
```

Then open **http://127.0.0.1:8000** in the browser. Stop the server with `Ctrl+C`.

> If PowerShell says *"running scripts is disabled on this system"* when you run
> `venv\Scripts\activate`, run this once in the same window and try again:
> `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`
> (or use the classic `cmd` terminal instead of PowerShell).

Check a single email from the command line:

```
python bec_check.py dataset\ru_bec_01_ceo_fraud.eml
```

Re-create the 30 test emails (they are already included, this is optional):

```
python make_dataset.py
```

## Files

| File | What it does |
|---|---|
| `bec_check.py` | The checker. `check_email(raw_bytes)` returns score, decision and reasons. |
| `dataset/` | 30 fictional `.eml` files and `labels.csv` (`file`, `label`, `language`). |
| `make_dataset.py` | Generates `dataset/` (all texts of the emails are in this file). |
| `evaluate.py` | Runs the checker on the dataset, prints metrics, saves `results.csv` and `results.png`. |
| `app.py`, `templates/index.html` | Web demo (FastAPI + Jinja2, plain CSS, no JavaScript). |
| `requirements.txt` | Python packages with exact versions. |

## How the score is calculated

Every warning sign adds points. The sum is capped at 100.

| Check | Points |
|---|---|
| DMARC = fail | +25 |
| SPF = fail / softfail | +15 / +10 |
| DKIM = fail | +10 |
| From or Reply-To domain imitates a trusted domain (`company-kz.com`, `cornpany.kz`, `supp1ier.example`) | +35 |
| Reply-To goes to another domain | +15 |
| ... and that domain is a free mailbox (gmail.com etc.) | +10 |
| Display name claims authority (CEO, директор, басшы, or an executive's name) but the address is outside the company | +20 |
| Display name contains a different e-mail address | +15 |
| Urgency words (срочно, шұғыл, urgent, today ...) | +10 |
| Payment / transfer words (оплатить, төлем, invoice ...) | +15 |
| Bank details or account change (новые реквизиты, деректемелер өзгерді, new account ...) | +25 |
| Gift cards (подарочные карты, сыйлық карта, gift cards ...) | +25 |
| Secrecy (конфиденциально, ешкімге айтпаңыз, keep this between us ...) | +15 |
| Salary / payroll (зарплата, жалақы, direct deposit ...) | +15 |

Decision: **0–29 ALLOW**, **30–59 REVIEW**, **60–100 QUARANTINE**.

SPF/DKIM/DMARC results are read from the `Authentication-Results` header written by
our own mail server (`mx.company.kz`). Headers from other servers are ignored,
because an attacker can write a fake `dmarc=pass` into the email.

Organisation settings (own domain, known partners, executive names) are at the top of
`bec_check.py`.

## Dataset

30 synthetic emails, all fictional (people, companies, domains, bank accounts).

| | Russian | Kazakh | English | Total |
|---|---|---|---|---|
| BEC | 5 | 5 | 5 | 15 |
| Legitimate | 5 | 5 | 5 | 15 |

BEC scenarios (one per language each): CEO fraud, fake invoice, bank details change,
gift cards, payroll redirect. They use different techniques: free mailbox (gmail.com),
look-alike domains, a spoofed own domain (SPF/DMARC fail + Reply-To to gmail), and a
compromised real supplier mailbox (all checks pass).

Legitimate emails include hard cases: real invoices from the known supplier, real
urgent payment requests from the director and CFO, an HR salary notice, HR gift
certificates, a real "we are changing banks" notice, and newsletters where Reply-To
differs from From.

## Results

An email counts as *flagged* (predicted BEC) when the decision is REVIEW or QUARANTINE.

| | Precision | Recall | F1 | False positive rate |
|---|---|---|---|---|
| Overall (30) | 0.81 | 0.87 | 0.84 | 0.20 |
| Russian (10) | 0.83 | 1.00 | 0.91 | 0.20 |
| Kazakh (10) | 0.80 | 0.80 | 0.80 | 0.20 |
| English (10) | 0.80 | 0.80 | 0.80 | 0.20 |

Confusion matrix (overall): TP 13, FN 2, FP 3, TN 12.
Decisions: BEC → 9 QUARANTINE, 4 REVIEW, 2 ALLOW; legitimate → 12 ALLOW, 3 REVIEW, 0 QUARANTINE.

The rules were written before the dataset and were **not tuned** after the first run.

### Mistakes

Missed BEC (false negatives):
- `kk_bec_01_ceo_fraud.eml` (score 20) — the first message of CEO fraud ("are you at
  your desk?") from gmail. No money words yet, only the executive's name.
- `en_bec_02_fake_invoice.eml` (score 15) — invoice from an unknown but not look-alike
  domain with valid SPF/DKIM/DMARC. Looks like any normal invoice.

False alarms (false positives), all REVIEW, none quarantined:
- `ru_legit_04_hr_salary_notice.eml` (55) — HR notice about salary that mentions
  "новую карту": salary + bank change + transfer words.
- `kk_legit_03_supplier_invoice.eml` (40) — "Деректемелер өзгерген жоқ" means
  "the details have **not** changed"; keywords cannot understand negation.
- `en_legit_02_supplier_bank_change_notice.eml` (40) — a genuine bank change notice.
  In practice REVIEW is the right action for such emails.

### Limitations

- 30 emails is a very small test set: one error changes a per-language metric by 0.20.
- The emails were written by the same author as the rules, so real-world results will
  be lower.
- Keywords do not understand meaning (negation, paraphrases). This is the motivation
  for the next stage: an ML / multilingual transformer text classifier.
- Sender behaviour (first-time sender, unusual time) is not checked yet.

## Web demo security

- Upload limit 1 MB (checked from `Content-Length` before the body is read).
- Only `.eml` and `.txt` files; binary content is rejected.
- Uploaded files are processed in memory and never saved.
- Email HTML is never rendered: all output is escaped by Jinja2 and shown as text, and
  the `Content-Security-Policy` header blocks scripts, images and other resources.
- API docs (`/docs`) are switched off.
