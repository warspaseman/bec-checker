# BEC Checker: rule-based detection of Business Email Compromise

Diploma project at Astana IT University: "Research on Corporate Communication Protection Against BEC Attacks and Development of an Intelligent Filtering Module".

This repository is the rule-based part of the module. It reads an .eml file, looks for the usual BEC warning signs and gives a risk score from 0 to 100. It also lists the reasons for the score and makes a decision: ALLOW, REVIEW or QUARANTINE. It works with Russian, Kazakh and English emails.

## Run on Windows

Open a terminal in this folder and run:

    python -m venv venv
    venv\Scripts\activate
    pip install -r requirements.txt
    python evaluate.py
    uvicorn app:app --reload

Then open http://127.0.0.1:8000 in the browser. Press Ctrl+C to stop the server.

If PowerShell says "running scripts is disabled on this system" when you run venv\Scripts\activate, run this once in the same window and try again:

    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

You can also use the classic cmd terminal instead of PowerShell.

To check one email from the command line:

    python bec_check.py dataset\ru_bec_01_ceo_fraud.eml

To re-create the 30 test emails (optional, they're already included):

    python make_dataset.py

## Files

| File | What it does |
|---|---|
| bec_check.py | The checker. check_email(raw_bytes) returns the score, decision and reasons. |
| dataset/ | 30 fictional .eml files and labels.csv (file, label, language). |
| make_dataset.py | Generates dataset/. The text of every email is in this file. |
| evaluate.py | Runs the checker on the dataset, prints metrics, saves results.csv and results.png. |
| app.py, templates/index.html | Web demo (FastAPI + Jinja2, plain CSS, no JavaScript). |
| requirements.txt | Python packages with pinned versions. |

## How the score is calculated

Each warning sign adds points, and the total is capped at 100.

| Check | Points |
|---|---|
| DMARC = fail | +25 |
| SPF = fail / softfail | +15 / +10 |
| DKIM = fail | +10 |
| From or Reply-To domain imitates a trusted domain (company-kz.com, cornpany.kz, supp1ier.example) | +35 |
| Reply-To goes to another domain | +15 |
| ...and that domain is a free mailbox (gmail.com etc.) | +10 |
| Display name claims authority (CEO, директор, басшы, or an executive's name) but the address is outside the company | +20 |
| Display name contains a different e-mail address | +15 |
| Urgency words (срочно, шұғыл, urgent, today ...) | +10 |
| Payment / transfer words (оплатить, төлем, invoice ...) | +15 |
| Bank details or account change (новые реквизиты, деректемелер өзгерді, new account ...) | +25 |
| Gift cards (подарочные карты, сыйлық карта, gift cards ...) | +25 |
| Secrecy (конфиденциально, ешкімге айтпаңыз, keep this between us ...) | +15 |
| Salary / payroll (зарплата, жалақы, direct deposit ...) | +15 |

Decision: 0 to 29 is ALLOW, 30 to 59 is REVIEW, 60 to 100 is QUARANTINE.

SPF, DKIM and DMARC results come from the Authentication-Results header that our own mail server (mx.company.kz) adds. Headers from other servers are ignored, because an attacker can put a fake dmarc=pass into the email.

Organisation settings (own domain, known partners, executive names) are at the top of bec_check.py.

## Dataset

30 synthetic emails. Everything in them is made up: people, companies, domains and bank accounts.

| | Russian | Kazakh | English | Total |
|---|---|---|---|---|
| BEC | 5 | 5 | 5 | 15 |
| Legitimate | 5 | 5 | 5 | 15 |
The legitimate emails include hard cases on purpose: real invoices from the known supplier, real urgent payment requests from the director and the CFO, an HR salary notice, HR gift certificates, a real "we are changing banks" notice, and newsletters where Reply-To differs from From.

## Results

An email counts as flagged (predicted BEC) when the decision is REVIEW or QUARANTINE.

| | Precision | Recall | F1 | False positive rate |
|---|---|---|---|---|
| Overall (30) | 0.81 | 0.87 | 0.84 | 0.20 |
| Russian (10) | 0.83 | 1.00 | 0.91 | 0.20 |
| Kazakh (10) | 0.80 | 0.80 | 0.80 | 0.20 |
| English (10) | 0.80 | 0.80 | 0.80 | 0.20 |

Confusion matrix (overall): TP 13, FN 2, FP 3, TN 12. Of the 15 BEC emails, 9 got QUARANTINE, 4 got REVIEW and 2 got ALLOW. Of the 15 legitimate ones, 12 got ALLOW, 3 got REVIEW and none got QUARANTINE.

The rules were written before the dataset and weren't tuned after the first run.

## Mistakes

Two BEC emails were missed. The first is kk_bec_01_ceo_fraud.eml (score 20), the opening message of a CEO fraud ("are you at your desk?") sent from gmail. There are no money words in it yet, only the executive's name. The second is en_bec_02_fake_invoice.eml (score 15), an invoice from an unknown domain that isn't a look-alike and passes SPF, DKIM and DMARC. It looks like any normal invoice.

Three legitimate emails were flagged. All of them got REVIEW and none was quarantined. ru_legit_04_hr_salary_notice.eml (55) is an HR notice about salary that mentions "новую карту", so it hits salary, bank change and transfer words at once. kk_legit_03_supplier_invoice.eml (40) says "Деректемелер өзгерген жоқ", which means "the details have not changed", but keyword matching can't see negation. en_legit_02_supplier_bank_change_notice.eml (40) is a genuine bank change notice, and in practice REVIEW is the right call for emails like this.

## Limitations

30 emails is a very small test set, so one error moves a per-language metric by 0.20. The same person wrote the emails and the rules, which means real-world results will be lower.

Keywords don't understand meaning, so negation and paraphrases slip through. That's the reason for the next stage: an ML classifier based on a multilingual transformer.

Sender behaviour, like a first-time sender or an unusual sending time, isn't checked yet.

## Web demo security

Uploads are limited to 1 MB, and the limit is checked from Content-Length before the body is read. Only .eml and .txt files are accepted, and binary content is rejected. Uploaded files are processed in memory and never saved to disk.

Email HTML is never rendered. Jinja2 escapes all output and shows it as text, and the Content-Security-Policy header blocks scripts, images and other resources. The API docs page (/docs) is turned off.

There are five BEC scenarios, each written once per language: CEO fraud, fake invoice, bank details change, gift cards and payroll redirect. They use different techniques: a free mailbox (gmail.com), look-alike domains, a spoofed own domain (SPF/DMARC fail plus Reply-To to gmail), and a compromised real supplier mailbox where all checks pass.
