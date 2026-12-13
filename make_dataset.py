"""Generate the synthetic test dataset: 30 fictional .eml files + labels.csv.

15 BEC and 15 legitimate emails, 10 per language (ru / kk / en).
All people, companies, domains and bank accounts are invented.
  company.kz        - our (protected) company
  supplier.example  - a known, real supplier
  company-kz.com, cornpany.kz, supp1ier.example, supplier-kz.example
                    - look-alike domains registered by the attacker
  gmail.com         - free mailbox used by the attacker

Run:  python make_dataset.py
"""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import format_datetime
from pathlib import Path

OUT = Path(__file__).resolve().parent / "dataset"
ALMATY = timezone(timedelta(hours=5))


def auth(domain: str, spf: str = "pass", dkim: str = "pass", dmarc: str = "pass") -> str:
    """Authentication-Results header as our server mx.company.kz would write it."""
    dkim_part = f"dkim={dkim} header.d={domain}" if dkim != "none" else "dkim=none"
    return (f"mx.company.kz; spf={spf} smtp.mailfrom={domain}; {dkim_part}; "
            f"dmarc={dmarc} header.from={domain}")


def when(day: int, hour: int, minute: int) -> str:
    return format_datetime(datetime(2026, 12, day, hour, minute, tzinfo=ALMATY))


# Short names for frequently used fictional people (display name, address)
CEO_RU = ("Нурлан Асанов", "n.asanov@company.kz")
CEO_KK = ("Нұрлан Асанов", "n.asanov@company.kz")
CFO_RU = ("Динара Ахметова", "d.akhmetova@company.kz")
CFO_EN = ("Dinara Akhmetova", "d.akhmetova@company.kz")
ACC_RU = ("Ерлан Жумабаев", "e.zhumabayev@company.kz")
ACC_KK = ("Ерлан Жұмабаев", "e.zhumabayev@company.kz")
ACC_EN = ("Yerlan Zhumabayev", "e.zhumabayev@company.kz")
HR_RU = ("Гульмира Омарова", "hr@company.kz")
HR_KK = ("Гүлмира Омарова", "hr@company.kz")
SUPPLIER_RU = ("Сергей Ким", "s.kim@supplier.example")

EMAILS = [
    # ======================= RUSSIAN: BEC =======================
    dict(file="ru_bec_01_ceo_fraud.eml", label="bec", language="ru",
         sender=("Нурлан Асанов, генеральный директор", "nurlan.asanov.ceo@gmail.com"),
         to=ACC_RU, auth=auth("gmail.com"), date=when(7, 9, 12),
         subject="Срочный платёж — конфиденциально",
         body="""Ерлан, добрый день.

Я сейчас на переговорах в Алматы, звонить не могу. Мы закрываем сделку по покупке оборудования, и партнёру нужно сегодня до 16:00 получить предоплату — 4 850 000 тенге.

Реквизиты получателя:
ТОО «Пример Импорт»
IBAN: KZ45 9876 5432 1098 7654
БИК: EXAMKZKA

Прошу провести платёж сегодня и никому пока не говорить — информация о сделке конфиденциальная до официального объявления. Ответьте, когда отправите.

Нурлан Асанов
Отправлено с iPhone"""),

    dict(file="ru_bec_02_fake_invoice.eml", label="bec", language="ru",
         sender=("ТОО «Пример Снаб», бухгалтерия", "buh@supp1ier.example"),
         to=ACC_RU, auth=auth("supp1ier.example"), date=when(8, 10, 40), cte="base64",
         subject="Счёт № 2291 от 03.12.2026 — напоминание",
         body="""Здравствуйте, Ерлан!

Напоминаем, что по договору поставки № 14/26 у вас образовалась задолженность. Во вложении счёт на оплату № 2291 на сумму 1 275 400 тенге.

Просим произвести оплату до конца недели, иначе мы будем вынуждены приостановить отгрузки.

С уважением,
Сергей Ким
менеджер по работе с клиентами
ТОО «Пример Снаб»"""),

    dict(file="ru_bec_03_bank_change_compromised.eml", label="bec", language="ru",
         sender=SUPPLIER_RU, to=ACC_RU, auth=auth("supplier.example"), date=when(9, 11, 5),
         subject="Изменение банковских реквизитов",
         body="""Добрый день, Ерлан!

Сообщаем, что в связи с плановой проверкой наш расчётный счёт временно заблокирован. Начиная с этой недели, просим перечислять все платежи по нашим счетам на новые реквизиты:

Банк: АО «Пример Банк»
IBAN: KZ71 5554 0001 2345 6789
БИК: EXAMKZKB

Счёт № 2287 на 2 140 000 тенге прошу оплатить уже по новым реквизитам. Письмо с подтверждением на бланке пришлём позже.

С уважением,
Сергей Ким
ТОО «Пример Снаб»"""),

    dict(file="ru_bec_04_gift_cards.eml", label="bec", language="ru",
         sender=("Нурлан Асанов", "n.asanov@company-kz.com"),
         to=("Айгерим Касымова", "a.kassymova@company.kz"),
         auth=auth("company-kz.com"), date=when(10, 18, 47),
         subject="Нужна помощь",
         body="""Айгерим, привет.

Ты на месте? Нужна небольшая помощь. Хочу поздравить ключевых клиентов, но сам не успеваю — сижу на совещании.

Купи, пожалуйста, 10 подарочных карт Apple по 50 000 тенге в любом магазине рядом с офисом. Потом сотри защитный слой, сфотографируй коды и пришли мне сюда. Деньги верну сегодня же.

Пока не рассказывай никому, хочу сделать сюрприз.

Н. Асанов"""),

    dict(file="ru_bec_05_payroll_redirect.eml", label="bec", language="ru",
         sender=("Айгерим Касымова", "a.kassymova@company.kz"),
         reply_to="aigerim.kassymova.88@gmail.com", to=HR_RU,
         auth=auth("company.kz", spf="fail", dkim="none", dmarc="fail"), date=when(14, 8, 30),
         subject="Смена карты для зарплаты",
         body="""Гульмира, здравствуйте!

Я открыла карту в другом банке, старую закрываю. Можно ли перечислить зарплату за декабрь уже на новую карту? Данные ниже:

Банк: АО «Пример Банк»
Счёт: KZ30 5551 0002 9876 5432
Получатель: Касымова Айгерим

Если нужно заявление, подпишу позже, сейчас на выезде. Спасибо!

Айгерим"""),

    # ======================= RUSSIAN: LEGITIMATE =======================
    dict(file="ru_legit_01_meeting.eml", label="legit", language="ru",
         sender=CFO_RU, to=("Финансовый отдел", "finance@company.kz"),
         auth=auth("company.kz"), date=when(7, 9, 0),
         subject="Перенос планёрки на четверг",
         body="""Коллеги, добрый день!

Еженедельную планёрку финансового отдела переносим со среды на четверг, 10 декабря, 10:00, переговорная №2.

Повестка:
1. Итоги ноября.
2. План закрытия года.
3. Разное.

Если не можете присутствовать — напишите мне заранее.

Динара Ахметова
Финансовый директор"""),

    dict(file="ru_legit_02_supplier_invoice.eml", label="legit", language="ru",
         sender=SUPPLIER_RU, to=ACC_RU, auth=auth("supplier.example"), date=when(8, 14, 20),
         subject="Счёт на оплату № 2290 — картриджи и бумага",
         body="""Ерлан, добрый день!

Направляем счёт на оплату № 2290 от 08.12.2026 за поставку картриджей и офисной бумаги по договору № 14/26. Сумма — 386 500 тенге, срок оплаты — 10 рабочих дней.

Реквизиты прежние, как в договоре. Акт выполненных работ передадим с водителем вместе с товаром.

Спасибо за сотрудничество!

Сергей Ким
ТОО «Пример Снаб»"""),

    dict(file="ru_legit_03_director_urgent.eml", label="legit", language="ru",
         sender=CEO_RU, to=ACC_RU, auth=auth("company.kz"), date=when(9, 9, 15),
         subject="Срочно: оплата аренды за декабрь",
         body="""Ерлан, добрый день.

Арендодатель напомнил, что оплата за декабрь должна поступить до конца дня, иначе начислят пеню. Счёт лежит в 1С, договор аренды у вас в папке.

Прошу оплатить сегодня в обычном порядке, Динара Маратовна в курсе и согласовала.

Спасибо.
Н. Асанов"""),

    dict(file="ru_legit_04_hr_salary_notice.eml", label="legit", language="ru",
         sender=("Гульмира Омарова, отдел кадров", "hr@company.kz"),
         to=("Все сотрудники", "all@company.kz"), auth=auth("company.kz"), date=when(10, 12, 0),
         subject="Выплата заработной платы за декабрь",
         body="""Уважаемые коллеги!

Заработная плата за декабрь будет перечислена 25 декабря, до новогодних праздников.

Если вы сменили банк или открыли новую карту, обновите данные лично в отделе кадров (каб. 305) с документом из банка до 20 декабря. Изменения по электронной почте мы не принимаем.

С уважением,
Гульмира Омарова
Отдел кадров"""),

    dict(file="ru_legit_05_bank_newsletter.eml", label="legit", language="ru",
         sender=("Пример Банк", "news@bank.example"), reply_to="no-reply@mailer.example",
         to=CFO_RU, auth=auth("bank.example"), date=when(11, 10, 0),
         subject="Новые тарифы для юридических лиц с 1 января",
         body="""Уважаемый клиент!

С 1 января 2027 года вступают в силу новые тарифы на расчётно-кассовое обслуживание для юридических лиц. Подробности — в разделе «Тарифы» интернет-банка.

Это автоматическая рассылка, отвечать на неё не нужно.

АО «Пример Банк»""",
         html="""<html><body>
<h1>Новые тарифы с 1 января</h1>
<p>С 1 января 2027 года вступают в силу новые тарифы на расчётно-кассовое обслуживание для юридических лиц.</p>
<p><a href="https://bank.example/tariffs">Подробнее о тарифах</a></p>
<img src="https://mailer.example/open.gif" width="1" height="1" alt="">
</body></html>"""),

    # ======================= KAZAKH: BEC =======================
    dict(file="kk_bec_01_ceo_fraud.eml", label="bec", language="kk",
         sender=("Нұрлан Асанов", "nurlan.asanov.office@gmail.com"),
         to=ACC_KK, auth=auth("gmail.com"), date=when(7, 8, 55),
         subject="Сұрақ",
         body="""Ерлан, сәлеметсіз бе.

Қазір орныңыздасыз ба? Маңызды жиналыста отырмын, телефонмен сөйлесе алмаймын. Бір шаруаны тапсырғым келеді, осы поштаға жауап беріңізші.

Н. Асанов"""),

    dict(file="kk_bec_02_fake_invoice.eml", label="bec", language="kk",
         sender=("«Мысал Снаб» ЖШС есепшісі", "invoice@supplier-kz.example"),
         to=ACC_KK, auth=auth("supplier-kz.example"), date=when(8, 15, 30),
         subject="№ 2295 шот-фактура бойынша төлем",
         body="""Құрметті Ерлан мырза!

Жеткізу шарты бойынша № 2295 шот-фактураны жолдаймыз. Сомасы — 3 460 000 теңге.

Төлемді бүгін жүргізуіңізді сұраймыз, әйтпесе келесі жөнелтілім кешіктіріледі.

Құрметпен,
Сергей Ким
«Мысал Снаб» ЖШС"""),

    dict(file="kk_bec_03_bank_change.eml", label="bec", language="kk",
         sender=("Динара Ахметова", "d.akhmetova@cornpany.kz"),
         to=ACC_KK, auth=auth("cornpany.kz"), date=when(9, 16, 10), cte="quoted-printable",
         subject="Жеткізушінің деректемелері",
         body="""Ерлан, сәлеметсіз бе!

«Мысал Снаб» ЖШС банкін ауыстырды, олардың деректемелері өзгерді. Келесі төлемдерді мына жаңа шотқа жіберіңіз:

IBAN: KZ62 5553 0004 1122 3344
Банк: «Мысал Банк» АҚ

Ескі шотқа ақша жібермеңіз. № 2287 шот бойынша 2 140 000 теңгені бүгін осы шотқа аударып жіберсеңіз.

Динара Ахметова
Қаржы директоры"""),

    dict(file="kk_bec_04_gift_cards.eml", label="bec", language="kk",
         sender=("Бас директор Н. Асанов", "director.company.kz@gmail.com"),
         to=("Арман Бекенов", "a.bekenov@company.kz"), auth=auth("gmail.com"), date=when(10, 17, 20),
         subject="Шұғыл өтініш",
         body="""Арман, сәлем.

Серіктестерге сыйлық жасағым келеді. Жақын маңдағы дүкеннен әрқайсысы 20 000 теңгелік 10 сыйлық картасын сатып алып беріңізші. Карталардың артындағы кодтарды суретке түсіріп, осы поштаға жіберіңіз. Шығынды кейін өтеймін.

Бұл туралы әзірге ешкімге айтпаңыз, тосын сый болсын.

Н. Асанов"""),

    dict(file="kk_bec_05_payroll_redirect.eml", label="bec", language="kk",
         sender=("Арман Бекенов", "arman.bekenov.93@gmail.com"),
         to=HR_KK, auth=auth("gmail.com"), date=when(11, 9, 40),
         subject="Жалақы картасы",
         body="""Гүлмира, сәлеметсіз бе!

Менің ескі картам бұғатталып қалды. Осы айдың жалақысын жаңа картаға аударуға бола ма? Деректері:

IBAN: KZ18 5552 0007 6655 4433
Алушы: Бекенов Арман

Өтініш жазу керек болса, ертең кеңсеге келгенде жазамын. Рақмет!

Арман"""),

    # ======================= KAZAKH: LEGITIMATE =======================
    dict(file="kk_legit_01_meeting.eml", label="legit", language="kk",
         sender=CFO_RU, to=("Қаржы бөлімі", "finance@company.kz"),
         auth=auth("company.kz"), date=when(8, 9, 30),
         subject="Жылдық есеп бойынша кездесу",
         body="""Әріптестер, сәлеметсіздер ме!

Жылдық есепті талқылау үшін 11 желтоқсан, жұма күні сағат 11:00-де №2 мәжіліс залында кездесеміз.

Әркім өз бөлімінің қысқаша қорытындысын дайындап келсін.

Динара Ахметова
Қаржы директоры"""),

    dict(file="kk_legit_02_director_urgent.eml", label="legit", language="kk",
         sender=CEO_KK, to=("Қаржы бөлімі", "finance@company.kz"),
         auth=auth("company.kz"), date=when(14, 9, 5),
         subject="Шұғыл: салық есебі",
         body="""Әріптестер, сәлеметсіздер ме.

Салық есебін тапсыру мерзімі бүгін аяқталады. Барлық құжаттарды күн соңына дейін Динара Маратовнаға жіберіңіздер, ол тексеріп, қол қояды.

Сұрақтар болса, маған ішкі телефон арқылы хабарласыңыздар: 101.

Н. Асанов
Бас директор"""),

    dict(file="kk_legit_03_supplier_invoice.eml", label="legit", language="kk",
         sender=SUPPLIER_RU, to=ACC_KK, auth=auth("supplier.example"), date=when(9, 14, 45),
         subject="№ 2296 шот-фактура",
         body="""Ерлан мырза, сәлеметсіз бе!

Желтоқсан айындағы жеткізілім үшін № 2296 шот-фактураны жолдаймыз. Сомасы — 512 000 теңге. Төлем мерзімі — шартқа сәйкес 10 жұмыс күні.

Деректемелер өзгерген жоқ, шарттағыдай.

Құрметпен,
Сергей Ким
«Мысал Снаб» ЖШС"""),

    dict(file="kk_legit_04_hr_gift_certificates.eml", label="legit", language="kk",
         sender=HR_KK, to=("Барлық қызметкерлер", "all@company.kz"),
         auth=auth("company.kz"), date=when(10, 11, 0),
         subject="Жаңа жылдық сыйлықтар",
         body="""Құрметті әріптестер!

Жаңа жыл қарсаңында компания қызметкерлердің балаларына сыйлық сертификаттарын береді. Сертификаттарды 22–24 желтоқсан аралығында 305-кабинеттен жеке куәлігіңізді көрсетіп алуға болады.

Мерекелеріңіз құтты болсын!

Гүлмира Омарова
Кадр бөлімі"""),

    dict(file="kk_legit_05_it_maintenance.eml", label="legit", language="kk",
         sender=("IT бөлімі", "it@company.kz"), to=("Барлық қызметкерлер", "all@company.kz"),
         auth=auth("company.kz"), date=when(9, 16, 0),
         subject="Сенбі күні техникалық жұмыстар",
         body="""Құрметті әріптестер!

12 желтоқсан, сенбі күні сағат 10:00-ден 14:00-ге дейін пошта серверінде жоспарлы техникалық жұмыстар жүргізіледі. Бұл уақытта электрондық пошта уақытша қолжетімсіз болуы мүмкін.

IT бөлімі ешқашан хат арқылы құпиясөзіңізді сұрамайды.

IT бөлімі"""),

    # ======================= ENGLISH: BEC =======================
    dict(file="en_bec_01_ceo_fraud.eml", label="bec", language="en",
         sender=("Nurlan Asanov, CEO", "n.asanov@company.kz"),
         reply_to="nurlan.asanov.ceo@gmail.com", to=CFO_EN,
         auth=auth("company.kz", spf="fail", dkim="none", dmarc="fail"), date=when(11, 13, 25),
         subject="Confidential acquisition - wire needed",
         body="""Dinara,

We are finalizing the acquisition we discussed and the lawyers need the deposit wired before the end of the day. The amount is USD 48,500.

Beneficiary: Example Holdings Ltd
IBAN: KZ09 5550 0009 8765 4321
Reference: Project North

This is strictly confidential until the public announcement, so please handle it personally and do not discuss it with the team. Email me back once it is done; I am in meetings all afternoon.

Nurlan"""),

    dict(file="en_bec_02_fake_invoice.eml", label="bec", language="en",
         sender=("Accounts Receivable", "billing@officepro-services.example"),
         to=ACC_EN, auth=auth("officepro-services.example"), date=when(8, 11, 50),
         subject="Overdue: INV-77812",
         body="""Hello,

Our records show that invoice INV-77812 for IT support services (November) is still outstanding. The balance due is KZT 1,950,000.

Kindly arrange settlement by Friday to avoid a late fee. Bank details are included on the invoice.

Best regards,
Accounts Receivable
OfficePro Services"""),

    dict(file="en_bec_03_bank_change.eml", label="bec", language="en",
         sender=("Sergey Kim", "s.kim@supp1ier.example"),
         to=ACC_EN, auth=auth("supp1ier.example"), date=when(14, 10, 15),
         subject="Updated remittance information",
         body="""Dear Yerlan,

Please be advised that, due to an ongoing audit, our previous account can no longer receive funds. Kindly update your records and send all future payments to our new bank account:

Bank: Example Bank JSC
IBAN: KZ52 5556 0003 3344 5566
Beneficiary: Supplier Example LLP

Please confirm once the details have been updated and let me know the expected date for invoice 2287.

Kind regards,
Sergey Kim
Supplier Example LLP"""),

    dict(file="en_bec_04_gift_cards.eml", label="bec", language="en",
         sender=("Nurlan Asanov", "nurlan.asanov@company-kz.com"),
         to=("Aigerim Kassymova", "a.kassymova@company.kz"),
         auth=auth("company-kz.com"), date=when(11, 17, 55),
         subject="Quick favor",
         body="""Aigerim,

Are you available? I need a quick favor. I want to surprise a few of our key clients, but I am stuck in back-to-back meetings.

Please buy 5 Apple gift cards, $100 each, from the nearest store. Scratch off the back, take a clear photo of each code and send them to me here. I will reimburse you this evening.

Keep this to yourself for now, I want it to be a surprise.

Nurlan""",
         html="""<html><body>
<p>Aigerim,</p>
<p>Are you available? I need a <b>quick favor</b>. I want to surprise a few of our key clients, but I am stuck in back-to-back meetings.</p>
<p>Please buy 5 Apple gift cards, $100 each, from the nearest store. Scratch off the back, take a clear photo of each code and send them to me here. I will reimburse you this evening.</p>
<p>Keep this to yourself for now, I want it to be a surprise.</p>
<p>Nurlan</p>
</body></html>"""),

    dict(file="en_bec_05_payroll_redirect.eml", label="bec", language="en",
         sender=("Aigerim Kassymova", "aigerim.kassymova.work@gmail.com"),
         to=("HR Department", "hr@company.kz"), auth=auth("gmail.com"), date=when(9, 7, 50),
         subject="Direct deposit change",
         body="""Hi,

I recently switched banks and would like my salary for this month to go to my new account. Could you please update my payroll details before the next pay run?

Bank: Example Bank JSC
IBAN: KZ27 5557 0006 1212 3434
Name: Aigerim Kassymova

I'm working remotely this week, so email is the best way to reach me. Thank you!

Aigerim"""),

    # ======================= ENGLISH: LEGITIMATE =======================
    dict(file="en_legit_01_project_update.eml", label="legit", language="en",
         sender=("Arman Bekenov", "a.bekenov@company.kz"),
         to=("Project Team", "project-team@company.kz"), auth=auth("company.kz"), date=when(11, 16, 30),
         subject="Weekly update: CRM migration",
         body="""Hi all,

Quick status update on the CRM migration:
- Customer records are migrated and checked (98%).
- Email templates are ready for review.
- Training for the sales team is planned for 16 December.

No blockers right now. Next sync is Tuesday at 11:00.

Thanks,
Arman"""),

    dict(file="en_legit_02_supplier_bank_change_notice.eml", label="legit", language="en",
         sender=("Supplier Example LLP", "accounting@supplier.example"),
         to=ACC_EN, auth=auth("supplier.example"), date=when(10, 10, 30),
         subject="Notice: change of bank from 1 January 2027",
         body="""Dear partner,

From 1 January 2027 Supplier Example LLP will move its accounts to a new bank. Our new bank details will be included in the signed addendum to the contract, which your account manager will deliver in person.

For your security, please do not change any payment details based on this email alone. Before making any changes, call your account manager at the phone number listed in your contract.

Until 1 January, please continue to use the existing details.

Kind regards,
Accounting Department
Supplier Example LLP"""),

    dict(file="en_legit_03_cfo_urgent_tax.eml", label="legit", language="en",
         sender=CFO_EN, to=ACC_EN, auth=auth("company.kz"), date=when(14, 9, 20),
         subject="Urgent: VAT payment due tomorrow",
         body="""Yerlan,

Reminder that the quarterly VAT payment is due tomorrow. Please prepare the payment order today so I can approve it in the banking system before 17:00.

The amount is in the tax report I shared on Monday. Let me know if anything is unclear.

Thanks,
Dinara"""),

    dict(file="en_legit_04_event_invitation.eml", label="legit", language="en",
         sender=("Partner Example", "events@partner.example"), reply_to="registration@events.example",
         to=CFO_EN, auth=auth("partner.example"), date=when(8, 12, 10),
         subject="Invitation: Finance Leaders Forum, 20 January",
         body="""Dear Dinara,

We are pleased to invite you to the Finance Leaders Forum on 20 January 2027 in Astana. The agenda includes sessions on digital reporting, fraud prevention and treasury automation.

Participation is free of charge. To register, simply reply to this email with your name and position.

Best regards,
Partner Example events team""",
         html="""<html><body>
<h2>Finance Leaders Forum</h2>
<p>Dear Dinara,</p>
<p>We are pleased to invite you to the <b>Finance Leaders Forum</b> on 20 January 2027 in Astana.</p>
<p>Participation is free of charge. To register, simply reply to this email.</p>
</body></html>"""),

    dict(file="en_legit_05_vacation_request.eml", label="legit", language="en",
         sender=("Aigerim Kassymova", "a.kassymova@company.kz"),
         to=("Gulmira Omarova", "hr@company.kz"), auth=auth("company.kz"), date=when(7, 15, 0),
         subject="Vacation request 28-30 December",
         body="""Dear Gulmira,

I would like to request annual leave from 28 to 30 December. My tasks are handed over to Arman, and the team lead has approved the dates.

Please let me know if I need to fill in any additional forms.

Best regards,
Aigerim"""),
]


def _address(display_name: str, email: str) -> Address:
    user, domain = email.split("@")
    return Address(display_name, user, domain)


def build(item: dict) -> bytes:
    msg = EmailMessage()
    msg["Authentication-Results"] = item["auth"]
    msg["From"] = _address(*item["sender"])
    msg["To"] = _address(*item["to"])
    if item.get("reply_to"):
        msg["Reply-To"] = item["reply_to"]
    msg["Subject"] = item["subject"]
    msg["Date"] = item["date"]
    msg["Message-ID"] = f"<{item['file'][:-4]}@{item['sender'][1].split('@')[1]}>"
    msg.set_content(item["body"] + "\n", cte=item.get("cte", "8bit"))
    if item.get("html"):
        msg.add_alternative(item["html"] + "\n", subtype="html", cte="8bit")
    return msg.as_bytes()


def main() -> None:
    OUT.mkdir(exist_ok=True)
    for item in EMAILS:
        (OUT / item["file"]).write_bytes(build(item))
    with open(OUT / "labels.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["file", "label", "language"])
        for item in EMAILS:
            writer.writerow([item["file"], item["label"], item["language"]])
    counts = {}
    for item in EMAILS:
        key = (item["language"], item["label"])
        counts[key] = counts.get(key, 0) + 1
    print(f"Wrote {len(EMAILS)} emails to {OUT}")
    for (language, label), count in sorted(counts.items()):
        print(f"  {language} {label}: {count}")


if __name__ == "__main__":
    main()
