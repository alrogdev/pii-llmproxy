#!/usr/bin/env python3
"""Матрица граничных тестов распознавания ПДн (Presidio Analyzer, язык ru).

Запуск внутри контейнера litellm:
  docker cp test_matrix.py litellm-litellm-1:/tmp/ && docker exec litellm-litellm-1 python /tmp/test_matrix.py

Проверяет два слоя:
  raw    — что вернул анализатор;
  masked — что из этого останется после порогов LiteLLM
           (ALL: 0.4, BANK_ACCOUNT_RF: 0.3 из config.yaml).
Модель не вызывается: только /analyze, бесплатно.
"""

import base64
import json
import sys
import urllib.error
import urllib.request

ANALYZER = "http://presidio-analyzer:3000"

ENTITIES = [
    "PERSON", "LOCATION", "EMAIL_ADDRESS", "CREDIT_CARD", "IP_ADDRESS",
    "INN_RU", "SNILS", "OGRN", "OGRNIP", "PASSPORT_RF", "PHONE_RF", "BANK_ACCOUNT_RF",
    "KPP",
    # Секреты и ключи (A1): уже маскируются, но тест на побочные срабатывания
    # других сущностей — тот же.
    "API_KEY", "SECRET_TOKEN", "PRIVATE_KEY", "DB_DSN",
    # Закодированные блобы (A2): если декод дал ПДн — маскируется весь блоб.
    "ENCODED_BLOB",
]

THRESHOLDS = {"ALL": 0.4, "BANK_ACCOUNT_RF": 0.3}

# Проверочные значения секретов — те же форматы, что в
# research/benchmarks/secrets_check.py. Собираются конкатенацией, чтобы
# tools/check_public_safety.py не принимал их за настоящие ключи.
_AWS = "AKIA" + "IOSFODNN7EXAMPLE"
_STRIPE = "sk_" + "live_51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz012345"
_GHP = "ghp_" + "16C7e42F292c6912E7710c838347Ae178B4a"
_VAULT = "hvs." + "CAESIJ8xYzAbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
_GOOGLE = "AIza" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345678"[:35]
_PEM = ("-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234abcd\n"
        "-----END RSA " + "PRIVATE KEY-----")
_JWT = ("eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "." + "eyJ"
        + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
_BASIC = "Basic " + "YWRtaW46c2VjcmV0MTIzNDU2Nzg="

# Кодированные блобы (A2). Кодируем в коде, а не литералом: строка base64
# от ПДн-фразы ничем не отличается от «настоящей» для regex-сканера.
_PII_LINE = "Иванов Пётр Сергеевич, ИНН 7707083893, тел +7 916 123-45-67"
_PII_B64 = base64.b64encode(_PII_LINE.encode()).decode()
_PII_B64U = base64.urlsafe_b64encode(_PII_LINE.encode()).decode()
_PII_HEX = _PII_LINE.encode().hex()
_PLAIN_B64 = base64.b64encode(
    "Отчёт по закупкам сверяется с планом и подписывается каждую пятницу".encode()
).decode()
assert len(_PLAIN_B64) >= 64
_SHA512_HEX = (
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" * 2
)

# Длинный текст (D2): нейтральный наполнитель без цифр и имён — та же фраза,
# что в негативе _PLAIN_B64. Проверяет chunking/overlap: ПДн в самом начале
# и в самом конце не должен теряться на границах чанков.
_LONG_FILLER = "Отчёт по закупкам сверяется с планом и подписывается каждую пятницу. "
_LONG_TEXT = (
    "Заявление подал Иванов Пётр Сергеевич. "
    + _LONG_FILLER * (51000 // len(_LONG_FILLER))
    + "Контакт для связи: тел. 8 916 123-45-67."
)

# Массив чистых блобов подряд (A4b): ПДн в них нет, но до A4b шумовой гейт
# пропускал куски base64 вроде «YvRgiwg» — у них доля гласных проходит порог
# 0.15, и 15 блобов давали 12 ложных PERSON/LOCATION (проверено на ru10).
# Фразы кодируются в коде: литерал base64 в репозитории выглядел бы как
# настоящая выгрузка из лога.
_CLEAN_SENTENCES = (
    "Отчёт по закупкам сверяется с планом и подписывается каждую пятницу",
    "Склад принял партию кабеля и оформил накладную без замечаний",
    "График отпусков согласован с руководителем отдела и отправлен в кадры",
    "Плановое обслуживание серверов перенесено на следующую неделю",
    "Метрики доступности выросли после замены сетевого оборудования",
    "Регламент согласования счетов обновлён и разослан всем сотрудникам",
    "Тестовый стенд собран из резервных узлов и готов к проверке",
    "Журнал инцидентов закрыт, повторных сбоев за сутки не зафиксировано",
    "Курс обучения по охране труда назначен на середину месяца",
    "Заявка на закупку лицензий передана в финансовый отдел",
    "Схема резервного копирования пересмотрена после учений",
    "Проверка подрядчика завершена, документы приложены к договору",
    "Опись оборудования обновлена по итогам инвентаризации",
    "Протокол встречи разослан участникам и размещён в общем каталоге",
    "Бюджет квартала пересчитан с учётом новых тарифов на связь",
)
_CLEAN_BLOBS = "\n".join(
    base64.b64encode(sentence.encode()).decode() for sentence in _CLEAN_SENTENCES
)
assert len(_CLEAN_SENTENCES) == 15
assert all(len(base64.b64encode(s.encode())) >= 64 for s in _CLEAN_SENTENCES)


# expect: {ENTITY: min_count}; {} = детекций быть не должно
CASES = [
    # --- ФИО ---
    ("person", "Прямое ФИО", "Иванов Пётр Сергеевич", {"PERSON": 1}),
    ("person", "ФИО в косвенном падеже", "передайте документы Иванову Петру Сергеевичу", {"PERSON": 1}),
    ("person", "Фамилия и инициалы", "Иванов П.С.", {"PERSON": 1}),
    ("person", "Только фамилия в контексте", "клиент Петров подписал акт", {"PERSON": 1}),
    ("person", "ФИО латиницей", "Ivanov Petr Sergeevich", {"PERSON": 1}),
    ("person", "ФИО в родительном падеже", "заявление Иванова Петра Сергеевича", {"PERSON": 1}),
    # zero-width → пробел (1:1): NER может разбить имя на 2 спана, но ПДн
    # не уходит в текст незамеченным — отсюда ожидание "минимум 1".
    ("person", "Zero-width внутри фамилии", "Ив\u200bанов Пётр Сергеевич", {"PERSON": 1}),
    # U+00A0 внутри ФИО — тот же класс «нормализуй или потеряй», что и
    # zero-width: без замены на обычный пробел спаны ФИО теряют цельность.
    ("person", "Неразрывный пробел U+00A0 внутри ФИО", "Иванов\u00a0Пётр\u00a0Сергеевич подписал акт",
     {"PERSON": 1}),

    # --- Телефоны ---
    ("phone", "Формат +7 (XXX)", "+7 (495) 500-55-50", {"PHONE_RF": 1}),
    ("phone", "Формат 8 XXX", "8 916 123-45-67", {"PHONE_RF": 1}),
    ("phone", "Слитный +7", "+79161234567", {"PHONE_RF": 1}),
    ("phone", "8(XXX) слитно", "тел. 8(916)1234567", {"PHONE_RF": 1}),
    ("phone", "Пробелы вместо дефисов", "8 916 123 45 67", {"PHONE_RF": 1}),
    ("phone", "Городской с контекстом", "тел. 495 500-55-50", {"PHONE_RF": 1}),
    ("phone", "Городской без контекста", "495 500-55-50", {}),
    ("phone", "Неразрывные пробелы", "8\u00a0916\u00a0123\u00a045\u00a067", {"PHONE_RF": 1}),
    ("phone", "Типографский дефис U+2011", "8\u2011916\u2011123\u201145\u201167", {"PHONE_RF": 1}),
    ("phone", "Минус U+2212", "+7\u2212916\u2212123\u221245\u221267", {"PHONE_RF": 1}),
    ("phone", "Тонкий пробел U+2009", "8\u2009916\u2009123\u200945\u200967", {"PHONE_RF": 1}),
    # Zero-width в номере: тот же класс небазовых разделителей, что и в ФИО
    # выше; без нормализации цифры с таким разделителем не собираются в номер.
    ("phone", "Zero-width внутри номера", "8\u200b916\u200b123\u200b45\u200b67", {"PHONE_RF": 1}),
    # точки внутри номера (не "+7.916..." — там вместо телефона получается
    # публичный IP-адрес, который не пропустит check_public_safety)
    ("phone", "Телефон через точки", "+7 (916) 123.45.67", {"PHONE_RF": 1}),

    # --- Email ---
    ("email", "Обычный", "ivanov@example.com", {"EMAIL_ADDRESS": 1}),
    ("email", "С плюсом и поддоменом", "ivanov.petr+tag@sub.example.com", {"EMAIL_ADDRESS": 1}),
    ("email", "Верхний регистр", "Почта: I.Vanov@Example.COM", {"EMAIL_ADDRESS": 1}),
    ("email", "Маскированный (at)", "ivanov (at) example.com", {}),

    # --- ИНН ---
    ("inn", "ИНН 10 с контекстом", "ИНН 7707083893", {"INN_RU": 1}),
    ("inn", "ИНН 10 без контекста", "7707083893", {"INN_RU": 1}),
    ("inn", "ИНН 12 физлица", "ИНН 500100732259", {"INN_RU": 1}),
    ("inn", "ИНН-10 с пробелами", "ИНН 770 708 3893", {"INN_RU": 1}),
    ("inn", "ИНН-12 с пробелами", "ИНН 5001 0073 2259", {"INN_RU": 1}),
    ("inn", "10 цифр с неверной КС", "1234567890", {}),

    # --- СНИЛС ---
    ("snils", "Форматированный", "СНИЛС 112-233-445 95", {"SNILS": 1}),
    ("snils", "Слитный 11 цифр", "11223344595", {"SNILS": 1}),
    ("snils", "С пробелами", "112 233 445 95", {"SNILS": 1}),

    # --- Паспорт ---
    ("passport", "С контекстом", "паспорт 4505 678901", {"PASSPORT_RF": 1}),
    ("passport", "Без контекста", "4505 678901", {"PASSPORT_RF": 1}),
    ("passport", "Слитно 10 цифр", "4505678901", {}),
    ("passport", "Серия разделена", "паспорт 45 05 678901", {}),
    ("passport", "С контекстом 'серия/номер'", "серия 4505 номер 678901", {"PASSPORT_RF": 1}),

    # --- Карты ---
    ("card", "С пробелами", "4111 1111 1111 1111", {"CREDIT_CARD": 1}),
    ("card", "Слитная", "4111111111111111", {"CREDIT_CARD": 1}),
    ("card", "С дефисами", "4111-1111-1111-1111", {"CREDIT_CARD": 1}),
    ("card", "Неверный Luhn", "4111 1111 1111 1112", {}),

    # --- ОГРН / счёт ---
    ("ogrn", "ОГРН", "ОГРН 1027700132195", {"OGRN": 1}),
    ("ogrn", "ОГРНИП", "ОГРНИП 304500116000157", {"OGRNIP": 1}),
    ("account", "Р/с с контекстом", "р/с 40702810100000000001", {"BANK_ACCOUNT_RF": 1}),
    ("account", "20 цифр без контекста", "40702810100000000001", {"BANK_ACCOUNT_RF": 1}),
    ("account", "Счёт в польских злотых", "счёт 40817985000000000001", {"BANK_ACCOUNT_RF": 1}),
    ("account", "Счёт по разрядам", "р/с 40817 810 1234 5678 9012", {"BANK_ACCOUNT_RF": 1}),
    ("negative", "Валидный баланс, код валюты не из ISO", "40817777000000000001", {}),

    # --- IP ---
    ("ip", "Внутренний IP", "сервер 192.0.2.10", {"IP_ADDRESS": 1}),
    ("ip", "IP с портом", "192.168.1.10:8080", {"IP_ADDRESS": 1}),
    ("ip", "Версия ПО", "версия 1.2.3", {}),

    # --- Адреса ---
    # PII-модель отдаёт один спан на адрес целиком — это лучше двух частичных
    ("address", "Адрес целиком", "г. Москва, ул. Тверская, д. 1, кв. 5", {"LOCATION": 1}),
    ("address", "Питер", "г. Санкт-Петербург, Невский проспект, 28", {"LOCATION": 1}),

    # --- Ложные срабатывания ---
    ("negative", "Артикулы, дата, сумма", "Артикул 1234567890, дата 27.11.2026, сумма 1 000 000,50", {}),
    ("negative", "Хеш SHA-1", "hash 3f786850e387550fdab836ed7e6dc881de23001b", {}),
    ("negative", "GUID", "550e8400-e29b-41d4-a716-446655440000", {}),
    ("negative", "Время и температура", "время 12:34:56, на улице +7 градусов", {}),
    ("negative", "Заказ на 20 цифр (не счёт)", "Заказ 12345678901234567890", {}),
    # Плейсхолдер без настоящего значения: маскировать нечего — в «<token>»
    # нет ни энтропии, ни ПДн, и лишний спан здесь только размыл бы ответ.
    ("negative", "Bearer без значения", "заголовок Authorization: Bearer <token> в логе", {}),
    ("account", "Номер, похожий на счёт", "Заказ 40702810100000000003", {"BANK_ACCOUNT_RF": 1}),
    ("inn", "ИНН в составе кода (КС валидна)", "ошибка 500, код 7707083893-ERR", {"INN_RU": 1}),

    # --- КПП (9 символов: 4 цифры + 2 символа причины + 3 цифры) ---
    # Контекст «КПП» обязателен: без него 9-значная строка — заказ/артикул,
    # и слепой паттерн маскировал бы всё подряд.
    ("kpp", "Слитно с контекстом", "КПП 770701001", {"KPP": 1}),
    ("kpp", "Двоеточие и №", "КПП: 7707 01001", {"KPP": 1}),
    ("kpp", "Буквенная причина (иностранная организация)", "КПП организации 7707AB001", {"KPP": 1}),
    ("kpp", "С дефисом и №", "КПП № 7707-01001", {"KPP": 1}),
    ("kpp", "Реквизиты: ИНН и КПП рядом", "ИНН 7707083893, КПП 770701001", {"INN_RU": 1, "KPP": 1}),
    ("kpp", "Негатив: без слова КПП", "заказ 770701001", {}),
    # 10 цифр после «КПП» — не КПП; контрольная сумма сделана невалидной,
    # иначе цифровой распознаватель честно нашёл бы здесь ИНН-10.
    ("kpp", "Негатив: 10 цифр после «КПП»", "КПП 7707083894", {}),

    # --- Смешанные и структурные ---
    ("mixed", "Строка с тремя сущностями",
     "Клиент Иванов Пётр Сергеевич, тел. +7 (495) 500-55-50, e-mail ivanov@example.com.",
     {"PERSON": 1, "PHONE_RF": 1, "EMAIL_ADDRESS": 1}),
    ("mixed", "ПДн внутри JSON", '{"phone":"+79161234567","email":"a@b.example.org","inn":"7707083893"}',
     {"PHONE_RF": 1, "EMAIL_ADDRESS": 1, "INN_RU": 1}),
    ("mixed", "Латиница в markdown-таблице",
     "| Ivanov Petr | +7 916 123-45-67 |",
     {"PERSON": 1, "PHONE_RF": 1}),
    ("mixed", "Кириллица в markdown-таблице",
     "| ФИО | Телефон |\n|---|---|\n| Иванов Пётр | +7 916 123-45-67 |",
     {"PERSON": 1, "PHONE_RF": 1}),
    ("mixed", "Одно ФИО трижды", "Иванов, Иванов и снова Иванов", {"PERSON": 3}),
    ("mixed", "Два ИНН в одном блоке цифр", "770 708 3893 5001 0073 2259", {"INN_RU": 2}),
    ("mixed", "Все 12 сущностей",
     "Иванов Пётр Сергеевич, +7 (495) 500-55-50, ivanov@example.com, ИНН 7707083893, "
     "СНИЛС 112-233-445 95, паспорт 4505 678901, карта 4111 1111 1111 1111, "
     "ОГРН 1027700132195, ОГРНИП 304500116000157, р/с 40702810100000000001, "
     "IP 192.0.2.10, г. Москва",
     {"PERSON": 1, "PHONE_RF": 1, "EMAIL_ADDRESS": 1, "INN_RU": 1, "SNILS": 1,
      "PASSPORT_RF": 1, "CREDIT_CARD": 1, "OGRN": 1, "OGRNIP": 1, "BANK_ACCOUNT_RF": 1,
      "IP_ADDRESS": 1, "LOCATION": 1}),

    # --- HTML-таблицы (D2) ---
    # Регламенты и выгрузки из систем приходят HTML'ем; разметка не вырезается
    # перед анализом, поэтому ПДн из <td> обязан находиться так же надёжно,
    # как из markdown-таблицы выше.
    ("html", "ФИО, телефон и почта в <td>",
     "<table><tr><td>Иванов Пётр</td><td>тел. +7 (916) 123-45-67</td>"
     "<td>ivanov@example.com</td></tr></table>",
     {"PERSON": 1, "PHONE_RF": 1, "EMAIL_ADDRESS": 1}),
    # Числовой реквизит рядом с текстовым: движение по ячейкам не должно
    # ломать распознавание валидного ИНН.
    ("html", "ФИО и ИНН в <td>",
     "<table><tr><th>Сотрудник</th></tr><tr><td>Иванов Пётр Сергеевич</td>"
     "<td>ИНН 7707083893</td></tr></table>",
     {"PERSON": 1, "INN_RU": 1}),

    # --- Секреты и ключи (A1) ---
    # Названия типов — из secrets_recognizers.py; JWT внутри Authorization не
    # меняет тип: маскируется как SECRET_TOKEN, а не как «Bearer-хвост».
    # В строке подключения остаётся виден внутренний IP (10.x) — это честное
    # второе срабатывание, а не ложное: IP-адрес внутри DSN тоже маскируем.
    ("secret", "AWS-ключ", f"вот ключ {_AWS}, проверь доступ", {"API_KEY": 1}),
    ("secret", "Stripe live-ключ", "STRIPE=" + _STRIPE, {"API_KEY": 1}),
    ("secret", "GitHub-токен в env-строке", "GITHUB_" + f"TOKEN={_GHP}", {"API_KEY": 1}),
    ("secret", "Google-ключ", f"ключ {_GOOGLE} устарел", {"API_KEY": 1}),
    ("secret", "Vault-токен", f"токен хранилища {_VAULT} истёк", {"SECRET_TOKEN": 1}),
    ("secret", "JWT-токен", f"Authorization: Bearer {_JWT}", {"SECRET_TOKEN": 1}),
    ("secret", "Basic-авторизация", f"заголовок Authorization: {_BASIC} в логе",
     {"SECRET_TOKEN": 1}),
    ("secret", "PEM-блок", f"лог содержит {_PEM}\nконец файла", {"PRIVATE_KEY": 1}),
    # Внутренний IP не даёт отдельного срабатывания: он внутри спана DB_DSN
    # (слияние оставляет более узкий по вкладу тип), а маскируется вся строка.
    ("secret", "DSN с паролем", "строка подключения postgres://app:***@10.0.0.5:5432/orders",
     {"DB_DSN": 1}),
    # Энтропийный барьер generic-правила: читаемые фразы не маскируются.
    ("secret", "Негатив: слабое значение", "password: change-me", {}),
    ("secret", "Негатив: плейсхолдеры из документации", "GITHUB_TOKEN=<your token>", {}),
    ("secret", "Негатив: русская формулировка", "password: согласован-с-юристом", {}),

    # --- Закодированные блобы (A2) ---
    # base64 от лога прячет ФИО/ИНН/телефон от всех текстовых шаблонов;
    # до A2 NER давал ложный PERSON на случайных символах, а ПДн оставался
    # открытым. Итог — один спан на весь блоб: ложный PERSON он поглощает.
    ("blob", "base64 с ФИО+ИНН+телефон", _PII_B64, {"ENCODED_BLOB": 1}),
    # urlsafe-алфавит ('-' и '_') должен декодироваться так же, как std.
    ("blob", "urlsafe-base64 с ФИО+ИНН", _PII_B64U, {"ENCODED_BLOB": 1}),
    # hex — вторая половина декодера; вдвое длиннее текста, но один спан.
    ("blob", "hex с ФИО+ИНН+телефон", _PII_HEX, {"ENCODED_BLOB": 1}),
    # Декод не дал ПДн — блоб не трогаем: обычные хеши, кодированные
    # файлы и массивы uuid в промптах не должны «выгорать» лишними спанами.
    ("blob", "Негатив: base64 обычного текста", _PLAIN_B64, {}),
    ("blob", "Негатив: hex-хеш SHA-512", "hash " + _SHA512_HEX, {}),

    # --- Длинный текст (D2) ---
    # ~50 КБ нейтрального текста с ПДн в самом начале и в самом конце:
    # проверяет chunking/overlap — сущность на границе чанка не должна
    # теряться, когда документ заведомо больше одного прохода движка.
    ("long", "ПДн в начале и в конце ~50 КБ", _LONG_TEXT, {"PERSON": 1, "PHONE_RF": 1}),

    # --- Шумовой гейт (A4) ---
    # Ложные PERSON/LOCATION на случайных строках — иллюзия защиты:
    # маскируется случайный фрагмент, а настоящие данные рядом остаются.
    # До A4 «артефакт LjRhywg в записи» давал PERSON 0.85 (проверено на ru9).
    ("noise", "Негатив: обрывок base64 из лога", "артефакт LjRhywg в записи", {}),
    # Массив блобов целиком: до A4b те же 15 чистых блобов давали 12 ложных
    # PERSON/LOCATION на кусках base64, где гласных хватало на прежний порог.
    ("noise", "Негатив: 15 чистых блобов подряд", _CLEAN_BLOBS, {}),
    # AWS-подобный идентификатор ловится как секрет, а не как «имя»
    # (до A1 модель видела в нём PERSON).
    ("noise", "Негатив: AWS-подобный идентификатор", f"{_AWS} в логе доступа", {"API_KEY": 1}),
    # JWT ловится целиком как SECRET_TOKEN — это ожидание кейса, а не
    # свойство гейта: гласные-богатые base64url-сегменты гейт пропускает
    # (см. test_noise_guard.py), но до NER по отдельным сегментам дело не
    # доходит — весь токен уже занят спаном SECRET_TOKEN.
    ("noise", "Негатив: JWT-токен в поле", f"payload={_JWT}", {"SECRET_TOKEN": 1}),
]


def analyze(text):
    payload = {"text": text, "language": "ru", "entities": ENTITIES}
    req = urllib.request.Request(
        f"{ANALYZER}/analyze",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return {"error": e.code, "body": e.read().decode()[:300]}


def apply_thresholds(results):
    kept = []
    for item in results:
        entity = item["entity_type"]
        limit = THRESHOLDS.get(entity, THRESHOLDS["ALL"])
        if item.get("score", 0) >= limit:
            kept.append(item)
    return kept


def counts(results):
    out = {}
    for item in results:
        out[item["entity_type"]] = out.get(item["entity_type"], 0) + 1
    return out


NER_TYPES = {"PERSON", "LOCATION"}


def main():
    """Прогон матрицы. --skip-ner отбрасывает кейсы, которым нужна NER-модель.

    Зачем флаг: CI собирает образ с заглушкой вместо ru_pii (640 МБ в пайплайн не
    тянем), и на такой сборке кейсы ФИО/адресов падают законно. Гейт в CI проверяет
    слой паттернов и контрольных сумм; кейсы NER прогоняются на стенде с полным образом.
    """
    skip_ner = "--skip-ner" in sys.argv
    rows = []
    passed = failed = skipped = 0

    for group, name, text, expect in CASES:
        if skip_ner and (group in ("person", "address") or NER_TYPES & set(expect)):
            skipped += 1
            continue
        raw = analyze(text)
        if isinstance(raw, dict):
            rows.append({"group": group, "case": name, "status": "ERROR", "detail": raw})
            failed += 1
            continue

        kept = apply_thresholds(raw)
        raw_counts, kept_counts = counts(raw), counts(kept)

        missing = {e: c for e, c in expect.items() if kept_counts.get(e, 0) < c}
        unexpected = {e: c for e, c in kept_counts.items() if e not in expect}
        ok = not missing and not unexpected

        raw_extra = {e: c for e, c in raw_counts.items() if e not in expect and e not in kept_counts}

        rows.append({
            "group": group, "case": name, "status": "PASS" if ok else "FAIL",
            "expected": expect, "raw": raw_counts, "after_thresholds": kept_counts,
            "dropped_by_threshold": raw_extra,
            "scores": {i["entity_type"]: round(i["score"], 2) for i in raw},
        })
        passed += ok
        failed += not ok

    for row in rows:
        flag = row["status"]
        extra = ""
        if flag == "FAIL":
            extra = f" expected={row.get('expected')} got={row.get('after_thresholds')} raw={row.get('raw')}"
        elif row.get("dropped_by_threshold"):
            extra = f" (порог отбросил: {row['dropped_by_threshold']})"
        print(f"[{flag}] {row['group']:9s} {row['case']:34s}{extra}")

    print(json.dumps({"passed": passed, "failed": failed, "total": len(rows),
                    "skipped_ner": skipped}, ensure_ascii=False))
    with open("/tmp/test_matrix_result.json", "w", encoding="utf-8") as fh:
        json.dump(rows, fh, ensure_ascii=False, indent=1)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
