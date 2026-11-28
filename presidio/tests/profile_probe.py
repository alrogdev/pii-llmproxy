import time

t0 = time.time()
from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer import AnalyzerEngineProvider

full = AnalyzerEngineProvider(analyzer_engine_conf_file='/app/analyzer.yaml').create_engine()
print('engine load %.1fs' % (time.time() - t0), flush=True)
from presidio_ru_recognizers import register_all_ru_recognizers
register_all_ru_recognizers(full.registry)
from bank_account_gate import BankAccountGateRecognizer
full.registry.add_recognizer(BankAccountGateRecognizer())
from extra_recognizers import get_extra_recognizers
for r in get_extra_recognizers():
    full.registry.add_recognizer(r)
from latin_ner import LatinSpacyRecognizer
full.registry.add_recognizer(LatinSpacyRecognizer())
from ru_pii_ner import PiiNameAddressRecognizer
full.registry.add_recognizer(PiiNameAddressRecognizer())

NER = ('SpacyRecognizer', 'LatinSpacyRecognizer', 'PiiNameAddressRecognizer')
names = sorted({type(r).__name__ for r in full.registry.recognizers})
print('total recognizers:', len(full.registry.recognizers))
print('classes:', names, flush=True)

# pattern-only engine with no NLP engine
class _NoNlpEngine:
    """Заглушка NLP-движка: у fast-профиля моделей нет, process_text не вызывается."""

    def is_loaded(self, language=None) -> bool:
        return True

    def load(self) -> None:
        pass

    def get_supported_languages(self):
        return ["ru"]

    def get_supported_entities(self, language=None):
        return []

    def process_text(self, text, language):
        return None


pat = [r for r in full.registry.recognizers if type(r).__name__ not in NER]
reg = RecognizerRegistry(recognizers=pat, global_regex_flags=full.registry.global_regex_flags)
reg.supported_languages = ["ru"]
t0 = time.time()
fast = AnalyzerEngine(registry=reg, nlp_engine=_NoNlpEngine(), supported_languages=["ru"])
print('fast engine build %.2fs' % (time.time() - t0), flush=True)

text = ('Клиент Иванов Пётр Сергеевич, ИНН 7707083893, СНИЛС 112-233-445 95, '
        'телефон +7 (495) 500-55-50, Came to office with Ivanov Petr. Встреча.')
ents = ['PERSON', 'LOCATION', 'EMAIL_ADDRESS', 'CREDIT_CARD', 'IP_ADDRESS', 'INN_RU',
        'SNILS', 'OGRN', 'OGRNIP', 'PASSPORT_RF', 'PHONE_RF', 'BANK_ACCOUNT_RF', 'KPP',
        'ORGANIZATION', 'API_KEY', 'SECRET_TOKEN', 'DB_DSN', 'PRIVATE_KEY', 'ENCODED_BLOB']
t0 = time.time()
res_fast = fast.analyze(text=text, language='ru', entities=ents, return_decision_process=False)
dt = time.time() - t0
print('fast analyze %.3fs' % dt, [(r.entity_type, r.start, r.end, r.score) for r in res_fast], flush=True)
t0 = time.time()
res_full = full.analyze(text=text, language='ru', entities=ents, return_decision_process=False)
print('full analyze %.3fs' % (time.time() - t0), [(r.entity_type, r.start, r.end, r.score) for r in res_full], flush=True)
import resource
print('RSS_MB', resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024, flush=True)
