````md
# KPFU TechPractice Site Monitor (v2)

Небольшой проект для технологической практики: внешний мониторинг и экспресс-аудит публичного сайта (без логинов и доступов).
Проверяет доступность страниц, скорость, изменения контента, базовые security headers, пользовательские ссылки, а также дает быстрые SEO/A11y сигналы и формирует отчеты.

## Что проверяем
- Доступность: HTTP status (< 400 - ok), ошибки/таймауты
- Скорость: TTFB (время до первого байта) и total_ms (полное время ответа)
- Контент: изменился ли текст страницы (hash по "видимому тексту")
- Security headers: HSTS/CSP/X-Frame-Options/X-Content-Type-Options/Referrer-Policy/Permissions-Policy
- Качество: <title>, meta description, H1, meta viewport, lang, alt у изображений, label/aria-label у полей форм
- Broken links: проверка только пользовательских ссылок (<a>), без CSS/PNG/иконок и т.п.

## Структура проекта
- `monitor.py` - основной скрипт
- `config.json` - настройки (seed URL, авто-подбор из sitemap, crawl, фильтры, пороги скорости)
- `baseline.json` - база хэшей (для changed)
- `reports/` - результаты запусков
  - `<YYYYMMDD_HHMMSS>/pages.csv` - метрики по всем страницам
  - `<YYYYMMDD_HHMMSS>/issues.csv` - список проблем (P1/P2/P3)
  - `<YYYYMMDD_HHMMSS>/broken_links.csv` - проблемные пользовательские ссылки (если есть)
  - `<YYYYMMDD_HHMMSS>/summary.md` - краткая сводка
  - `<YYYYMMDD_HHMMSS>/report.html` - удобный HTML-отчет
  - `history/run_history.csv` - история запусков (одна строка на запуск)
  - `history/pages_history.csv` - история по страницам (много строк)

## Установка
Требуется Python 3.10+.

```bash
py -m venv .venv
.venv\Scripts\pip install -r requirements.txt
````

## Запуск

### Первый запуск (создать baseline)

```bash
.venv\Scripts\python monitor.py --config config.json --out reports --update-baseline
```

### Обычные запуски

```bash
.venv\Scripts\python monitor.py --config config.json --out reports
```

## Как читать результаты

### pages.csv (главное)

* `ok` - 1 если status < 400
* `status_code` - HTTP код
* `ttfb_ms` - время до первого байта
* `total_ms` - общее время ответа
* `bytes` - размер ответа
* `changed` - 1 если контент изменился относительно baseline
* `score` - условная оценка качества 0-100 (быстрый индекс)
* `title_len/desc_len/h1_count` - SEO/структура
* `viewport_present/lang_present` - мобильность/доступность
* `images_missing_alt/inputs_without_label` - A11y сигналы
* `hdr_*` - наличие security headers (1 есть, 0 нет)

### issues.csv

Список проблем по страницам:

* `severity`: P1 (критично), P2 (важно), P3 (желательно)
* `category`: Availability/Perf/Security/SEO/A11y/Content/UX/Expect
* `what/details`: что именно и почему

### broken_links.csv

Пары "откуда -> куда", где пользовательская ссылка не открылась (status >= 400 или ошибка сети).
Служебные и статические файлы (css/js/png/favicon) не проверяются.

## Настройка config.json

Ключевые поля:

* `targets.seed_urls` - стартовые URL (обязательный минимум)
* `targets.auto_discover` - автосбор URL из sitemap (ограничивается `max_urls_from_sitemap`)
* `targets.crawl` - краулинг с глубиной `max_depth` (чтобы собрать еще страницы)
* `link_check.ignore_regex` - игнор паттернов (например `/wp-json/oembed/`)
* `link_check.ignore_extensions` - игнор расширений (иконки/картинки/шрифты)
* `thresholds.slow_ms_warn/slow_ms_crit` - пороги "медленно"

## Примечания

* Это внешний аудит: не требует доступа к серверу и не вносит изменений на сайт.
* Метрики скорости зависят от сети и времени суток, поэтому ценность максимальна в истории `reports/history`.

```
::contentReference[oaicite:0]{index=0}
```
