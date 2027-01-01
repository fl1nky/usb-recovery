# USB Recovery · Исполняемая очередь разработки

Это рабочая карта для независимых агентов: что конкретно делать следующим шагом, где начинать и чем доказать результат. План охватывает все 21 незакрытые ворота на срезе Wave 12 (01.01.2027, `51657ec`). Он не утверждает, что последующие шаги уже реализованы. Актуальные статусы, доказательства и оценки **только** в [roadmap-progress-ru.json](roadmap-progress-ru.json); не копируйте оценки в новый backlog. Идентификаторы `R`, `C`, `M`, `F`, `V`, `B` — ворота продукта; `C5.A1` и подобные — задания внутри ворот, не новые ворота. `P0`–`P8` из [стратегии](competitive-recovery-roadmap.md) — другая шкала.

## 0. Начало каждого сеанса

1. Прочитать [AGENTS.md](../../AGENTS.md), [правила запуска и приёмки](agent-runbook-ru.md), текущий SHA, статус своей ветки, историю изменений и профильный отчёт. Получить актуальный план: `py -3 -B scripts/update-roadmap-data.py --summary`. Проверить предпосылки выбранного подзадания по доказательствам, не по одному статусу.
2. Координатор выбирает первый незакрытый **разблокированный** шаг в списках ниже, назначает одному агенту конкретные файлы и отдельный worktree от общей фиксированной базы. Если шаг уже выполнен с доказательством, перейти к следующему. Если только обещан/начат — воспроизвести его, не создавать второй механизм. Если нужен внешний вход — зафиксировать блокер, не фабриковать результаты, временно взять независимую задачу.
3. До кода зафиксировать scope, положительный тест, отрицательный контроль, предыдущую реализацию/результат, ожидаемые хеши и пределы памяти/места. Не менять ожидаемое поведение закрытого теста ради зелёного статуса. Для новых наборов QA заранее фиксирует seed/manifest/оракул независимо от реализующего агента.
4. Работать только с синтетическими/явно разрешёнными образами, в ограниченной временной папке; источник открывать только на чтение, назначение отдельно, не выполнять elevation или доступ к физическим дискам; проверить размер, свободное место и хеш входа до/после. Не использовать реальные личные архивы/переписки/учётные данные, обход блокировок или извлечение из чужих устройств. Важную проверку на реальном железе/коммерческом ПО отдельно согласует владелец, когда будет готов стенд.
5. Остановить шаг после одного определённого результата: код и негативный тест, независимый воспроизводимый корпус или чёткий отчёт о блокере. Проверить scoped suite, соседние регрессии, сборку (если затронута), `git diff --check`. Точные команды брать из `scripts/test.ps1`, профильных `scripts/test-*.ps1`, `tests/*Tests.ps1` и действующего CI, а не угадывать параметры генераторов. Длительные тесты ограничить, не создавать гигабайты без проверки бюджета.
6. Вернуть координатору handoff: `ID шага / base SHA / итоговый SHA или diff / какие файлы / тестовые команды и PASS-FAIL / входные хеши и ожидаемые-выданные результаты / scoped ограничения / следующие шаги и блокеры / предложенный короткий changelog`. При прерывании сохранить безопасный diff и записать реальную последнюю завершённую проверку, не отмечать незаконченный шаг сделанным.
7. Координатор проверяет непересечение файлов, принимает независимое доказательство и обновляет основной JSON, append-only историю, профильный отчёт и публичный changelog по [инструкции](roadmap-progress-ru.md). Gate становится `done` после всей приёмки его заявленного scope. Успех прототипа не закрывает production gate. Оптимизацию отражать отдельным пунктом с измерениями, а не с обещанным приростом.

### Приоритеты и параллельность

| Поток | Начальный фронт | Следующий фронт | Условия |
|---|---|---|---|
| Каталог | C5.A1 принят; следующий C5.A2 — durable staging | C5.A2 → A3 → A4 → A5; C5.B1 → B2; C6 → C7 | C5-A работает отдельно, C5-B согласует typed identity; C6 сначала возможно проектировать без подключения |
| Надёжность | R5 или R4; R6 feasibility | R7 для каждой принятой транзакции | R4/R5 не писать одновременно в `ResumableCapture`; R6 — отдельный upstream, а не обещанный курсор |
| Медиа | M3: независимый JPEG holdout + dev-набор | M4; M5 пакетная приёмка | не подгонять под holdout; интеграцию в общий pipeline согласовать |
| ФС | F3: одна ФС/один сценарий, затем F4 | F5; F6 по одному узкому профилю | независимые форматы можно делать отдельно; общий экспорт и регистрация — один владелец |
| Образы/RAID | V3: независимые RAW-эталоны; V1 проект цепочки | V1 интеграция; V2 отдельные профили | V1/V3 используют общий reader, один владелец интеграции WEB/pipeline |
| Приёмка | B3: корпус и независимый oracle | B4; B5; C7 end-to-end | стенд для сравнения готовится раньше, замер только после фиксации версий и равной работы |

Эти направления — не требование запустить шесть одновременных писателей. При секционном конфликте занимаются чтением, тестами или следующим независимым форматом. Новые задачи выбирать по конкретному воспроизводимому риску потери/подмены данных, затем качество восстановления, затем время и UX. Профильный код и ссылки ниже проверены в репозитории на исходном срезе; при смене структуры найти новый аналог. Не считать сам факт наличия файла проверкой всего маршрута.

## R · Надёжность и продолжение

### R4 · Дозаполнение опубликованного образа и инвалидация сессий

Предпосылки: R1–R3; сначала общий контракт поколения источника. Старт: [ResumableCapture.cs](../../src/Recovery/Infrastructure/ResumableCapture.cs), [RecoveryVerifiedImage.cs](../../src/Recovery/Recovery/RecoveryVerifiedImage.cs), `RecoverySession.cs`, `RecoverySessionState.cs`, [Wave 7](wave7-resilient-capture.md), [Wave 8](wave8-pending-replay.md).

- **R4.1**. Зафиксировать существующие пути публикации и производные артефакты, схему привязки image/map к поколению. Тест: заполненный ранее неизвестный сектор должен изменять identity; прежние производные нельзя принимать как результат нового образа.
- **R4.2**. Реализовать opt-in маршрут нового поколения из подтверждённых данных и разрешённых новых чтений; не переписывать опубликованные образы поверх читателей, не затирать старую карту. Атомарно связывать образ, карту и хеши, с ошибкой до публикации остаётся прежнее поколение.
- **R4.3**. Проверить открытие, stale checkpoints, зависимый каталог и recovery pipeline; передача в R7: kill до/после commit, повреждённая или чужая карта, нехватка места, изменённый источник, повторный запуск. Приёмка: исходник неизменен, точные новые/старые диапазоны и хеши, старые производные явно инвалидируются; тесты `CaptureProvenanceTests.cs`, `RecoveryContinuityTests.cs` и новый holdout.

### R5 · Справедливость проб между несколькими сеансами

Код: `ResumableCapture.cs`, [tests/ResumableCaptureTests.cs](../../tests/ResumableCaptureTests.cs), `tests/ResumableCaptureWave7HoldoutTests.ps1`. Предпосылка: R2; изменение состояния расписания согласовать с R4.

- **R5.1**. Независимый многосессионный сценарий: длинный неизлечимый пропуск в начале, поздние доступные сектора, смена доступности, повторные отмены. Прежде измерить текущие распределения и лимиты; не экстраполировать доказанный один проход.
- **R5.2**. Спроектировать durable состояние квот/следующего выбора, связанное с image generation и картой; при ошибке состояния fail closed/предыдущая подтверждённая метка. Не увеличить необоснованно число запросов или скрыто перечитывать исправное.
- **R5.3**. Встроить, проверить повторяемость на нескольких перезапусках. Приёмка: поздние достижимые диапазоны не голодают, квоты соблюдены на каждом сеансе, точные байты доказаны, постоянные пропуски остаются unknown. Контроли: повреждённый cursor, смена карты, отмена, нулевой бюджет; handoff R4/R7.

### R6 · Истинный внутренний cursor PhotoRec

Зависимость: возможности законно доступной зафиксированной upstream-версии; [PhotoRecRunner.cs](../../src/Recovery/Recovery/Engines/PhotoRecRunner.cs), `tests/PhotoRecRunnerTests.cs`, `PhotoRecLifecycleTests.cs`, `PhotoRecCompletionBindingTests.cs`, `PhotoRecOutputIsolationTests.cs`; [resume-integration.md](resume-integration.md).

- **R6.1**. Read-only feasibility: по исходникам, версии и поведению легального upstream установить точный формат курсора, когда он пишется, что значит продолжение активного файла/прохода и поддерживается ли headless интерфейс. Не выдавать оболочечный re-run за resume.
- **R6.2**. Если доступен надёжный механизм, экспериментально привязать его к хешу образа, параметрам, версии процесса, изолированной output-сессии; только opt-in, без подмены старого результата. Если нет — описать блокер/API или оценить разрешённый upstream patch; оставить безопасный restart.
- **R6.3**. Приёмка на синтетическом образе: kill в активном кандидате и между проходами → возобновление даёт ровно те же SHA/размеры/уникальные кандидаты, доказано меньше повторного чтения; недействительный курсор, изменённые настройки/источник, коллизии output и зависшие дочерние процессы не становятся успехом. Handoff R7 включает матрицу возможностей upstream и реальные замеры.

### R7 · Cross-stage fault matrix

Код: [RecoveryPipeline.cs](../../src/Recovery/Recovery/RecoveryPipeline.cs), `RecoverySession.cs`, `RecoveryMethodJournal.cs`, `RecoveryOutputLedger.cs`, `RecoveryStageCompletion.cs`, `RecoveryMappedFilePublisher.cs`; [tests/RecoveryRestartTests.cs](../../tests/RecoveryRestartTests.cs), `RecoveryRunLockTests.cs`, `SessionCheckpointSaveTests.cs`, `stream_faults.py`.

- **R7.1**. Составить таблицу фактических переходов/commit points каждого этапа: запись данных, flush, journal, checkpoint, выход внешнего процесса, публикация. Для каждого указать owner, input identity, недопустимое побочное состояние. Начать с capture/catalog, не всей кодовой базы одним изменением.
- **R7.2**. Добавлять по этапу управляемые инъекции short read/write, исключения I/O, отмены, симулированный full-output, kill до/после границы и сбой дочернего процесса. Фиксировать исходную матрицу, затем чинить только воспроизведённый дефект.
- **R7.3**. Приёмка: непрерывный и прерванный прогоны совпадают по точным файлам, карте и состояниям; ни тихой потери/дублирования, ни ложного complete; старые поколения/незавершённые попытки корректно изолированы. Расширить на все заявленные этапы, включая R4, R6 и C5 по мере их готовности. Kill тест не является proof аппаратного power-loss. Handoff — покрытие каждой границы и открытые клетки.

## C · Каталог и ранний доступ

Основная документация: [Wave 11 дизайн](wave11-catalog-resume-design.md), [Wave 12](wave12-catalog-stream-import.md), [row store](wave10-catalog-row-store.md), [browse model](wave10-catalog-browse-module.md). Базовые тесты `tests/Catalog{RowStore,MetadataAdapter,MetadataAdapterHoldout,ImportBinding,JsonImportHoldout,JsonImportScale,QueryProvider,BrowseModel}Tests.ps1` (существуют по отдельности). Файл `files-index.json` и прежние JSON/CSV/HTML не заменять в эксперименте.

### C5 · Дисковый индекс и продолжение импорта

**Маршрут A** — уже готовый `files-index.json` законченной сессии. Код: [CatalogJsonReader.cs](../../src/Recovery/Recovery/Results/Storage/CatalogJsonReader.cs), [CatalogImportBinding.cs](../../src/Recovery/Recovery/Results/Storage/CatalogImportBinding.cs), `CatalogMetadataAdapter.cs`, `CatalogRowStore.cs`. Wave 12 подтверждает только строгий потоковый parser, точные spans и binding, не настоящий resume. Задачи выполняются последовательно.

- **C5.A1**. Wave 13: чистый формат строгого manifest и проверки звена hash-chain, ограниченный batch, без записи на диск; привязка source/settings/evidence identity, ordinal, байтовых spans и кандидатов, размеры/счётчики. Приёмка: независимые canonical vectors, limits, повторы/перекрытия/невалидный порядок, повреждённый хеш/структура, чужой binding и отмена отклоняются. Не называть примитиву durable commit; не подключать UI. Принято в Wave 13: [отчёт, 12 313 проверок](wave13-catalog-segment-foundation.md). Не реализовывать повторно; head и настоящий resume входят в A2/A3.
- **C5.A2**. Реализовать фактический durable on-disk segment writer: write/flush/verify immutable segment, затем manifest и только затем atomic head. Блокировки, ограниченный isolated scratch, safe-path, проверка неизменности входа; не удерживать все sealed batches, raw digest нельзя считать в callback на том же буферизованном handle. См. [handoff Wave 13](wave13-catalog-segment-foundation.md); не переписывать существующие сегменты или generation. Приёмка: kill/short write/IO/отмена до и после каждой границы оставляет предыдущий подтверждённый head пригодным; повторные попытки не подменяют и не удваивают уже зафиксированное.
- **C5.A3**. При открытии повторной попытки доказать весь committed prefix до фактической границы (ordinal/offset/разделитель JSON/Candidates); не доверять одному offset или счётчику. Повторно проверить binding, стабильность одного поколения/handle, все известные пути `RecoveryCatalog.Build` и блокировку `RecoverySession.AcquireRunLock` (включая выявленные Wave 12 вызовы в `RecoveryForm.cs`, `StorageRecovery.cs`). Без доказанного префикса — отказ/безопасный restart, не выдача незавершённого результата. Контроли: crash/short read/late malformed JSON, повреждение прошлого сегмента, изменённый источник и гонки писателей.
- **C5.A4**. Seal после полной структуры, EOF и итогового Candidates; потоковая compaction подтверждённых сегментов через ограниченные страницы `CatalogRowStore`, явный budget диска/памяти, без полной materialization. Проверять строки, порядок, размеры, counts/SHA и дубликаты согласно legacy-семантике. Верифицировать legacy Load/file/evidence; rebind перед атомарной публикацией active pointer, прежний read-only handle и fallback сохранить. При kill/restart compact из проверенных сегментов; контроли: ноль строк, LIMIT, повтор/несовпадение, IO и отмена. До успешной публикации новая версия не видна.
- **C5.A5**. Независимая матрица R7 на всех границах. Приёмка A: полный паритет типизированного каталога на новом корпусе, настоящий resume без пропуска/дублирования, полнота/валидность, пик RAM/temp/logical reads с legacy на равной работе; не принимать только микроизмерение parser. Отдельно показать корректность invalidated input и fallbacks во всех writers/routes, регрессии прежней схемы; handoff C5-B/C6.

**Маршрут B** — прямой production writer из кандидатов (не готовый JSON), отдельно после согласования формата A. Код: [RecoveryCatalog.cs](../../src/Recovery/Recovery/Results/RecoveryCatalog.cs), `RecoveryCore.cs`, `FileEvidence.cs`, `FileEvidence.Ntfs.cs`.

- **C5.B1**. Зафиксировать текущий контракт Build: alias/Copies, выбор приоритета пути по источнику, стабильный SHA+ordinal, проверки файлов и доказательств, счётчики Candidates, выходы CSV/HTML. Реализовать ограниченную внешнюю группировку с контролируемой временной папкой, без потери семантики при повторяющихся SHA и путях.
- **C5.B2**. Подключить opt-in writer, привязанный к поколению, с доказуемым cursor производителя, replay и commit. Приёмка: равные итоговые группы/алиасы/доказательства, размеры и порядок, legacy exports сохранены, нет тихой потери или повторов при crash/cancel, коллизиях имён, повреждённом evidence. Доказать на независимых FAT/NTFS/синтетических кандидатах; измерить память этапа Build против исходного. C5 целиком закрывается только после A+B; C6/C7 — отдельно.

### C4 · Непрерывная выдача находок внутри долгого этапа

Предпосылки: C1/C2, согласованный durable candidate contract C5-B (для production); до него допускается отдельный feasibility. Код: [EarlyRecoveryPreview.cs](../../src/Recovery/Recovery/EarlyRecoveryPreview.cs), `RecoveryPipeline.cs`, `RecoveryStageProgress.cs`, `RecoveryForm.EarlyPreview.cs`; [early preview](wave8-early-preview.md), `tests/EarlyRecoveryPreviewTests.ps1`.

- **C4.1**. Определить ровно одну долгую стадию и минимальный verified candidate event: generation, monotonic ordinal, stable identity, полнота доказательства; граница публикации не зависит от простой надписи «файл найден».
- **C4.2**. Реализовать ограниченную очередь/постраничную выдачу доказанных кандидатов читателю, cancellation/backpressure; честные pending/partial/unsupported, не подменять завершённый каталог незавершённым. При смене источника/этапа — invalidate stale view.
- **C4.3**. Приёмка: первые **проверенные** находки доступны до конца долгой стадии; нет дубликатов, преждевременного exact или роста памяти с потоком; отмена и повторная попытка приводят к тем же финальным результатам. Замер времени до первой точной находки/preview; контроли: повреждённый output, поздний отказ этапа, медленный потребитель, неподдержанное содержимое. Handoff C6/C7.

### C6 · Дисковые запросы, страницы и дерево

Предпосылки: C5-A verified read-only store, согласованная identity B для полного production; подготовить oracle до готовности store. Код: [CatalogQueryProvider.cs](../../src/Recovery/Recovery/Results/Queries/CatalogQueryProvider.cs), `CatalogQuery.cs`, `CatalogBrowseModel.cs`, [RecoveryFilesForm.cs](../../src/Recovery/UI/RecoveryFilesForm.cs), `CatalogRowStore.cs`.

- **C6.1**. Зафиксировать контракт in-memory oracle: текстовый фильтр, sort/culture, tie-breaker, страницы, выбранные ссылки, сводки/evidence facets/папки. Реализовать bounded дисковый query provider в отдельном модуле, без загрузки всех метаданных или строк для запроса.
- **C6.2**. Реализовать страницы, дерево, массовую отметку и разрешение выбранных ссылок с ограниченной RAM; сверить Unicode/равные ключи/пустые фильтры, длинные и повторяющиеся пути, смену поколений. Не раскрывать неподтверждённые записи при повреждении индекса, отказ с fallback.
- **C6.3**. Opt-in подключить UI, проверять отмену и устаревшие ответы от фоновых операций; приёмка: тот же порядок/страницы/дерево/selected set, что независимый in-memory oracle на тех же данных, без unbounded cache. Regression suite `CatalogBrowseModelTests.ps1`, `CatalogQueryProviderTests.ps1`; Handoff C7 с реальными query traces, ограничениями, CPU/RAM.

### C7 · Миллион строк и полный UX

Зависимость: C4/C5/C6 на заявленном end-to-end маршруте. Текущие лимиты Wave 12 не позволяют просто назвать миллион строк проверенным. Старт: `RecoveryFilesForm.cs`, `UI/Controls/RecoveryResultsOverview.cs`, `tests/AdaptiveRecoveryUiTests.cs`, `RecoveryResultsVisualTests.cs`, `UiRenderTests.cs`, `CatalogJsonImportScaleTests.ps1`, `HelperMemoryTests.cs`.

- **C7.1**. Обосновать отдельный budget/формат масштабного корпуса и вычислить worst-case scratch. Разрешить 1 млн строк только на доказанном маршруте и в согласованном лимите; negative >limit должен отклоняться. Не поднимать лимиты вслепую ради результата.
- **C7.2**. Независимый end-to-end тест с заранее ожидаемыми точными строчными данными/alias/evidence. Сравнить time-to-first, фильтры/страницы/дерево, экспорт, wall/CPU, peak private bytes/working set дочерних, retained memory/handles/temp после повторов и cancel/resume.
- **C7.3**. Реальное визуальное подтверждение 100/125/150/200% DPI, 1024×600 … QHD, длинный русский текст, клавиатура, accessible controls; off-screen tests не заменяют реальный DPI. Приёмка: нет критических усечений, ограничены ресурсы, exact parity, медиана/p95 повторов с фиксированными условиями. Если реальный UI недоступен — явно оставить незакрытую часть, не придумывать скриншоты. Handoff B5.

## M · Точное восстановление фотографий, видео и архивов

### M3 · Новый JPEG holdout

Старт: [FragmentedPhotoRecovery.cs](../../src/Recovery/Recovery/Engines/FragmentedPhotoRecovery.cs), `ExtraPhotoSearch.cs`, [wave6-jpeg-holdout.md](wave6-jpeg-holdout.md), `tests/JpegGapWave6DevTests.py`, `JpegGapWave6HoldoutTests.py`, `JpegAmbiguityProvenanceTests.cs`, `JpegEntropyRustDifferentialTests.py`. Старый holdout уже раскрыт (2/5 exact) и независимым для новых изменений не считается.

- **M3.1**. QA до изменения замораживает новый независимый набор с точным SHA, известными разрывами/посторонними блоками и отсутствующими байтами; separate dev fixtures, недоступные реализующему агенту ожидаемые holdout-ответы до запуска. Включить zero-loss, повторяющиеся последовательности, ambiguity, разрыв без restart; подтвердить baseline.
- **M3.2**. На dev-корпусе профилировать структурные/entropy проверки, устранить одну доказанную причину потери точности либо ложной классификации. Сохранять отдельные exact/partial/unsupported, не принимать JPEG «открылся» за оригинал. Rust/managed паритет при любом включении.
- **M3.3**. Независимый holdout: побайтовое совпадение, SHA, precision/recall, no-fabrication, negative и ложные выгрузки. Сравнить с baseline и предварительно зафиксированным порогом; регрессия не покупается приростом скорости. Отчёт и запечатанный manifest в B3/B5; если holdout использовали для тюнинга — нужен новый.

### M4 · Независимые видео/аудио с двух устройств

Старт: [FragmentedMediaRecovery.cs](../../src/Recovery/Recovery/Engines/FragmentedMediaRecovery.cs), `Fmp4Recovery.cs`, `HevcSampleValidator.cs`, `AacLcValidator.cs`, `src/Recovery/Media/MediaFoundationValidator.cs`, [fragmented-mp4-recovery.md](fragmented-mp4-recovery.md), `tests/FragmentedMediaRecoveryTests.cs`, `FragmentedAacRecoveryTests.cs`, `HevcRecoveryTests.cs`, `tests/benchmarks/score_media_results.py`.

- **M4.1**. QA создать допустимые открытые/самостоятельно снятые обезличенные записи с двух разных устройств/кодеков, с разрешением владельцев на использование. Хеши, кадры/тайминг/звук/длительность и известные схемы фрагментации заморозить заранее. Без таких записей — synthetic dev допустим, закрытие ворот заблокировано.
- **M4.2**. По одному контейнеру/профилю воспроизвести пробелы baseline, затем исправить конкретный маршрут реконструкции. Разделить полностью восстановленные, воспроизводимые с потерями, неразрешимую неоднозначность. Не синтезировать отсутствующие кадры/аудио и называть их восстановленными.
- **M4.3**. Приёмка на обоих независимых наборах: exact bytes/размер отдельно, декодированные кадры/порядок/аудио/длительность отдельно, lost tail и несовместимые фрагменты отрицательный контроль; нет ложных exact. Принимаются результаты с конкретными профилями и ограничениями; handoff M5/B5.

### M5 · Пакетный EXE, полный экспорт и resume

Предпосылки: M1/M2 и конкретные принятые профили M3/M4, R7 для их границ. Код: `RecoveryPipeline.cs`, `FragmentedMediaRecovery.CheckpointAdapters.cs`, `FragmentedZipRecovery.Checkpoints.cs`, `RecoveryMappedFilePublisher.cs`, [release.md](release.md); `scripts/build-app.ps1`, `scripts/package.ps1`, `scripts/test-media-checkpoints.ps1`, `tests/FragmentedMediaSessionCheckpointTests.cs`, `ArchiveIoFailureTests.cs`.

- **M5.1**. В изолированной папке собрать тестовый пакет из фиксированного SHA, проверять hashes, архитектуру DLL/EXE, лицензии и безопасный managed fallback без native. Синтетический контроль прогнать через полный scan→catalogue→export, а не вспомогательную `recover` функцию.
- **M5.2**. Пакетная матрица отмены и resume для media/image/archive, включая legacy fallback, сбой вывода, malformed source, отсутствующую DLL; сравнить output manifests и provenance с непрерывным прогоном.
- **M5.3**. Приёмка: каждый заявленный пакетный профиль подтверждён точными ожидаемыми файлами/partial classification, нет дублей/потери и stale proof, исходник неизменен. Сборка не означает публикацию релиза; handoff B5 с manifest и конкретным SHA пакета.

## F · Файловые системы и метаданные

### F3 · FAT/exFAT/NTFS: имена, папки и восстановление

Предпосылки: F1, безопасный export. Код: [FilesystemRecovery.cs](../../src/Recovery/Recovery/Engines/FilesystemRecovery.cs), `MetadataRescue.cs`, `Storage/ExFatScout.cs`, `Recovery/Native/RecoveryNativeNtfsFiles.cs`, `Recovery/Native/RecoveryNativeNtfsPlans.cs`; [fat-competitive-benchmark.md](fat-competitive-benchmark.md), `tests/FilesystemRecoveryTests.cs`, `ExFatScoutTests.cs`, `FatCheckpointTests.cs`, `NativeNtfsCheckpointTests.cs`, `FolderNamespaceExportTests.cs`.

- **F3.1**. Поочерёдно заморозить шесть независимых сценариев (удаление и повторная разметка каждой из трёх ФС) с native-структурами, Unicode/повторяющимися именами, путями и частичной перезаписью. Оценивать exact bytes, имя, полный путь и ложные выдачи отдельно; где имя утрачено физически — unknown, не придумывать папку.
- **F3.2**. Один агент — одна ФС. Найти фактически неработающий путь metadata/recovery/export на соответствующих dev images, исправить узко; не переносить результат FAT на exFAT/NTFS автоматически. Журнал и source-bound evidence сохранить. Общий `FilesystemRecovery.cs` и output namespace интегрирует один владелец.
- **F3.3**. Приёмка всех 6 сценариев на независимом корпусе, включая конфликтующие метаданные/циклы/вне границ и неверный том. Точный файл и путь, доказанные mapped ranges, unknown если данные потеряны, ни одного небезопасного пути вывода; regression старых FAT/native NTFS, handoff M5/B3/B4.

### F4 · HFS+/HFSX до подтверждённого экспорта

Предпосылка: F2 (прямые extents и разделённые узлы, узкий scope). Код: [HfsPlusScout.cs](../../src/Recovery/Storage/HfsPlusScout.cs), `StorageRecoveryWorkflow.cs`, `RecoveryPipeline.cs`, `RecoveryCatalog.cs`; [wave8-hfs-extents.md](wave8-hfs-extents.md), `tests/HfsPlusScoutTests.cs`, `StoragePipelineTests.cs`.

- **F4.1**. Зафиксировать различие `hfs-scout` report / `ExtractFile` / реальный путь обычного Scan→Export. Запланировать оставшиеся четыре области доказательств: HFS+ сквозной маршрут; HFSX и case-sensitive namespace; сложные extents/каталожные деревья вне уже пройденных прямых случаев; независимый повреждённый образ и отказ. Это декомпозиция, не заявление поддержки каждого варианта.
- **F4.2**. По одной области подключить ограниченный read-only extractor с явными неподдержанными профилями, безопасным publisher и существующим catalogue provenance. Уточнить feature support по native образу; не обещать удалённые имена, если записи уничтожены.
- **F4.3**. Приёмка четырёх scoped областей на независимых допустимых HFS+/HFSX образах: точные пути/регистр/байты, циклы/overflow/corrupt tree и недоступные extents отказываются или маркируются как partial. Полный route и старые F2 контроли. Apple native image/лицензированные материалы при отсутствии блокируют соответствующую проверку; handoff F5/B3.

### F5 · ext4, ReFS, APFS: исторические данные

Код: [Ext4Recovery.HistoryCandidates.cs](../../src/Recovery/Recovery/Engines/Ext4Recovery.HistoryCandidates.cs), `Ext4Recovery.JournalHistoryCheckpoints.cs`, `RefsRecovery.Traversal.cs`, `ApfsRecovery.Engine.cs`, `ApfsRecovery.MetadataCheckpoints.cs`; [ext4.md](ext4.md), [refs.md](refs.md), [apfs.md](apfs.md). Скрипты `scripts/test-ext4-checkpoints.ps1`, `test-refs-checkpoints.ps1`, `test-apfs-checkpoints.ps1`.

- **F5.1**. Три независимые серии, отдельно по ФС: ext4 journal/старый inode и name; ReFS исторические/удалённые metadata profile (не live 776/776); APFS snapshot/checkpoint старой версии с конкретной sparse/clone либо deleted областью. Заранее зафиксировать версии, режимы, известный путь/данные, что действительно было записано и уничтожено.
- **F5.2**. По одной серии воспроизвести существующие ограничения, на dev отдельно реализовать точный проверяемый historical candidate/export; bound traversal, source/parent identity, stale generation и честная неоднозначность. Не интерпретировать locked/encrypted/reflink/unsupported данные как доступные; Fusion и multikey не входят автоматически.
- **F5.3**. Приёмка каждой серии независимо: правильные историческая версия, имя/полный путь, SHA и provenance, отличённые от живых файлов. Повреждение journal/tree, повторно использованные блоки/цикл и неподдержанные режимы не дают ложных exact; checkpoint/resume regression. Handoff F6/B3 по конкретным версиям.

### F6 · Btrfs, XFS, F2FS, ZFS: ограниченный экспорт

Код: [BtrfsScout.cs](../../src/Recovery/Storage/BtrfsScout.cs), `XfsScout.cs`, `F2fsScout.cs`, `ZfsScout.cs`, `StorageRecoveryWorkflow.cs`, `RecoveryPipeline.cs`; тесты `BtrfsScoutTests.cs`, `XfsScoutTests.cs`, `F2fsScoutTests.cs`, `ZfsScoutTests.cs`. Предпосылка: общий безопасный publisher/provenance F3/F4; не выдавать scout за recovery.

- **F6.1**. Для каждого из четырёх форматов выбрать **один узкий** single-device/version/layout профиль с положительным и отрицательным native-образом, задать читаемые структуры и unsupported список. Независимо подготовить oracle: fragmentation, имена, изменённый/повреждённый указатель, хеш exact результата.
- **F6.2**. По одному подмаршруту `F6.2-Btrfs`, `F6.2-XFS`, `F6.2-F2FS`, `F6.2-ZFS` реализовать bounded metadata→read ranges→verified file, затем последовательно присоединить общий catalogue/export. Не добавлять много форматов общим изменением; не обещать compression/reflink/parity или multi-device без отдельного профиля и доказательства.
- **F6.3**. Приёмка каждого из четырёх профилей: независимый полный точный SHA/путь и отсутствие ложной выгрузки при corrupt/cycle/out-of-range/unavailable layout; повторяемость, bounded memory, cancel/restart. Если native-образ отсутствует, оставить профиль открытым. Результат ограниченной поддержки не становится заявлением восстановления всех данных/вариантов ФС. Handoff V1/B4.

## V · RAID, виртуальные и форензик-образы

### V1 · MD/DDF и цепочка MD→LVM

Код: [RaidRecovery.cs](../../src/Recovery/Storage/RaidRecovery.cs), `RaidMetadataProbe.cs`, `StorageRecovery.cs`, `StorageRecoveryWorkflow.cs`, `Sources/VirtualDisk/ReadOnlyImageFactory.cs`, `Infrastructure/LocalWebServer.cs`; [raid-metadata.md](raid-metadata.md), [wave9-image-factory.md](wave9-image-factory.md), `tests/RaidControllerRecoveryTests.cs`, `RaidRecoveryTests.cs`, `LvmPipelineTests.cs`, `LvmRecoveryTests.py`.

- **V1.1**. Перечислить реально поддержанные MD/DDF режимы и текущие места материализации/reader composition. Находить границу затрат на input reads/temp, зафиксировать logical RAW reference и member identities у независимых synthetic/native массивов.
- **V1.2**. Разработать bounded read-only composable путь MD/DDF→LVM→file recovery: точные offsets, member order/generation, допустимый degraded layout, без неявного заполнения неизвестных байтов. Включить pipeline и лёгкую read-only Web обработку последовательно; общий reader контракт согласовать с V3.
- **V1.3**. Приёмка: полный логический SHA и точные файлы/пути относительно независимого RAW, одинаковое поведение у CLI/pipeline и заявленного REST; переставленные/устаревшие/отсутствующие члены, неоднозначная конфигурация, короткое чтение не принимаются без доказательства. Сравнить peak temp/reads с materialized route; реальный HTTP/HttpListener ранее блокировался на хосте, при сохранении блокера не объявлять Web-проверку. Handoff V2/V3/B5.

### V2 · IMSM и новые массивы

Код: `Storage/RaidMetadataProbe.cs`, `RaidRecovery.cs`, `UI/Controls/RaidMetadataSelection.cs`; [raid-metadata.md](raid-metadata.md), `tests/RaidMetadataAuditTests.cs`, `RaidMetadataProbeTests.cs`, `RaidControllerRecoveryTests.cs`, `tests/fixtures/raid-controller/manifest.json`. Предпосылка: безопасная членская identity/композиция V1; наличие metadata detection само по себе не assembly.

- **V2.1**. Для одного ограниченного IMSM профиля подтвердить generation/member identity, geometry и допустимые missing cases независимыми fixture/RAW (не просто заголовок). Предварительно определить неизвестное; отдельно feasibility Storage Spaces, где сборки ещё нет. Сложный parity/reshape/RAID-Z вне этой оценки.
- **V2.2**. Реализовать доказуемый read-only assembly только для подтверждённого профиля, явно отклонять неоднозначные/неподдержанные. Следующий профиль новых массивов брать после независимой приёмки предыдущего и согласования границ; не перебором угадывать порядок на реальных дисках.
- **V2.3**. Приёмка scoped IMSM и остальных явно выбранных новых профилей на независимых наборах: logical SHA всего объёма и exact files, версия/member swaps, дубликат, отсутствующий член, плохой checksum/overflow должны давать безопасный отказ/unknown. Для недоступного формата оставить gate partial; не расширять до всех Storage Spaces/RAID. Handoff V1/B4 с матрицей поддержанных профилей.

### V3 · Виртуальные и форензик-образы: шесть серий

Старт: [ReadOnlyImageFactory.cs](../../src/Recovery/Sources/VirtualDisk/ReadOnlyImageFactory.cs), `Sources/E01ImageReader.cs`, отдельные `VhdImageReader.cs`, `VhdxImageReader.cs`, `Qcow2ImageReader.cs`, `VmdkImageReader.cs`, `Aff4ImageReader.cs`, `Sources/ForensicImageSource.cs`, `Infrastructure/LocalWebServer.cs`; `tests/ReadOnlyImageFactoryTests.cs`, `E01ImageReaderTests.cs`, `VhdImageReaderTests.cs`, `VhdxImageReaderTests.cs`, `Qcow2ImageReaderTests.cs`, `VmdkImageReaderTests.cs`, `Aff4ImageReaderTests.cs`, `ForensicImagePipelineTests.cs`.

- **V3.1**. Для EWF, VHD, VHDX, QCOW2, VMDK, AFF4 заморозить шесть независимых логических RAW-эталонов по конкретным поддержанным вариациям. Сначала один формат; проверить границы random reads, sparse/map, parent если поддержан, checksums и несовместимый/неполный набор. Прежняя фабрика выбора не доказывает байты всего образа.
- **V3.2**. На каждом формате добиться паритета полной logical stream и сквозного recovery без ненужной materialization, при этом ограничить decompression/read cache, запретить неверный parent/путь или недоказанную запись. Общий contract factory и Web — один владелец вместе с V1.
- **V3.3**. Приёмка шести серий: logical SHA всего объёма и exact recovered file SHA/пути, CLI/pipeline и реально исполненный Web HTTP (условия хоста фиксировать отдельно); отрицательные: truncation, corrupt map, parent cycle, несовпадение идентичности и пределы ресурсов. CPU, peak RAM, scratch и I/O сравнить с baseline. При отсутствии законного эталона или HTTP-стенда соответствующая серия открыта. Handoff B5.

## B · Независимое сравнение и релиз

### B3 · Независимый закрытый корпус внешних дисковых раскладок

Предпосылки: B1+B2; готовится параллельно разработке. [competitive-deep-research-ru.md](competitive-deep-research-ru.md), `tests/nist_graphic_corpus.py`, `nist_graphic_benchmark.py`, `nist_graphic_score.py`, `test_nist_graphic_corpus.py`, `test_nist_graphic_score.py`, `tests/benchmarks/validate_corpus.py`.

- **B3.1**. Независимый QA определяет общий протокол, corpus provenance/license, SHA всех исходных файлов и precise mapping/unknown. Отдельно native FS, file carving и реальные допустимые записи/изображения; не дублировать M4 корпус под двумя воротами как новое доказательство. NIST CFReDS оригиналы ранее были недоступны; искать разрешённые оригиналы и доверенные суммы, не обходить запрет доступа и не заменять их synthetic с тем же ярлыком.
- **B3.2**. Заморозить отдельный dev и нераскрытый holdout, размешанные/утраченные секторы, неоднозначные варианты, точные байты/длины/occurrence/native пути. Каждый вход и ожидаемая выдача связаны независимым oracle; определить процедуру подсчёта false positives/partial/unsupported/unmeasurable до прогона.
- **B3.3**. Приёмка: воспроизводимый разрешённый набор, независимый oracle проверен на подменённых expected bytes, удалённых/лишних файлах и пустом результате; hash + manifest и доказательство различия dev/holdout. Публично публиковать только разрешённые artefacts и агрегированные результаты. Handoff B4 с frozen protocol и идентификаторами тестовых образов.

### B4 · Новые сопоставимые прогоны конкурентов

Предпосылки: B3, зафиксированный набор профилей и экспортируемость всех сравниваемых редакций. Старт: [paid-comparison-v8.md](paid-comparison-v8.md), [paid-comparison-photo-telegram-20261103.md](paid-comparison-photo-telegram-20261103.md), [competitive-recovery-roadmap.md](competitive-recovery-roadmap.md), `tests/CommercialComparisonBaseline.cs`, `tests/fat_competitive_benchmark.py`, `tests/benchmarks/score_media_results.py`.

- **B4.1**. Согласовать легальный тестовый стенд R-Studio, DMDE, PhotoRec/TestDisk и UFS Explorer при доступности; записать точные версии/редакции и settings. Платные лицензии и фактические покупки только с разрешения владельца; не обходить trial, не брать реальные чужие данные. Неполная demo-выгрузка — unmeasurable, не «конкурент проиграл».
- **B4.2**. По одной серии выполнить одинаковую завершённую задачу на одинаковых хешах образов и настройках, отдельная output/scratch папка; сохранять manifests, ошибки, точные file SHA, имена/пути, partial и лишние файлы. Сравнивать только общие случаи, указывать отличие функций.
- **B4.3**. Независимо пересчитать все результаты B3 oracle, воспроизводимость и точность scoped профилей. Для неподтверждённого коммерческого инструмента/режима оставить блокер, не заявлять общий рейтинг или превосходство. Handoff B5 с матрицей фактических сопоставимых прогонов и условиями.

### B5 · Повторяемые замеры и публикация ограничений

Предпосылки: B3, B4 для сравнительных тезисов, C7/M5 и принятые scoped проверки по R/F/V. Можно раньше подготовить измерительный стенд, но не закрывать ворота. Старт: [recovery-bottleneck-profile.md](recovery-bottleneck-profile.md), [native-performance-evaluation.md](native-performance-evaluation.md), `tests/recovery_bottleneck_profile.py`, `tests/benchmarks/test_benchmark_evidence.py`, `tests/benchmarks/export_evidence.py`, `tests/benchmarks/verify_pipeline_provenance.py`.

- **B5.1**. Зафиксировать environment/CPU/RAM/disk, версии пакетов, входные SHA, одинаковый объём работы, cold/warm runs и число повторов; инструменты замера logical reads, wall/CPU, first exact, peak RAM всего дерева процессов, disk/tmp, retained memory/handles после повторных отмен. Не сравнивать allocation count/отдельный GC snapshot с peak RAM приложения.
- **B5.2**. Независимо запустить baseline/candidate и доступных конкурентов; oracle exact/partial/unknown/ложные экспорты и ошибки, распределения, median/p95, ресурсы. Microbenchmark указать отдельно. Оптимизировать затем только измеренное узкое место; перенести изменение на Rust лишь при соблюдении точного parity и подтверждённой пользе, сохранить fallback. Отклонить регрессию точности независимо от скорости.
- **B5.3**. Собрать отчёт с точной ревизией/версией тестового пакета, raw evidence, ограничениями и повторным пересчётом результата; проверить лицензии/portable build/отсутствие приватных данных. Приёмка: честно scoped преимущество только если exact recall/precision не ниже на сопоставимых случаях, хотя бы один измеренный показатель лучше, остальные опубликованы; не проверенные варианты явно обозначены. Отсутствие честного сравнения не трактовать как выигрыш. Релиз/push — действие координатора на разрешённой ветке, не автоматический merge.

## Возврат к работе

При следующем запросе «продолжи» открыть актуальный roadmap и последний профильный handoff; взять первые незакрытые дочерние шаги с готовыми зависимостями. Если весь gate проверен, обновить только canonical evidence и статус через координатора — этот список сохраняет стабильные ID. Если scope расширился, дополнить эту очередь новым ID по правилам roadmap, а не переписывать историю. Если блокер внешнего входа не снят, показать его отдельно и перейти к другой ветке. Не тратить ещё одну волну на переписывание плана вместо реализации.
