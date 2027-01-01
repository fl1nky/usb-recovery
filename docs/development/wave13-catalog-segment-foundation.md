# Wave 13 · Ограниченные сегменты и манифесты (C5.A1)

**Статус 01.01.2027:** приняты два лабораторных строительных блока и независимый сквозной тест; C5 остаётся partial. Ни production writer/active pointer, ни durable checkpoint head, ни возобновление после аварии пока не реализованы. Пользовательская программа не переключена на новый путь.

## Контракт принятого подэтапа

- `CatalogSegmentBatch`: одна предварительная пачка с последовательными ordinal, не более 256 строк или 4 МиБ закодированных данных, одна строка до 1 МиБ. Границы raw spans проверены на длину, порядок и наличие места для разделителя. Входные массивы копируются, после Seal добавление запрещено, наружу выдаются клоны. Эти проверки не доказывают синтаксис всего JSON и не делают batch опубликованным.
- `CatalogSegmentManifest`: канонический фиксированный 236-байтовый v1 record (magic URCATSEG, little-endian числа, пять бинарных SHA-256). Версия, индекс сегмента, первый ordinal/count, byte envelope, длина payload и файла RowStore, накопительные row/payload/file counters, generation, segment file, raw/typed и предыдущий SHA. Проверяется одно звено, цепочку надо начинать с genesis. Ограничения: 8192 сегмента, 100000 кандидатов исходного parser, 512 МиБ предполагаемого compacted store. Проверка структуры не доказывает байты файла, полноту префикса, доверенный terminal head или действительные JSON offsets. Это не аутентификация.
- Typed hash v1: SHA-256 от последовательности LE32(length) + exact typed bytes в порядке ordinal. Raw digest v1: SHA-256 от LE64(start) + LE64(end) + **exact raw bytes [start,end)** каждой строки в порядке ordinal. Это не прежний Wave 12 digest только координат. Raw hash читает тот же удерживаемый read-only seekable input, с буфером 64 КиБ и отдельной проверкой фигурных скобок, точных short reads, длины и позиции, только после окончания чтения parser либо на независимом проверенном курсоре. На успехе восстанавливает позицию; при отказе позиция не определена. Не вызывать из callback буферизованного reader. Полный `CatalogImportBinding.Verify` остаётся обязательным для обнаружения изменений вне spans и перепроверки целого входа, а не только отдельных записей.

## Проверки

| Набор | Результат |
|---|---:|
| `tests/CatalogSegmentManifestTests.ps1` | 40 (включая synthetic metadata chain 8192 сегментов) |
| `tests/CatalogSegmentManifestHoldoutTests.ps1` | 9320, из них 586 ожидаемых отказов; независимые канонические векторы, проверка 236 отдельных изменений байта |
| `tests/CatalogSegmentBatchTests.ps1` | 334; границы 256/4 МиБ, raw/typed canonical vectors, immutable copies, short read, cancellation, неизменность источника |
| `tests/CatalogSegmentPipelineHoldoutTests.ps1` | 2619; 259 строк, 268 кандидатов, сегменты 256+3 |
| **Всего новые проверки** | **12313** |

Все четыре suite повторены координатором на Windows. Отдельно прошли сборка приложения и регрессии ImportBinding 69, JSON import holdout 1973 и RowStore 2481 (внутри 477 регрессий, 100000-row parity SHA без изменения).

Pipeline holdout вручную связывает parser, batch, RowStore и manifest в небольшом synthetic тесте; сверяет каждый typed row с producer oracle, в том числе равные входы на границе 255/256. Source SHA256 `cd2659a8ca12363179b3c9e661a14ecb6a4dbb6a4e2135adabf48a6971ff535e` до/после неизменен. Искусственное изменение пробела вне spans при прежнем размере отвергается binding; подмена raw SHA в структурно валидном manifest, бит payload (whole-file SHA/ReadPage), неверный ordinal, отмена после 257 callbacks и повреждённый EOF после 259 проверены. Отменённый/невалидный тест не создаёт файлов результата. В тесте сохранённые в памяти пачки являются только малым стендом, **без утверждения корректной end-to-end пиковой памяти**.

**Оптимизация:** новый batch ограничивает своё удерживаемое содержимое 4 МиБ, однако клонирование, typed/decoded объекты и прочие аллокации могут увеличить RAM. Замера эквивалентной производительности/пика всего будущего импорта нет; прирост скорости не заявляется.

## Следующая работа (C5.A2 → A5)

1. Stage/write/verify immutable segment в специально принадлежащей generation папке. Не доверять строкам путей из манифеста. WriteNew → закрыть → Open и ReadPage всего сегмента (Open проверяет header/index, не все payload) → полные file SHA/size → immutable manifest CreateNew+Flush(true)+same-volume no-replace Move → маленький head temp Flush(true)→File.Replace(existing)/Move(first) под одним lock. Pre-head orphan никогда не становится committed через поиск файлов. Проверить реальные затраты до записи, включая temp index 48 Б/row, orphan, manifest, final copy и head; scratch ≤1,25 ГиБ и свободное место.
2. Не держать массив всех sealed batches до окончания parser: это O(каталог) вопреки лимиту 4 МиБ. Для streaming staging нужен безопасный raw digest через inline bounded raw bytes либо второй удерживаемый deny-write handle с подтверждённым FileID и тем же owner, или второй bounded pass по source после stage typed bytes. Включить измерение пика памяти на длинном импорте. До принятия этих условий код не подключать.
3. Однократный owner lock: Pipeline.cs держит RecoverySession.AcquireRunLock, а вызовы Build из RecoveryForm.cs и StorageRecovery.cs вне него. Сверить всех писателей, не брать тот же lock повторно из Pipeline. SourcePaths.NoLinks проверяет компоненты пути, не является полной защитой от TOCTOU; private stage, held handles, регулярный локальный вход, проверка независимого terminal head обязательны. Не удалять неизвестный файл по совпадению имени/префикса.
4. Resume: повторно парсить от байта 0, сверить exact spans/ordinal/typed bytes/digests каждого committed сегмента и разделитель (не делать Seek(lastEnd)); затем проверить EOF/Candidates и Verify полного source/settings/evidence identity. Текущий код не проверяет целый JSON envelope, действительный parser cursor, файл+raw digest или terminal-head authenticity сам по себе. Повреждение/чужая привязка/отмена оставляют старое подтверждённое поколение; не публиковать.
5. Seal, compaction, независимый полный паритет и crash/kill матрица только после A2/A3; hardware power-loss отдельно. B (производственный writer/дедупликация) и C6/C7 остаются открыты.

Это единственный закрытый подэтап из [очереди 67 задач](work-queue-ru.md) на срезе после Wave 12. Верхнеуровневые ворота: 12 done / 15 partial / 6 todo. Эту волну не считать новым закрытым gate. Плановая оценка A после принятой A1: 11–19 ч, B 12–24 ч, C5 23–43 ч (прежние 24–45); это переоценка, не измеренные или потраченные часы.
