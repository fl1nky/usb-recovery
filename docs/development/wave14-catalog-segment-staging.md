# Wave 14 · Запись контрольных точек каталога (C5.A2)

**02.01.2027 — лабораторный C5.A2 принят после независимых проверок на Windows.** Ни активный каталог, ни production import/resume, ни интерфейс не переключены. Прежний files-index.json не изменяется.

## Контракт

- `CatalogSegmentStaging.CreatePrivate`: создаёт новый защищённый каталог, не меняет чужую папку. Выделить отдельную папку **на каждое поколение**, даже если head ещё не создан. Без head имя каталога само по себе не связывает поколение; оставшиеся orphan-файлы не выбираются по перечислению.
- `Open`: только локальный фиксированный NTFS и обычные пути, без reparse/ADS/устройств; удерживаемые directory handles с LIST_DIRECTORY и deny-delete, исключительная блокировка writer.lock, отдельный deny-write/delete read-only handle входа, полная проверка binding и ограниченный streaming census один раз на сессию. Current user/System/Administrators — доверенные стороны; это не защита от злонамеренного владельца, администратора или kernel. Legacy .NET RowStore накладывает ограничения длины пути; произвольные длинные пути не подтверждены.
- `Append`: одна sealed batch (не более 256 строк или 4 МиБ), точные raw/typed SHA, проверка геометрии, ограничение места и namespace до записи. WriteNew → flush → reopen/ReadPage всех строк и сравнение с batch → SHA/size → immutable content-addressed segment → flush/verify immutable manifest → временный head → повторная проверка последнего expectedPrevious и источника → одиночный same-volume native handle rename. Нет overwrite для immutable файлов; существующий эквивалентный orphan только при побайтном совпадении. Не перемещает и не перезаписывает пользовательский источник.
- До появления нового `head.v1` предыдущий head остаётся авторитетом в проверенных границах. После успешного rename новый head авторитетен даже если диагностический hook выбросил исключение: `Exception.Data[CatalogSegmentStaging.CommittedReceiptKey]` содержит SHA манифеста. Повторный stale expectedPrevious отклоняется. Неуспешная сессия становится poisoned; явно открыть заново и сверить сохранённый head. Не очищать чужие или неизвестные остатки, не подбирать orphan как результат.
- Логический scratch cap 1,25 GiB включает фактические известные orphan-файлы/сегменты и резерв следующего append + будущего компактного файла с индексом; максимум 16 retained scratch dirs, верхняя граница записей проверяется также перед публикацией. Свободное место — проверка на момент операции, не бронирование блоков NTFS; метаданные/кластерный overhead/физический отказ отдельно. A4 обязан снова проверить фактическое место.
- Самостоятельный static Append для одного сегмента повторяет Open, долгий импорт использует удерживаемую сессию. Отдельный source cursor не трогает буферизованный parser. На одном входе Open проверяет весь файл, затем читаются только требуемые spans и ограниченные сегменты.

## Независимая приёмка

| Набор | Проверки |
|---|---:|
| `tests/CatalogSegmentStagingTests.ps1` | 865 |
| `tests/CatalogSegmentStagingCrashTests.ps1` | 678 |
| `tests/CatalogSegmentStagingBudgetTests.ps1` | 14 300 |
| **Всего** | **15 843** |

Точная версия `CatalogSegmentStaging.cs`: SHA-256 `7dc880243be8434043dcc985844194b7eda3c9e759131325c9184ac8bf1174e0`. Шесть Astra 6.2 Max, независимые QA/review и повторный прогон координатора; сборка Windows PASS. Прежние manifest 40+9320, batch 334, pipeline 2619, binding 69 и JSON holdout 1973 также PASS. CI интегрированы три новых теста; статус удалённого прогона проверяется отдельно.

- Два независимых oracle: побайтовые row store/manifest/head; 24 инъекции исключений и отмены, 42 явных отказа, 10 реально усечённых синтетических файлов (4 orphan, 1 head, 2 referenced immutable, 3 own staged temps), 1 реальный Win32 sharing denial при замене, 2 поздних исключения OperationCanceledException с правильным receipt. Защищённые права, hardlink/junction, отказ в перемещении ancestor пока он удерживается; после Dispose освобождение. Изменённый подтверждённый manifest/segment отказался пройти повторную проверку. QA hash входа `d2157434a5c7edadd04b04a80e39c47ef46f86098e265cee26b265741b7e3af5` неизменен.
- 12 реальных принудительных завершений **только собственных** дочерних процессов (6 границ genesis/successor). Старый или новый head строго соответствует oracle; 12/12 stale retries отклонены, дубликатов нет. Source SHA `8d4ef0c7c709cc3460d819559b1be18abd325996d8aedc01ea86d0ef1fd02101`, JSON `5c8aa2b3d79ec116b4f9f455c7658b39f06f149d0252238595ae6dd15b6a6871` неизменны. Программные kill и усечение после записи не доказывают hardware power loss либо все возможные short writes на физическом накопителе.
- Числовой бюджет: размер сегмента 160 + 48*n + payload; резерв текущего append учитывает side index и два manifest-sized record; полный projection включает будущую compacted copy и её индекс. Независимый oracle проверил все счётчики строк 1–256, точные границы 4 МиБ, 100000 строк / 512 МиБ compact, exact/one short, негативные/overflow входы и headroom namespace. Без заполнения диска.
- Исправлены с независимым воспроизведением: padding UTF-16 при native rename (ошибочное имя manifest), риск reopen из-за счётчика names, read-attributes-only directory pin, неоднозначное исключение после публикации.

**Оптимизация:** контрольное чтение с Windows process I/O counters на синтетическом JSON в 2 097 619 байт: калибровочный полный read = 2 097 619 B, Open = 2 097 619 B, два последующих Append вместе = 141 336 B. Это счётчик чтения процесса для двух малых пачек, а не физическая скорость диска, измерение пика RAM или сравнение end-to-end готового импорта.

## Handoff · C5.A3

Пока проверяется только последняя ожидаемая ссылка: при повторном открытии нельзя считать единственный `head.v1` полным доказательством genesis→prefix, корректного parser cursor, EOF, Candidates или подлинности. A3 должен пройти весь prefix от byte 0, независимо сверить ordinal/spans/typed rows и все проверенные links/retained binding, согласовать одну точку владения session lock для RecoveryPipeline, RecoveryForm и StorageRecovery. Закрепить приватную папку за поколением до genesis и не принимать head/manifest от чужого поколения; проверить повреждение **раннего** committed segment. A4 — EOF/seal/compaction и active pointer; пустой валидный документ — отдельный случай, отсутствующий head не означает завершённый пустой каталог. Сохранить legacy fallback. A5 — равные work/пиковые метрики и полная fault matrix; B/C6/C7 открыты.

Дорожная карта: 2/67 исходных подзадач, C5 остаётся partial, 12/33 done и 59,09% взвешенно, +0 п.п. Оценка C5 после A2: 20–38 ч, всего 547–1353 ч; не фактически потраченные часы.
