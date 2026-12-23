# ADR-0013. Контракт ресурсів мешу

**Статус:** реалізовано. **Дата:** 2026-09-27. **Поправка:** 2026-12-04 (черги до піра, нижче).

## Контекст

Ліміти кількості з'єднань, розміру кадру й кількості заявок — необхідні, але не повні. Лишалися
три дешеві для атакувальника й дорогі для вузла сценарії:
- неавтентифіковане з'єднання, що мовчить, тримало слот 30 с. Сотня таких блокувала вхід у
  меш справжнім пірам;
- автентифікований пір міг слати кадри без обмеження частоти;
- кожен `SyncRequest` змушував вузол пакувати й підписувати весь свій знімок.

## Рішення

- **Рукостискання:**
  - перший кадр має автентифікуватися за 5 с (`HANDSHAKE_TIMEOUT`);
  - одночасно не більше 16 неавтентифікованих з'єднань, і не більше 2 з однієї адреси;
  - автентифікація повертає слот у пул;
  - вихідні з'єднання вузла (до seed-пірів) цих квот не займають.
- **Частота автентифікованого піра:** token bucket на кадри (500/с, запас 5 000) і на байти
  (4 МіБ/с, запас 32 МіБ; повний знімок вміщується). Понад бюджет читач **чекає**: TCP
  гальмує піра, нічого не відкидається.
- **Знімки:** не частіше одного на піра за 5 с (`SYNC_COOLDOWN`). Відхилений запит пір
  повторить при наступній розбіжності дайджестів, тож втрати немає.
- **Пріоритет у черзі до піра.** Дві черги: термінова (256 місць) — заявки, відкликання,
  знімки, запити знімків і keepalive; фонова (64 місця) — телеметрія, дайджести, сповіщення.
  Записувач спершу вичитує термінову. На переповненому лінку першою губиться фонова, і
  відкинуте рахується за класом (`interdict_mesh_broadcasts_dropped_total{class}`).
- **Локальні сокети.**
  - IPC детекторів: до 1 000 рядків/с на з'єднання (запас 5 000) і 2 000/с на весь сокет
    (запас 20 000). Понад це читач чекає: адаптер у режимі ACK просто повільніше отримує
    відповіді, жоден рядок не губиться (`interdict_ipc_lines_delayed_total`).
  - Керуючий сокет: 50 команд/с на з'єднання (запас 500).
- **Пам'ять повторів мешу — окремо для кожного відправника** (N02 з
  числового рев'ю 2026-09-28, архів у `docs/RETIRED.md`).
  - Нонс тримається 60 с від прибуття (`REPLAY_WINDOW_MS` = 2 × вікно годинника).
  - Межа на відправника — стільки, скільки дозволяє його ліміт кадрів за це вікно на двох
    з'єднаннях: 2 × (5 000 + 500 × 60) = 70 000.
  - Відправник понад свою межу отримує відмову (fail-closed), інші — ні. Раніше один
    спільний кеш на 100 000 записів відмовляв **усім**, щойно троє пірів на повній
    швидкості його заповнювали. Від половини заповнення кожен кадр ще й сканував весь кеш
    під спільним м'ютексом; у тесті на 100 000 кадрів це 40 с проти 0,07 с тепер.
  - Вивернення з голови черги прибуттів: O(1) амортизовано.
  - Пам'ять у найгіршому разі — ≈ 40 байт × 70 000 ≈ 2,8 МБ на піра, що шле на повному
    ліміті; 30 таких пірів ≈ 84 МБ. Це аналітична верхня межа за лімітом кадрів, а не вимір.
- **Пам'ять детекторних подій і ударів обмежена кількістю, а не лише часом.**
  - Ідентифікатори подій: 65 536 (ADR-0009).
  - Удари по цілях (ескалація TTL): 65 536 цілей (`MAX_STRIKES`, 2026-09-28).
  - Поверх межі забуваються найдавніші; забута ціль починає знову з базового TTL.
  - До цього удари трималися 24 год без межі кількості. Кожне нове джерело від детектора
    додавало запис ≈ 41 байт, тож детектор, якого атакують із підроблених адрес, міг за добу
    наростити таблицю до гігабайтів. Щотіковий `retain` ставав ще й дедалі повільнішим.
  - Знайдено вимірюванням: RSS у `bench/event-saturation.sh` зростав сходинками точно на
    порогах росту цієї хеш-таблиці.
- **Без зайвого підпису.** Повтор сигналу, злитий у чинну заявку (R26-05), більше не
  підписується й не розсилається вдруге: піри її вже мають. Підпис (~0,2 мс) коштує лише нове
  рішення, тож найгірший випадок на IPC — ≈ 2 000 × 0,22 мс ≈ 0,44 ядра.
- **Видимість:**
  - `interdict_mesh_handshakes_refused_total`, `interdict_mesh_handshake_timeouts_total`;
  - `interdict_mesh_frames_delayed_total`, `interdict_mesh_sync_requests_throttled_total`;
  - `interdict_tick_seconds`, `interdict_tick_seconds_max`;
  - `interdict_blocks_pending_oldest_seconds` — вік найстарішої операції з картою, яка не
    вдається;
  - `interdict_event_ids_remembered` / `interdict_event_ids_evicted_total`,
    `interdict_strikes_remembered` / `interdict_strikes_evicted_total`.

## Ціни, з яких виведено ліміти

Виміряно тестом `measure_resource_costs` на aarch64 у Docker:

| Операція | Ціна |
|---|---|
| Перевірка найбільшого кадру знімка (115 КіБ) | 0,29 мс |
| Знімок на 65 536 заявок (92 кадри, 10,5 МБ) | 56 мс, щоб упакувати й підписати |
| Відмова кадру 128 КіБ від невідомого відправника | 1,6 мкс |
| Підпис / перевірка малого конверта (ADR-0010) | ~220 / ~25 мкс |

Звідси межа на одного піра:
- ≈ 36 великих кадрів/с за байтовим лімітом → ≈ 1 % CPU;
- 500 малих кадрів/с → ≈ 1,5 %;
- один знімок на 5 с → ≈ 1 % CPU і ≈ 2 МБ/с вихідного трафіку.

### Сума на вузол (2026-09-29)

Ліміти задано на з'єднання, і суму для вузла ніщо не обмежує. Вона росте з файлом пірів: пара
вузлів може тримати два з'єднання, тож N пірів на повному ліміті дають:
- `2N × 500` кадрів/с;
- `2N × 4 МіБ/с`;
- `2N × 500 × 25 мкс` ядра лише на перевірку малих кадрів — найгірший випадок для CPU.

| Пірів | Кадрів/с | Вхід, МіБ/с | Ядра на перевірку |
|---|---|---|---|
| 10 | 10 000 | 80 | 0,25 |
| 30 | 30 000 | 240 | 0,75 |
| 40 | 40 000 | 320 | 1,0 |

Вузол друкує цю межу для свого файлу пірів на старті й після `RELOAD_PEERS`
(`[Resources] N pinned peers at their full limits: …`).

Окремого механізму стелі на вузол поки немає. Він потрібен, якщо профіль розгортання
передбачає більше кількох десятків пірів або слабкий CPU; тоді ця таблиця — вихідна точка.

**Пам'ять повторів під навантаженням** (`measure_replay_guard_under_load`, release, aarch64):
- 30 пірів, кожен на своїй межі (2,1 млн нонсів): вставка 54 нс, перевірка 81 нс — у 300 разів
  дешевше за перевірку підпису;
- жоден повтор у межах вікна не прийнято; пір на своїй межі отримує відмову, новий пір — ні;
- коли вікно спливає, перший кадр відправника виштовхує всі його записи одним викликом:
  ≈ 1,2 мс під м'ютексом на 70 000 записів. Амортизовано це O(1), але пауза разова.

## Розглянуті варіанти

- **Відкидати кадри понад ліміт.** Губило б заявки; притримування через TCP зберігає
  доставку й однаково обмежує ціну.
- **Один спільний ліміт на всі з'єднання.** Один пір забирав би бюджет решти.

## Наслідки

- Велика хвиля заявок від одного піра (наприклад, стартові 10 тис. рішень CrowdSec)
  доходить за секунди, а не миттєво. Черга відправника може переповнитись; пропущене
  довантажує анти-ентропія.
- Атакувальник із багатьох адрес усе ще може зайняти 16 слотів рукостискання на 5 с.
  Закріплені піри, що вже з'єднані, від цього не страждають.
- Велика хвиля сигналів від адаптера (наприклад, 10 тис. рішень CrowdSec при старті) понад
  запас доходить за кілька секунд.

## Перевірка

- `a_bucket_allows_its_burst_then_paces`, `pending_handshakes_are_bounded_per_address_and_in_total`,
  `a_peer_gets_one_snapshot_per_cooldown`.
- Живий TCP-тест `silent_connections_cannot_hold_the_node`: третє мовчазне з'єднання з однієї
  адреси відхилено одразу, мовчазні закрито за 5 с.
- Живий TCP-тест `a_fast_peer_is_paced_not_dropped`: з малим лімітом (20/с, запас 20) усі 60
  кадрів доставлено, частину притримано, доставка триває ≈ 2 с. Мутант, що рахує, але не
  чекає, падає. Типовий ліміт перевіряється окремо: це константи вище.
- `claims_go_first_and_reports_are_dropped_first`, `the_writer_empties_the_urgent_queue_first`,
  `a_repeat_merged_into_the_running_claim_is_not_new`.
- `one_sender_cannot_crowd_out_another_in_the_replay_memory`,
  `replay_memory_expires_by_arrival_and_keeps_its_window`: обидва червоні на старому кеші;
  мутанти без межі на відправника й без вивернення падають.
- `strike_memory_is_bounded_by_count`: 65 636 різних цілей → пам'ятаються 65 536, витіснено 100;
  найновіша ціль ескалує, найстаріша починає з бази.
- Кожен механізм мутаційно перевірено.
- Smoke:
  - тривалість tick вимірюється й менша за 0,5 с;
  - 6 000 рядків в одному IPC-з'єднанні: відповідь на кожен, частину притримано.

## Коли переглянути

Після вимірювань на цільовому залізі та в пілоті (ліміти виведено з цін у контейнері), або коли
потрібна пріоритезація заявок над телеметрією в межах бюджету піра.

## Amendment 2026-12-04: a whole-table resend waits behind live claims; a digest goes among them

**Found by measurement.** Two nodes at their bounds, one churning against the other's full
table, sent each other whole tables about every 15 s for as long as the churn lasted: 25 in
370 s (`docs/measurements/2026-12-04-mesh-share-and-reasons`, r8). The cause was the order of
this ADR's queues (`docs/measurements/2026-12-04-resend-behind-live`):
- **A snapshot does not fit the burst.** A node's whole share at the bounds is 196 592 claims,
  about 525 frames and 58 MiB. The burst above is 32 MiB, so a snapshot is paced at 4 MiB/s
  over seconds.
- **It starved live claims.** In the urgent queue (256 frames) it kept the queue full that whole
  time. Every live claim and retraction sent meanwhile was dropped (`broadcast` never waits): 12
  970 in the hold of r8. A lost retraction of a claim the peer had refused left the peer's view
  with an id the sender no longer had. The snapshot's own retraction list was taken before the
  loss, so it did not carry it, and the next digest asked for another snapshot.
- **A digest was out of its place.** It said "my claims as of here", but it travelled in the
  background queue and was queued after the table lock was released. Live claims sent after it
  could reach the peer first, so the peer's view differed from it even when nothing was lost.

**Decision.**
- **The order.** The urgent queue carries claims, retractions, digests and snapshot requests;
  keepalives too, as before. The background queue carries snapshots, telemetry and alerts. The
  writer still empties the urgent queue first. (The decision above put snapshots in the urgent
  queue and digests in the background one.)
- **A snapshot waits for room** (`send_to`, 2 s for each frame) and is never dropped. Live
  claims overtake it, which is safe: claims are named by their content, and a retraction
  recorded before its claim arrives still retracts it (ADR-0025).
- **A node's own digest is hashed and queued under the table lock.** It is hashed over borrowed
  ids, with no copy. The registry lock is taken after the table lock, as in a reload
  (CONTROL-R1). A claim changed after the lock is released is queued after the digest.
- **No digest while an own publication is in flight** (review of #99, F1). A producer of this
  node's own claims and retractions (a decision, a detector's retraction, `UNBAN`, both
  `FLUSH`es) releases the table before it waits for the registry, so that a cancelled
  publication never holds the table (SHUTDOWN-S2). It marks its publication in flight under the
  table lock with the change, and the mark ends once its frames are queued or it is cancelled.
  The tick queues no digest while a mark is held and tries again at its next turn. So a change
  in the digest's hash was queued before the digest. Without the mark, a tick that came while a
  producer waited for the registry could go first, and a lossless peer read a digest naming a
  claim it had not yet been sent.
- **The cost.** While a snapshot streams, telemetry and alerts are dropped first, as on any full
  link (`interdict_mesh_broadcasts_dropped_total{class="bulk"}`). The table lock is held for one
  hash of the node's own ids per `DIGEST_INTERVAL` (15 s).

**Rejected.**
- **Half the urgent queue kept free while a snapshot is sent** (r10). The paced link kept the
  queue half full for 2 s at a time, so every snapshot after the first failed part way and the
  view was never repaired.
- **A third queue for snapshots** would add a field to `PeerLink`, whose literal a pinned witness
  holds. The background queue already has the order wanted.
- **Hashing under the lock but queueing after it** (r14): sealing the digest left room for live
  claims to go first, and 5 whole tables were sent in the hold.

**Effect** (r15, r8's workload). A's view of B differed from B's digest once, 17 s after B's
table filled, and not in the 280 s after. B sent 3 whole tables in all, the last at 110 s; in r8
it sent 24, the last at 376 s. From 120 s to the end it dropped no live broadcast, against 12 970
in r8. One run, agreeing with the diagnostic r13. S7 is not shown by it: B's longest tick crossed
500 ms in runs with and without the change (0.61 to 0.80 s; 0.48 s in r15). That is the RC-2 campaign's to judge.

**Checked.**
- `rc2_a_whole_table_resend_waits_behind_live_claims`: red before the change, with 4 of 4 live
  claims dropped behind a resend.
- `rc2_a_digest_goes_in_order_with_live_claims`: red before the change, the digest in the
  background queue.
- `rc2_a_digest_never_overtakes_an_own_claim_in_flight` and
  `rc2_a_digest_never_overtakes_an_own_retraction_in_flight`: red before the mark, a lossless
  peer reading the digest before the claim or retraction it reflects. They run the tick's own
  digest step (`queue_own_digest`) with the producer waiting on the registry's actual write lock.
  `UNBAN` and the `FLUSH`es take the same mark and are not tested apart.
- The tick's hash and queue under the lock are shown by r13 to r15, not by a test. The existing
  witnesses that compare `digest` with a peer's `digest_of` cover the hash over borrowed ids.
- r15 ran before the mark. r16, with it, sent its last whole table at 126 s and none in the
  260 s after; B's longest tick was 0.498 s. One run: the mark does not starve the digest under
  this churn.

## Amendment 2026-12-23: a digest says when it was taken, and leaves out what is about to end

**The defect.** Sender and peer each counted the claims live on their own clock. A claim that ended
between the two readings was in one hash and not in the other, so the peer asked for the whole
table, and the snapshot could not repair it: the claim had ended for one of them and not for the
other. The mesh admits clocks up to 30 s apart (NC-CLOCK-SKEW). Two tables that agree in every
claim, claims ending steadily, 400 digests each (a run of the block table, not of a mesh):

| reader ahead by | 1 end/s | 10 ends/s |
|---|---|---|
| 0 | 0 | 0 |
| 20 ms | 16 | 78 |
| 100 ms | 48 | 326 |
| 500 ms | 204 | 396 |
| 2 s | 396 | 396 |

So nodes half a second apart resent whole tables at every second digest, at the bounds tens of MiB.

**Decision.** `SettledDigest` carries the sender's clock and names only the claims whose signed end
is more than NC-DIGEST-MARGIN (60 s) later. The peer picks the same claims by those signed ends
against the time carried, never against its own clock. It goes to peers that announced
`settled-digest` in the handshake; the others get `Digest` as before, so a mesh is upgraded node by
node. Each is hashed only if a connected peer reads it.

**The cost.** A lost claim or retraction with 60 s or less left is not shown by the digest. It could
have been repaired for its last seconds only: a digest comes every 15 s. A mesh whose every block
is that short is repaired at reconnection alone. The peer ends a held claim on its own clock, which
no step moves (ADR-0017). If clocks are set back while it is held, each step within the skew but the
whole way past it, the peer may end it early and ask for a snapshot; that one gives it back
(`a_clock_set_back_while_a_claim_is_held_costs_one_snapshot`). Remembering ended claims so as to
save that one snapshot was not worth its memory at the bounds. While both kinds of peers are connected, the tick
hashes twice.

**Rejected.**
- **Comparing as of the envelope's timestamp, without a margin.** A peer whose clock is ahead has
  already forgotten the claims that ended for it, and the sender still names them.
- **Trying the plain digest against several moments.** One hash of the table for every claim that
  ended in the window, and the same forgotten claims.
- **A new field in `Digest`.** An older peer would compare the hash it knows with the new one.

**Checked.** `a_settled_digest_differs_for_no_clock_and_no_delay_the_mesh_admits` (three nodes,
random histories and clocks), `a_settled_digest_shows_a_lost_claim_and_a_lost_retraction_until_they_nearly_end`,
`a_full_share_of_a_peer_matches_its_settled_digest_until_room_frees`,
`a_settled_digest_is_compared_as_of_the_time_it_carries`, `each_peer_gets_the_one_digest_it_understands`.

**Effect.** `bench/mesh.sh clock`, C10, three real nodes in one VM (aarch64, kernel 6.8), node 3 at
+20 s, node 1 taking a 90 s block a second; one run of each binary, 2026-12-23:

| binary | digests node 3 read | differed |
|---|---|---|
| c85e97e (before) | 11 | 6 (C10 fails) |
| 56e407c (after) | 11 | 0 |

The five that agreed before the change are what node 2's would be, which issued nothing.
A later run asks for more than the count, since an idle peer's digests always agree: node 1 took 188
of 188 blocks, node 3 held 69 at the end and saw both peers before and after; 0 of 11 differed.
With the old binary on node 3 alone the mesh forms and passes every other limit of the mode; node 3
still gets the plain digest, and 5 of the 10 it read differed. The change helps between nodes that
both have it.
