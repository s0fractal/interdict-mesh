# Runbook оператора

Для людини, що встановлює й обслуговує вузол interdict-mesh, без автора поруч. Кожна команда тут
перевіряється в `scripts/xdp-smoke.sh` або береться з `deploy/`. Де поведінку не перевірено, це
сказано. Шляхи — як у `deploy/interdictd.service`.

Весь шлях від встановлення до пакета для підтримки проганяє `scripts/runbook-rehearsal.sh` на
чистому systemd-хості (див. кінець документа).

Перевірені середовища — у [SUPPORT.md](SUPPORT.md). Чому система поводиться саме так — у
[ARCHITECTURE.md](../ARCHITECTURE.md) і [ADR](adr/README.md).

Скорочення для керуючого сокета (усі команди нижче):

```shell
ctl() { printf '%s\n' "$1" | sudo nc -U -q1 /run/interdict/control.sock; }
metric() { curl -s http://127.0.0.1:9469/metrics | grep "^$1"; }
```

## 1. Встановлення

Нижче — збірка з джерел. Пакет-кандидат (архів з інвентарем `deploy/candidate.json`, перевіркою
SHA256 і командами `install`/`remove`) описано в [CANDIDATE.md](CANDIDATE.md).

```shell
cd ebpf && cargo build --release --locked && cd ..
cargo build --release --locked
sudo useradd --system --no-create-home --shell /usr/sbin/nologin interdict
sudo groupadd --system interdict-ipc     # детектори: IPC-сокет
sudo groupadd --system interdict-ops     # оператори й дашборд: керуючий сокет
sudo install -m 0755 target/release/orchestrator /usr/local/bin/interdictd
sudo install -m 0755 target/release/monitor /usr/local/bin/interdict-mon
sudo install -m 0644 deploy/interdictd.service /etc/systemd/system/
sudo install -d -o interdict -g interdict -m 0700 /var/lib/interdict   # як StateDirectory; потрібен уже в §2
sudo install -d -m 0755 /etc/interdict
```

`/etc/default/interdict`:

```shell
INTERDICT_ARGS=--interface eth0 --node-id 1 --peers-file /etc/interdict/peers.json \
  --seed-peer 10.0.0.2:7946 --metrics-bind 127.0.0.1:9469 \
  --never-block 203.0.113.0/24
```

- `--node-id` унікальний у меші.
- `--never-block` — мережі операторів і бастіонів; адреси самого вузла, його шлюзи,
  seed-піри й endpoint'и WireGuard-пірів захищені й так.
- Метрики вмикаються лише з `--metrics-bind`.
- Синхронізація часу (chrony або NTP) обов'язкова.

Якщо додаєте `--flowspec-gobgp`, до увімкнення перевірте deployment-передумови
[ADR-0020](adr/0020-flowspec-profile-and-backend.md): власника community, фактичні
IDs керованих шляхів і розподіл NLRI між writers або зовнішню серіалізацію з
урахуванням RPC з невідомим результатом. Це перевірка оператора; interdict-mesh не
підтверджує ексклюзивне володіння зі значення health. Діагностика — у §5.7.

## 2. Ключі й піри

```shell
sudo -u interdict /usr/local/bin/interdictd --key-file /var/lib/interdict/node.key --print-public-key
```

Виводить `mldsa65:<hex>`; файл ключа створюється при першому запуску (`0600`). Зберіть ключі
всіх вузлів у `/etc/interdict/peers.json` на **кожному** вузлі (меш має бути повним). Файл
потрібен до старту служби; перший вузол, поки інших немає, стартує з `[]`.

```json
[
  { "node_id": 2, "public_key": "mldsa65:<hex вузла 2>", "address": "10.99.0.2" },
  { "node_id": 3, "public_key": "mldsa65:<hex вузла 3>", "address": "10.99.0.3" }
]
```

`"address"` — тунельна адреса вузла в WireGuard (`AllowedIPs` його `[Peer]`). Рукостискання
вузла з іншої адреси відкидається (ADR-0027). Без неї інший пір може переслати рукостискання
вузла й перехопити доставку йому; при старті журнал називає такі вузли.

## 3. Перший старт і перевірка

```shell
sudo systemctl enable --now interdictd
journalctl -u interdictd -n 50 --no-pager
```

| Що перевірити | Як | Очікується |
|---|---|---|
| Версія й збірка | `metric interdict_build_info` | `version=…,build=<commit>` |
| Здоров'я вузла | `interdict_audit_healthy`, `interdict_state_healthy`, `interdict_state_restore_ok`, `interdict_protected_refresh_ok`; дашборд показує `MODE` з heartbeat | усі чотири присутні й `1`, `MODE=NORMAL`; FlowSpec перевіряється окремо за §5.7 |
| XDP на інтерфейсі | `ip -d link show eth0` | `prog/xdp` |
| Піри з'єднані | `metric interdict_p2p_active_peers` | кількість інших вузлів |
| Бани оператора | `ctl LIST_BANS` | `OK <n> …` |
| Ланцюжок аудиту | `sudo interdict-mon --verify /var/lib/interdict/audit.log` | `OK …` |
| Захищені адреси читаються | `metric interdict_protected_refresh_ok` | `1` |

Код виходу `interdict-mon --verify`: `0` / `OK` — перевірено збережений ланцюжок;
`1` / `BROKEN` — виявлено порушення; `2` / `UNVERIFIED` — перевірка недоступна
(каталог, файл, читання чи metadata). Для автоматизації звіряйте і код, і verdict;
I/O-помилка не доводить пошкодження. `OK` не підтверджує повноти історії:
неповний хвіст активного файлу допускається, старі сегменти могли бути видалені
за retention policy (AUDIT-V1). Під час живої ротації `BROKEN` може означати
несумісний набір сегментів, побачений між двома операціями читання. Перед
висновком про підміну повторіть перевірку на стабільному наборі файлів:
ця команда не створює атомарного snapshot.

## 4. Метрики, за якими стежити

| Метрика | Тривога, якщо | Значення |
|---|---|---|
| `interdict_audit_healthy` | `0` | аудит не пишеться (диск, права); захист працює (ADR-0005) |
| `interdict_state_healthy` | `0` | файл стану не пишеться або зміна чекає > 5 с (ADR-0004) |
| `interdict_state_pending_seconds` | росте | диск повільний або завис |
| `interdict_state_copy_seconds`, `interdict_state_write_seconds` (і `…_max`) | 4 × копія + 2 × запис наближаються до 2 с | з цього складається очікування відповіді оператору: копія стану, проміжок до наступної (`COPY_SPACING`, 4 довжини копії) і один-два записи. Понад 2 с відповідь стає `WARNING: not yet durable`. Росте копія: велика таблиця або зайнятий процесор; росте запис: диск |
| `interdict_state_restore_ok` | `0` | стан при старті не відновився, див. §5.4 |
| `interdict_protected_refresh_ok` | `0` | адреси хоста не читаються; захищено останні відомі |
| `interdict_blocks_pending` / `…_oldest_seconds` | > 0 довго | карта ядра не приймає записи (переповнена) |
| `interdict_blocks_active` vs `interdict_blocks_capacity` | > 80 % | наближається ліміт 65 536 |
| `interdict_p2p_active_peers` | менше очікуваного | див. §5.5 |
| `interdict_mesh_envelopes_rejected_total{reason="stale_timestamp"}` | росте | годинник піра й цього вузла розійшлися понад 30 с (NTP) |
| `interdict_mesh_envelopes_rejected_total{reason="before_window"}` | росте поза першими 30 с після старту | конверт старший за вже вичищений від того ж піра або за старт процесу. Перші `MAX_CLOCK_SKEW_MS` (30 с) після старту це норма для піра, чий годинник відстає, і для конвертів у дорозі під час рестарту. Пізніше — повтор старого конверта, або годинник цього вузла крокнув назад (`interdict_clock_steps_total`): тоді частина чесних конвертів відкидається, поки годинник не наздожене |
| `interdict_clock_steps_total` | зросла | годинник вузла крокував на `interdict_clock_last_step_seconds`. Чинні блоки зберігають тривалість (ADR-0017), але якщо годинник тепер розходиться з пірами понад 30 с, вузол випадає з мешу (див. `stale_timestamp`) |
| `interdict_claims_waiting` | > 0 довго | пір видав більше рішень, ніж дозволяє його конверт (`--peer-max-active`, 16 384, ADR-0007): решта чекає на слот. Через це кількість блоків на вузлах різниться, хоча меш справний |
| `interdict_mesh_broadcasts_dropped_total{class="urgent"}` | росте | лінк до піра не встигає за заявками |
| `interdict_mesh_handshake_timeouts_total` | швидко росте | хтось відкриває з'єднання й мовчить |
| `interdict_tick_seconds_max` | > 0,5 | обслуговування таблиці сповільнюється; з чого склався найдовший тик, каже `interdict_tick_longest_part_seconds{part}` |
| `interdict_own_retractions_refused_below_reserve_total` | > 0 | власне відкликання відхилено, хоча власних записів менше за їхній резерв: місце, яке має лишатися цьому вузлу, зайняте чужими записами. Такого не має бути, це дефект |
| `interdict_xdp_events_lost_total` | росте | orchestrator не встигає читати події ядра: кільце повне, події (не блоки) губляться |
| `interdict_xdp_stats_read_failures_total` | росте | лічильники XDP не читаються: їх значення — останні прочитані, швидкість і сигнал атаки шторму не оновлюються |
| `interdict_mesh_handshakes_wrong_address_total` | > 0 | рукостискання закріпленого піра прийшло не з його `"address"`: помилка конфігурації або ключ піра використано деінде (ADR-0027). Алерт `InterdictPeerWrongAddress`, див. §5.5 |
| `interdict_xdp_events_malformed_total` | > 0 | XDP-програма й orchestrator розходяться в розкладці подій (ADR-0015): бінарник зібрано неправильно |
| `interdict_detections_total{source,result}` | одне джерело різко зросло | детектор (чи пастка) раптом вимагає багато блоків: хибне правило, отруєний фід. Алерт `InterdictDetectorSurge`, див. §5.1 |
| `interdict_mesh_claims_total{issuer,result}` | один пір різко зріс | заявки одного піра (`enforced`, `held`) раптом сплеснули: хибний детектор піра або скомпрометований пір у межах конверта (ADR-0007). Алерт `InterdictPeerClaimSurge`; межі піра — `--peer-max-active`, §5.1 |
| `interdict_block_outcomes_total{effect="none"}` | частка велика | блоки нічого не відкидають: `sudo interdict-mon --outcomes /var/lib/interdict/audit.log` покаже, які детектори й правила (ADR-0014) |
| — | джерело часто виправляють | `sudo interdict-mon --regret /var/lib/interdict/audit.log`: за джерелом — скільки блоків оператор зняв рано (виправлення) чи пізно (прибирання), рецидиви після зняття, холості, відкликані, flush (лише в межах 3 с після нього і лише блоки, які він знімає), зняті через захищену адресу, і скільки пакетів вони відкинули. Пошкоджений чи відсутній аудит — помилка, а не порожній звіт. Нижня межа шкоди: про що не повідомили, того там немає |

Будь-яка з перших п'яти причин переводить вузол у `MODE=DEGRADED`. Захист при цьому працює.

**Готові алерти й дашборд:**
- `deploy/prometheus/interdict-alerts.yml` — 18 правил за цією таблицею, з тестами
  `promtool test rules interdict-alerts.test.yml`;
- `deploy/prometheus/prometheus.yml` — приклад збору. Метрики без автентифікації, тож
  `--metrics-bind` лише на приватну адресу (WireGuard, мережа керування);
- `deploy/grafana/interdict-dashboard.json` — імпорт у Grafana. Ряди: стан вузлів, фаза 0
  («відкинув би»), рішення й наслідки, меш, ресурси.

### Memory and the state file at the bounds

Every table a detector or a peer fills has a count bound (ADR-0013, ADR-0025), so the node's
memory and its state file have ceilings. They are derived from the bounds and the measured cost
of one entry (`measure_memory_at_bounds`, `measure_memory_at_all_bounds`; aarch64, glibc 2.39,
[2026-10-29](measurements/2026-10-29-memory-at-bounds/README.md)):

| Table | Bound | Kept for | Heap per entry | State file per entry | At the bound: heap / file |
|---|---|---|---|---|---|
| Detector event ids | 65 536 | 24 h | 74 B | 48 B | 4.8 MB / 3.1 MB |
| Strikes (TTL escalation) | 65 536 addresses | 24 h | 114 B | 31 B (since 2026-12-23) | 7.5 MB / 2.0 MB |
| Reasons of own blocks (ADR-0019) | 524 288 reasons (≤ 8 per address, any of 262 144 addresses) | the block's end | 52 B (8 per address) | 50 B | 27 MB / 26 MB at 8 per address; at every bound (262 144 addresses × 2) the table grows by 40 MB heap, 4 MB file |
| Claims, own and peers' | 262 144 | the claim's end | 737 B (4-byte reason) to 1 245 B (512-byte) | 119–627 B, own only | up to 326 MB / 164 MB |
| Retraction records | 262 144 | claim's end + 600 s | 218 B | 80 B, own only | 57 MB / 21 MB |
| Lease records of peers' claims | 262 144 | claim's end + 600 s | 162 B | 91 B | 42 MB / 24 MB |
| Peer claims refused for want of room (ids only) | 196 608 | the claim's end | 129 B | not saved | 25 MB / 0 |

What to plan with:
- **RSS** ≤ the node's RSS before load + **591 MiB** (every table at its bound; the allocator
  adds about 17 % to the heap of 505 MiB) + **2.8 MB per pinned peer** sending at its frame
  limit (replay memory, ADR-0013). A node whose peers and detectors stay far from the bounds
  needs far less: per entry, the table above times 1.17.
- **While the table changes, add the state hand-off.** With one hand-off a tick, the state writer
  keeps up to three copies of the durable part for an instant (the one written, the one handed
  over, its replacement) and the serialized bytes of one. At every bound a copy is 251 MiB and its
  bytes 228 MiB, so plan **+ 981 MiB** (since 2026-11-30 the bytes are streamed to the file,
  `a_streamed_state_file_is_the_bytes_of_one_serialization`; the plan stays until a run measures
  the difference), about 1.53 GiB over the RSS before load in all
  (`measure_memory_at_all_bounds`;
  [measurement](measurements/2026-11-06-tick-at-bounds/README.md) §4: a node at its claim bound
  rose to 733 MB). Elsewhere that is about 4.3 times the state file's size. A table that does not
  change hands nothing over.
- **Measured in a two-node mesh, plan 2.2 GiB.** Two nodes driven to their known-claim, event-id,
  strike and support bounds, 16 detector connections each retracting and replacing claims, reached
  1.59 to 1.70 GB in 30 minutes, in three runs
  ([first](measurements/2026-12-15-rc2-candidate-7ac9cf7/README.md),
  [second](measurements/2026-12-16-rc2-candidate-2612f8e/README.md),
  [third](measurements/2026-12-16-rc2-candidate-2dd2e49/README.md)); in the second one node was
  still rising at the end, by 50 MB in its last ten minutes, in the third one last rose five
  minutes before it. The plan keeps about 40 % over that. What is over the tables and the copies
  lies in malloc arenas: glibc gives each thread that allocates its own and keeps there what is
  freed.
- **Builds before the copy thread (2026-12-15) hold more.** One thread, `interdict-copy`, makes every
  copy of the state now. Earlier builds copied the state on whichever runtime worker ran the
  tick or the answer, so each worker's arena grew to a copy: 1.69–2.11 GB on
  [2026-11-07](measurements/2026-11-07-tick-at-every-bound/README.md), 3.78 GB for build `579a392bf000`
  (10 vCPU). On such a build `TOKIO_WORKER_THREADS=2` in the unit's environment helps: in runs held for
  60 s it brought 3.2 GB to 1.3 GB, the longest tick as before. `MALLOC_ARENA_MAX=2` gave 1.1 GB, but a
  longest tick of 0.46 s against 0.26 s; the unit leaves the allocator at its default, because the tick's margin to
  S7 is the RC-2 condition.
- **State file** ≤ **234 MiB** (measured 2026-12-23) with reasons of plain text (all own claims with 512-byte reasons,
  every record kept), plus 44 B per mesh sender (at most 4 096). A reason the writer must escape
  can make it longer, up to the reader's limit `MAX_STATE_BYTES` (986 MiB).
- **State write per tick:** inside the maintenance tick, `take_persisted_unsorted` copies the
  durable part under the table lock, so for that long the tick, IPC answers and mesh adoption
  wait; the writer thread then sorts, serializes, writes, fsyncs and renames. It happens on
  every tick in which the table changed. Measured with every table at the same share of its
  bound (2026-11-06, [measurement](measurements/2026-11-06-state-write-at-bounds/README.md);
  RSS growth from 2026-10-29):

  | Share of every bound | Lock held | Writer thread | State file | RSS growth |
  |---|---|---|---|---|
  | 10 % | 0.02 s | 0.04 s | 24 MB | 44 MiB |
  | 25 % | 0.04 s | 0.09 s | 60 MB | 130 MiB |
  | 50 % | 0.09 s | 0.18 s | 119 MB | 260 MiB |
  | 75 % | 0.15 s | 0.25 s | 179 MB | 333 MiB |
  | 100 % | 0.22 s | 0.35 s | 239 MB | 518 MiB |

  Since 2026-12-15 the writer also sorts the claims: at 100 % the lock is held about 0.15 s and the
  writer runs about 0.59 s ([measurement](measurements/2026-12-15-mass-end-paced/README.md); the
  table above is of the form before it).

  At every bound this step held the tick about 0.2 s of its 0.5 s target (ADR-0031 S7); RC-1
  held it 0.57 s there. Most of it is the node's own claims and records; the claim bound is
  reached by detectors reporting more new addresses than about 290/s for the first block's TTL
  (`--block-ttl` 900 s), or the IPC's 2 000 lines/s for about 2 min. Watch
  `interdict_tick_seconds_max`. A running node driven to the claim bound over the IPC kept it at
  0.39 s at most while detectors only signalled. With the full table changed by retractions, it
  reached 0.88 s: each retraction's answer copies the state under the table lock
  ([measurement](measurements/2026-11-06-tick-at-bounds/README.md); ROADMAP 0a).
  All 65 536 blocks of a full table ended in one tick of 0.37 s, and all 262 144 claims of a node
  at the claim bound in one of 0.28 s (2026-12-20,
  [measurement](measurements/2026-12-15-mass-end-paced/README.md)); a tick that has taken 0.25 s
  leaves the node's digest to the next, at most 15 in a row.

The RC-1 plateau (ADR-0031 rule 5) checks these ceilings and that a node stays level once its
event memory is full.

### Стан у `interdict-ctl`

Heartbeat і читання банів — різні спостереження. `ban_readback` в `/api/data` повертає
`UNKNOWN` до першого успішного читання, `FRESH` для чинного читання і `STALE` після
помилки або понад 15 с без успіху. `observed_at`, `age_ms`, `total` і `error` описують
останній успішний readback та останню помилку; heartbeat цей час не поновлює.
При помилці список лишається останнім відомим. Зміна control socket скидає його до
`UNKNOWN`. `LIST_BANS` містить лише бани оператора, максимум 4096 адрес: показана
кількість може бути меншою за `total`; це частковий список, а не всі активні блоки.

Відповідь на команду має `outcome`: `CONFIRMED` — вузол відповів OK; `REJECTED` —
відповів ERR; `NOT_SENT` — запис команди не починався; `UNKNOWN` — запис починався,
але повної коректної відповіді немає. OK є підтвердженням відповіді вузла, а не окремим
доказом enforcement у ядрі. При `UNKNOWN` перечитайте поточний стан перед повтором:
команда могла вже подіяти. Нову пропозицію цієї межі записано як OPERATOR-R1;
поки власник її не прийняв і не підписав, це unsigned intent.

## 5. Інциденти

### 5.1 Помилковий блок

```shell
ctl "UNBAN_IP:198.51.100.7"       # знімає всі відомі рішення про ціль, і для пірів теж, локально
ctl FLUSH_BANS                    # усі динамічні блоки (детектори, меш); бани оператора лишаються
ctl FLUSH_ALL                     # і бани оператора; --block лишається
```

- Власні рішення детектора знімаються на всьому меші; чужі — лише на цьому вузлі.
- Нове виявлення тієї самої адреси — нове рішення, і воно заблокує знову.
- Що зробив знятий блок, видно в аудиті: `BLOCK_OUTCOME|IP:…|Dropped:…|Seconds:…`.
- Щоб адреса не блокувалась ніколи, додайте її в `--never-block` і перезапустіть службу.

**Сплеск від одного детектора** (`InterdictDetectorSurge`: понад 200 рішень за 5 хв і вдесятеро
більше за його звичний темп). Вузол виконує те, що просить детектор, у межах block policy;
рішення, чи це атака, за детектором. Тому спершу детектор:

1. Хто і що: `interdict_detections_total` за `source`; в аудиті `SIGNAL|Source:<джерело>|…` —
   які правила чи рішення фіду.
2. Хибне спрацювання — зупиніть процес адаптера (`interdict-suricata`, `interdict-crowdsec` чи ваш),
   щоб нових рішень не було.
3. Зняти вже прийняті:
   - CrowdSec: видаліть хибні decisions у LAPI (`cscli decisions delete …`); `interdict-crowdsec`
     надішле `RETRACT` за кожне (ADR-0019), і блоки, які тримала лише ця подія, знімуться на
     всьому меші;
   - інакше — `ctl FLUSH_BANS` (усі динамічні блоки; бани оператора лишаються).
4. Справжня атака — нічого не робіть, крім перевірки `interdict_blocks_active` проти місткості.

### 5.2 Вузол заблокував би себе чи шлюз

Політика цього не дозволяє: адреси вузла й шлюзи перечитуються кожні 2 с (ADR-0012). Блок
адреси, що щойно стала своєю, знімається протягом 2 с (`BLOCK_RELEASED_PROTECTED` в аудиті).
Зовнішні адреси WireGuard-пірів захищаються автоматично (потрібен інструмент `wg`); адреси в
тунелі додайте в `--never-block`.

### 5.3 `MODE=DEGRADED`

| Метрика в `0` | Причина | Дія |
|---|---|---|
| `interdict_audit_healthy` | диск заповнений, права, збій запису | звільнити місце або виправити права; відновлюється само; healthy не означає повну історію; втрати — `AUDIT_LOST`/`AUDIT_QUEUE_OVERFLOW`, межі — AUDIT-R1/R2 і REPLAY-R5 |
| `interdict_state_healthy` | запис стану не вдається або висить > 5 с | див. `interdict_state_pending_seconds` і журнал `[State]`; відновлюється само |
| `interdict_state_restore_ok` | стан не відновився при старті | §5.4 |
| `interdict_protected_refresh_ok` | не читаються адреси хоста | журнал `[BlockPolicy]`; відновлюється само |

Завислий запис не накопичує чергу знімків: очікує один найновіший знімок,
окремо від того, що вже пишеться або чекає retry. Нові рішення діють локально,
але `WARNING: not yet durable` залишається невідомим результатом збереження.
`interdict_state_pending_seconds` не обнуляється від заміни очікуваного стану чи
завершення старішого запису і рахує також зміну, ще не скопійовану з таблиці (копію відклав
проміжок `COPY_SPACING` або зайнятий слот). Захоплення й передача таблиці впорядковані разом,
тож інший caller не може підтвердити ще не переданий знімок чи пересунути старіший знімок
після новішого. Очікування диска не тримає mutex таблиці. Відновлення диска
дозволяє записати останню передачу;
система не може сама скасувати назавжди завислий filesystem syscall (ADR-0004).

### 5.4 Стан не відновився при старті

У журналі — `[State] Restore failed: …; bytes kept at …`. Вузол працює, але без попередніх
власних рішень і знять. Байти збережено в `<state-file>.corrupt[.N]`.

1. Подивіться причину: пошкоджений файл, права або інша схема («state schema N, this build
   reads M»; міграцій немає, ADR-0004).
2. Якщо стан можна повернути, зупиніть службу, поверніть правильний файл на місце й запустіть.
3. Якщо ні, прийміть втрату. Бани оператора й зняття тоді треба відновити вручну.

```shell
ctl ACCEPT_STATE_LOSS             # "OK state loss accepted"; вузол виходить із DEGRADED
```

### 5.5 Пір не з'єднується

Шукайте в журналі обох вузлів:

| Запис | Причина | Дія |
|---|---|---|
| `Rejected envelope … UnknownSender` | ключа піра немає в `peers.json` | додати ключ і `ctl RELOAD_PEERS` |
| `Rejected envelope … BadSignature` | ключ у `peers.json` не той | звірити `--print-public-key` піра |
| `Rejected envelope … StaleTimestamp` | годинники розійшлися > 30 с | налаштувати chrony/NTP |
| `has only a legacy Dilithium3 key` | у `peers.json` старий ключ v1 | новий `mldsa65:` ключ піра (README, оновлення v1→v2) |
| `pre-versioned mesh protocol` / `no common mesh protocol version` | пір іншої версії | оновити пір |
| `no handshake within 5s` | з'єднання мовчить | мережа, файрвол (TCP 7946) |
| `connected from an address it is not bound to` | рукостискання вузла прийшло не з його `"address"` | звірити `"address"` з `AllowedIPs`; якщо збігається — ключ вузла використано деінде: §6 «Компрометація» |

Меш сходиться сам: дайджести кожні 15 с, знімок — не частіше разу на 5 с на піра.

### 5.6 Адаптер детектора не доставляє

- Журнал адаптера: `alerts queued, retrying` (Suricata) чи `decisions queued, retrying`
  (CrowdSec) означає, що вузол недоступний, а сигнали чекають у черзі (до 10 тис. для
  Suricata, 100 тис. для CrowdSec).
- Suricata з `--cursor-file` після рестарту продовжує з місця зупинки. Алерти, старші за
  10 хв, пропускає.
- `EVE line ... exceeds 1048576 bytes; skipping to LF`: запис більший за ліміт 1 MiB
  (разом із LF) навмисно пропускається, навіть якщо це коректний JSON. Перевірте обсяг
  полів у виході Suricata. `invalid UTF-8 EVE line` означає пропущений пошкоджений рядок.
  Ліміт циклу читання — 1 MiB байтів або 256 завершених рядків; це квота роботи, не дедлайн.
  Коли квоту вичерпано, доставка та перевірка потреби зберегти курсор (раз на секунду)
  виконуються перед наступним пакетом, але паузи 50 мс між такими пакетами немає.
- `--max-alert-age-secs`: неможливий для локального монотонного годинника інтервал
  завершує запуск з помилкою CLI (код 2), до читання EVE/курсора чи IPC. Виправте
  конфігурацію; це не значення «вимкнути перевірку». Нуль лишається допустимим,
  але timestamped-алерти пропускаються до прийняття політикою.
- `queued alerts expired before forwarding`: строк пересилання timestamped-алертів
  сплив під час черги, backoff чи handshake. Вони відкинуті з окремим лічильником,
  їхні позиції більше не тримають курсор. Це локальна втрата, не ACK і не відкликання
  блоку, який міг уже застосуватися до втрати відповіді. Перевірте доступність IPC;
  `--max-alert-age-secs` обмежує пересилання, не TTL застосованого блоку.
- `alerts skipped: source cooldown active`: повтори адрес, уже прийнятих політикою,
  пропущено. Cooldown лишається чинним навіть якщо перший алерт згодом прострочився
  в черзі без надсилання; свіжі алерти тієї самої адреси приглушуються до його завершення.
  Повідомлення буває і в нормальному режимі: лічильник охоплює всі повтори, а не лише
  відмови після прострочення. Зіставляйте його з окремим журналом expiry та станом IPC;
  воно саме не доводить доставку чи блокування.
- `alerts skipped: cooldown memory full (100000 addresses)`: кеш cooldown заповнено
  чинними адресами. Нові адреси пропущено, чинні записи не витісняються; після спливу
  cooldown місця звільняються. Це втрата пересилання, а не черга повторної доставки.
  Перевірте потік адрес і налаштований `--cooldown-secs`; ліміт частоти стосується
  прийняття в локальну політику, не IPC-повторів.
- `alerts skipped: policy rate limit reached`: вичерпано `--max-signals-per-sec`
  у поточному фіксованому односекундному вікні. Алерти пропущені, не поставлені в чергу,
  курсор може пройти повз них; нульове значення відкидає всі алерти, що дійшли до Gate.
  Це не відмова вузла чи помилка IPC. Причина рахується за першою невдалою перевіркою:
  cooldown, потім rate, потім місткість; один алерт не потрапляє у кілька категорій.
- Усі три попередження політики вище агрегують кількості між пакетами.
  Рішення друкувати звіти розділяє щонайменше секунда монотонного часу,
  по одному рядку на категорію. Повільний stderr може зблизити видимі рядки.
  Перевірка виконується і на порожніх/error-проходах, тож новий алерт для публікації
  накопичених кількостей не потрібен. Доставка чи планувальник можуть затримати журнал;
  непубліковані кількості губляться при втраті процесу, лічильники насичуються на `u64::MAX`.
  Фільтри рівня журналу можуть приховати звіт: базові лічильники сформованих звітів
  просуваються і при вимкненому WARN. Інші повідомлення цим обмеженням не охоплено;
  пропуски парсера, severity/SID/freshness-фільтрів та втрати outbox цими лічильниками
  не покриваються.
- CrowdSec `--max-signals-per-sec` має бути додатним `u32` (типово 200).
  Нуль тепер дає помилку CLI з кодом 2 до звернення до LAPI чи IPC; раніше він
  непомітно означав одну команду на секунду. `--poll-secs 0` лишається допустимим.
  Пауза після завершеної IPC-команди округлюється вгору до цілих наносекунд,
  щонайменше 1 нс; це запитаний інтервал, не квота команд у ковзному вікні.
  Для Suricata нульовий ліміт прийняття як і раніше означає пропуск усіх алертів у Gate.
- Відкликання детектора при нестачі місця для заявок/записів повертає
  `OK refused retraction state capacity`; аудит і метрика відкликань мають результат
  `refused`. Це не знятий блок: опори й маркери події лишаються незмінними. Після
  звільнення місця можна явно повторити той самий `RETRACT#id`; адаптер поточну
  відмову завершує й автоматично її не повторює.
- Повтори прийнятих подій безпечні: вузол відповідає `OK duplicate`.

### 5.7 FlowSpec: кількість правил є, свіжого читання немає

Зчитайте одну HTTP-відповідь `/metrics`: `interdict_flowspec_announced` містить
останню успішно спостережену кількість власних source-prefix правил у локальному RIB.
`interdict_flowspec_discard_rules` — їхня підмножина з перевіреною canonical discard дією.
Різниця означає власні шляхи з непідтвердженою дією; сама рівність чисел не доводить
збіг prefix із бажаним набором.

- `interdict_flowspec_enabled = 0`: worker вимкнений, у тому числі в observe mode;
  нульова кількість не є підтвердженням порожнього RIB.
- `interdict_flowspec_enabled = 1`, `interdict_flowspec_readback_ok = 0`: ще немає
  успішного раунду, раунд триває, читання/запис завершилися помилкою або задачу
  скасовано. Наявна кількість лишається попереднім спостереженням.
- `interdict_flowspec_readback_age_seconds = -1`: успішного спостереження ще не було.
  Інакше це монотонний вік від початку останнього успішного читання обох сімейств;
  він зростає і без нового основного tick, і після помилок.
- `interdict_flowspec_readback_ok = 1`: останній раунд завершився успішно.
  Перевірте також вік за допустимою для вашого споживача межею; універсального
  production-порога немає. Цей стан не доводить збіг бажаних і фактичних правил.
- `interdict_flowspec_round_converged = 1`: owned і canonical-discard prefix sets
  збіглися з wanted, зчитаним на початку останнього завершеного раунду. Зміна
  intent під час або після цього раунду може ще очікувати обробки; перевіряйте вік.
  `0` означає невідповідність або непідтверджений стан, включно з pending/failure.
  За health 1 і convergence 0 перевірте залишкові/відсутні правила та actions,
  квоту 64, policy GoBGP і reuse ownership-community/hidden ID. Нуль після
  вимкнення worker не доводить наявності розбіжності. Ця ознака не дає додаткових
  прав і не підтверджує latest intent, справжні path IDs чи upstream enforcement.

- `interdict_flowspec_round_progress = 1`: між initial/final reads раунду спостережено
  строге зменшення набору
  невиконаних вимог для свого sampled wanted без нових розбіжностей. `0` — такого
  поступу не спостережено; `-1` — невиміряно, pending, failure або cancellation.
  Вимір не приписує ефект командам цього раунду: його міг дати пізній раніший RPC
  або інший writer.
  Health 1, convergence 0, progress 0 за свіжого age означає придатне спостереження
  без підтвердженого поступу цього раунду. Повторення такого стану варто зіставити
  з журналом і обома RIB; duration/alert-поріг задає ваш deployment. Не вважайте
  progress 0 помилкою, якщо convergence 1: ціль могла бути досягнута раніше.
  Значення не доводить latest intent або міжраундовий поступ, не визначає причину
  застою й не дозволяє змінити ownership чи policy. Зміна набору з тією ж кількістю
  prefixes або менший mismatch count із новими розбіжностями не є поступом.

Normal worker чекає 1 s після кожного раунду, включно з no-effect success та
supersession. Це дозвіл на наступний раунд, не універсальний CLI rate limit.
Зміни intent не скорочують і не продовжують паузу. Зупинка/закриті publishers
одразу починають незалежний cleanup: до 10 s, із 500 ms після непорожнього
успішного раунду або помилки. Ця пауза зменшує кількість withdrawal batches, які
можуть встигнути за незмінені 10 s, порівняно з попередніми негайними повторами
успішних раундів. Cleanup може лишити правила upstream; перевірте RIB.

При тривалому невідомому стані перевірте доступність налаштованого GoBGP API,
частоту справжніх змін бажаного набору та
журнал `[Flowspec]` і обидва локальні RIB. `unreadable RIB` означає непридатне
читання: навіть exit 0 з порожнім stdout, `null` чи помилковими полями класифікації
не підтверджує порожній RIB. Закріплений CLI повертає `{}` для справді порожнього
RIB. Непридатне початкове читання зупиняє записи раунду; непридатне читання після
записів лишає їхній результат непідтвердженим, з попередніми counts/time і health 0.
Успішний наступний раунд відновлює
health і оновлює обидві кількості та час разом. Повідомлення `local FlowSpec path
collision` означає відому колізію з чужим локальним шляхом: пропущено тільки
конфліктні операції, решта відкликань і анонсів продовжується; health лишається 0. Узгодьте namespace або серіалізацію writers; різні communities не
захищають від запису на той самий NLRI. CLI не має атомарного compare-and-swap.
При shutdown власний шлях із колізією також не видаляється; він може лишитися
upstream після закінчення бюджету спроби. Перевірте та розв’яжіть ownership у gobgpd.
Це локальна перевірка canonical discard, не роботи upstream-маршрутизатора. Помилка HTTP або відсутність
серій також не є підтвердженням порожнього RIB.

Зміна wanted зберігає початкове й завершальне RIB read; після початкового
читання worker бере актуальний бажаний набір для плану. Перед кожною командою
перевіряється membership: add лише для ще бажаного prefix, delete лише для вже
небажаного. Зміни інших prefixes не перезапускають доречну pending команду.
Недоречна команда скасовується; наступний план потребує нового RIB read.
Завершений раунд порівнюється зі своїм sampled target; якщо актуальний набір уже
інший, наступний раунд планується після 1 s паузи FLOWSPEC-R12.

FLOWSPEC-R8 зберігає решту початкової черги після скасування pending команди:
перед продовженням читає обидва RIB, перевіряє актуальний membership, потребу в
дії та нові чужі локальні колізії. Уже недоречна queued команда, яка ще не
починалась, просто пропускається. Заміну для скасованого prefix планує наступний
раунд; він потрібний і при поверненні desired set до початкового (ABA).
Непридатне свіже читання зупиняє подальші записи й зберігає попередні counts/time
із health 0. Це прогрес тільки в межах початкової черги до 64 різних prefixes
за придатних читань та успішних інших команд. Помилки CLI, backlog за квотою та
конкурентні writers лишаються межами; загальної гарантії справедливості немає.
До 64 скасувань можуть додати 128 read calls: груба верхня оцінка
`(2 + 64 + 128 + 2) × 5 s = 980 s` на live round, а не цільова latency.
Worker окремий від main tick, shutdown перериває цей раунд.
Однакові публікації main tick не повідомляють watch channel. Shutdown true або закриття intent/shutdown channel
перериває звичайний раунд і запускає cleanup із бюджетом 10 секунд; false
notification не скасовує поточну роботу.

Скасована команда може вже мати ефект у GoBGP. Нове читання спостерігає RIB для
наступного плану; це не rollback чи fence для remote RPC у польоті. Навіть
direct/exec CLI може лишити RPC, який застосовується після нового читання.
Cleanup може побачити порожній RIB до пізнього add і повернути успіх; це не
гарантує відсутності правил після виходу worker. Publication і CLI не атомарні.
Обгортка має використовувати `exec`: kill-on-drop завершує прямий child, не все
дерево процесів. Скасована local reply може не залишити ACK-аудиту прийнятої дії.
Збереження корисних futures знімає перезапуск від несуперечливих змін, але не
доводить eventual convergence при безперервній зміні того самого prefix.
Повільний/несправний CLI, ownership collisions і backlog можуть тримати health 0;
при початку наступного раунду успішні counts/time можуть бути збережені з уже відкликаним
health. Квота 64 діє на раунд, не на сукупну частоту команд; cleanup лишається
обмеженою спробою withdrawal.


FLOWSPEC-R9 продовжує початкову чергу й після помилки окремого CLI запису:
відмова, timeout чи помилка запуску не означають відсутності ефекту. Перед
наступною командою worker заново читає обидва RIB і перевіряє актуальний membership,
потребу в дії та чужі локальні колізії. Непридатне recovery-читання зупиняє записи.
Навіть коли наступні команди успішні або відмовлена команда вже мала ефект,
раунд повертає помилку: попередні counts/time зберігаються, health/convergence — 0.
Лише наступний успішний раунд публікує відновлення. За придатних читань діагностика
містить першу помилку запису, кількість невдалих команд і пропущених колізій; невдалий запис не отримує ACK-аудиту.
Непридатне recovery або final read повертає власну помилку читання одразу.
Той самий шлях використовується у cleanup, але його бюджет лишається 10 секунд.
До 64 сумарних скасувань або помилок дають до 128 додаткових read calls;
оцінка 980 секунд стосується також fixed-target раунду з помилками, а не його
cleanup deadline. Квота, withdrawal-first, політика й повноваження не змінені.
Це прогрес решти поточного плану за придатних читань, не загальна справедливість:
непридатні reads, довгі calls, backlog за квотою та конкурентні writers лишаються
межами. FLOWSPEC-R10 витримує щонайменше секунду після завершення невдалого
normal round, перш ніж знову дозволити reconciliation. Накопичені timer ticks,
зміни наміру й false shutdown notifications не скорочують і не перезапускають
паузу. Наступний раунд бере актуальний desired set. True shutdown або закриття
будь-якого publisher перериває паузу й одразу починає окремий bounded cleanup;
його 10-секундний бюджет і власні 500-мс error pauses не змінені. До FLOWSPEC-R12 успішні раунди
й перепланування supersession не отримували цієї затримки. Це мінімальна пауза
між невдалим normal round і наступним, не ліміт calls/second: одна черга все ще
може містити 64 записи та їх recovery reads. Remote RPC може мати пізній ефект;
читання не є rollback чи fence, CLI-ACK audit не є повною історією ефектів.


FLOWSPEC-R11 ротує prefixes усередині withdrawal та announce між раундами.
Два worker-local курсори тримають останній розглянутий prefix кожного класу;
після нього новий відсортований набір обходиться по колу. Вони не кешують RIB,
дозвіл чи результат дії. Worker зберігає їх після успіху, помилки й supersession
та використовує у bounded cleanup. Курсор рухається при розгляді конкретного
запису перед cancellable роботою; рання відмова readback не перескакує нерозглянуту
решту плану. Непридатне початкове читання не змінює курсори. При restart вони
скидаються; жодна нова черга не використовується без придатних RIB reads.
Квота 64, withdrawal-first і всі перевірки актуального membership, потреби та
чужих колізій лишаються. Публічний one-shot `plan` зберігає відсортований початок.
Це умовна можливість спроби для скінченного стабільного набору всередині класу,
не гарантія ефекту: якщо withdrawals постійно займають всю квоту, announces
чекають. Непридатні reads, нескінченна зміна наборів, повільні calls і restart
можуть перешкодити прогресу; cleanup має той самий 10-секундний бюджет.

FLOWSPEC-R13 передає worker початковий `active_ips()` до першого main tick,
після static configuration і state restore. Потрібне відновлене правило не
відкликається лише через початковий порожній watch-channel. Це snapshot applied
state: refused/expired і failed kernel additions не є wanted upstream; справді
порожній набір усе ще чистить owned RIB. Після snapshot зміни доходять звичайною
публікацією. Перевіряйте `interdict_state_restore_ok`, XDP, FlowSpec health/convergence
та RIB окремо; readback не доводить успіх відновлення чи upstream enforcement.
При failed restore збережені bytes і DEGRADED/`ACCEPT_STATE_LOSS` лишаються чинними.

## 6. Ключі: ротація, відкликання, компрометація

- **Ротація без простою.**
  1. Згенеруйте новий ключ: `--key-file /var/lib/interdict/node.key.new --print-public-key`.
  2. На всіх пірах пропишіть обидва ключі: `"public_keys": ["<старий>", "<новий>"]`, потім
     `ctl RELOAD_PEERS`.
  3. Замініть `node.key` новим і перезапустіть вузол.
  4. Приберіть старий ключ з усіх `peers.json` і знову виконайте `RELOAD_PEERS`.
- **Відкликання вузла.** Приберіть його з `peers.json` на всіх вузлах і виконайте
  `ctl RELOAD_PEERS`. Його заявки перестають діяти одразу (`revoked`), з'єднання
  закривається на першому ж повідомленні.
- **Зіпсований `peers.json`.** Помилка синтаксису, помилка в ключі чи дублікат не міняють
  чинну довіру: відповідь `ERR …; previous trust store kept`.
- **Компрометація вузла.** Відкличте його (див. вище), потім перевірте аудит інших вузлів:
  `MESH_BLOCK_HELD` показує, що його заявки обмежував конверт чи кворум (ADR-0007).

## 7. Оновлення й відкат

Релізу ще немає, тож формати можуть змінюватися без сумісності; кожна зміна описана в ADR.

- Бінарник оновлюється як звичайно: встановити й `systemctl restart`. Перевірте
  `interdict_build_info`.
- **Відкат** — це бінарник, `node.key`, `peers.json` і файл стану **разом**. Файл стану іншої
  схеми не відновлюється (§5.4).
- Прапорців `upstream-router` та `ipv6-prefix` більше немає: вони нічого не робили, а вузол із
  ними тепер не стартує. Приберіть їх з `INTERDICT_ARGS` перед оновленням. Під час шторму вузол
  не надсилає нічого вищому маршрутизатору; він лише посилює власний фільтр (`--storm-mode`).
  Правила для маршрутизатора будуються тільки з блокувань окремих джерел (`--flowspec-gobgp`).
- Перехід протоколу мешу v1→v2 виконується в одне вікно на всіх вузлах; локальний захист
  при цьому працює (README).

## 8. Аварійно зняти фільтр

```shell
sudo systemctl stop interdictd
ip -d link show eth0              # prog/xdp зник: трафік іде без фільтра
```

Smoke перевіряє, що зупинка служби (і навіть SIGKILL процесу) знімає XDP-програму з
інтерфейсу. Бани оператора збережені у файлі стану й повернуться при наступному старті.

## 9. Пілот: фаза 0 — тінь

```shell
INTERDICT_ARGS=… --enforce observe      # у /etc/default/interdict, потім systemctl restart
```

- Вузол ухвалює всі рішення й пише аудит, але його рішення **ніде не відкидають
  пакетів** (ADR-0018). Власні заявки не йдуть у меш, FlowSpec не анонсується навіть із
  `--flowspec-gobgp`, телеметрія не заявляє атаку. Заявки пірів вузол приймає, але не
  відкидає за ними.
- Що він відкинув би, видно тут:
  - `metric interdict_xdp_observed_packets_total` — за причинами;
  - `sudo interdict-mon --outcomes /var/lib/interdict/audit.log` — кожен блок: скільки відкинув
    би і чиє рішення. У тіні `Dropped:N` означає «відкинув би N».
- Режим видно в `metric interdict_enforce_mode` і в аудиті (`ENFORCE_MODE|Mode:observe`).
- Перехід до відкидання: `--enforce drop` і рестарт. Рішення, що діють, зберігаються.

## 10. Чи випливає рішення з того, що записано

```shell
sudo interdictd --replay /var/lib/interdict/audit.log
```

Перевіряє ланцюжок і проганяє рішення детекторів тим самим кодом в одному проході
(ADR-0016/0026). VERIFIED PREFIX називає first_seq, next_seq і chain head спожитого
префікса. Пізня помилка chain відкидає весь тимчасовий replay результат.
Діагностичні поля обмежені 512 UTF-8 bytes; MISMATCH показує до 128 прикладів,
INSUFFICIENT — до 32 префіксів причин. DETAILS OMITTED та additional reason categories
omitted повідомляють про відсутні деталі; останній підсумок містить повні лічильники.
INCOMPLETE TAIL повідомляє про неперевірені кінцеві байти і запобігає CLI 0, навіть якщо
попередні рішення відтворились. NON-TEXT RECORDS окремо рахує нечитабельні payload; вони теж запобігають CLI 0
і огороджують залежний контекст, навіть після наступного свіжого запуску.
Цей префікс не є підписом автора чи атомарним snapshot усього диска.
Понад 4 096 ротованих сегментів inventory відмовляє scan/resume/prune, зберігаючи файли;
не налаштовуйте `--audit-keep` понад цю межу і не видаляйте свідчення без своєї retention policy.

Вердикти:
- `N reproduced` — рішення відтворено;
- `MISMATCH` — рішення не випливає з записаних входів (з обома значеннями);
- `INSUFFICIENT` — бракує контексту, з причиною. Найчастіше це інша збірка або запуск,
  що відновив стан із файлу. Невідтворена відмова відкликання через місткість також
  неперевірена: replay не знає всіх заявок/власників з mesh і припиняє перевірку залежних
  рішень до нового придатного `NODE_START`. Це не підтверджує правильність відмови.
- `AUDIT GAP` — журнал явно повідомляє про втрату (`AUDIT_LOST` або
  `AUDIT_QUEUE_OVERFLOW`); залежні рішення не перевіряються до свіжого `NODE_START`.
  Маркери рахуються окремо від рішень. Навіть маркер наприкінці журналу робить його
  неповним; наступний успішний запуск не стирає пропуск. Відсутність маркерів не
  гарантує повноти запису: failed sync/reopen або зупинка до запису маркера можуть
  залишити втрату без повідомлення (REPLAY-R5). Завеликі записи та відомі втрати черги
  обліковуються перед наступним записом або sync, навіть без наступного Record.
  Успішний фінальний `flush` з маркером означає sync журналу, а не повну історію;
  після завершення producers перевіряйте і replay, і метрики втрат (AUDIT-R1/R2).
  Штатний shutdown тепер завершує producers і прийняті IPC/control handlers до
  фінального state snapshot та audit-бар’єра (SHUTDOWN-S1/S2). Застряглий ACK або
  клієнт, що не надсилає рядок, не лишає handler працювати після фінального flush.
  Уже застосоване рішення може лишитися без ACK; непідтверджені входи не вважаються
  відмовленими. Непрочитані входи не дренуються, SIGKILL/crash-повнота не гарантується.
  Незавершений blocking host discovery може затримати вихід runtime, але після
  зупинки його parent не змінює таблицю й не пише audit. Помилки фінального state
  write або audit fsync лишаються явними помилками, а не підтвердженням збереження.

Код виходу: 0 — є відтворені рішення без розбіжностей, `INSUFFICIENT` і пропусків; 1 — є
розбіжність; 2 — неповний результат, нічого не відтворено або ланцюжок не перевіряється.
Раніше змішаний неповний результат міг дати 0; агенти мають обробляти 2 як брак доказів.
Відмови захищеного набору рахуються окремо й не перевіряються навіть при коді 0.

Новий `DB_LOG` з сигнального сокета зберігається як `CLIENT_LOG|Message:...`:
це видимий у monitor текст, який не підставляє вузлу службові записи або рішення.
Старі неогороджені записи не мігруються; ланцюжок не засвідчує їх походження.

Запускайте той самий бінарник, що ухвалював рішення.

## 11. Пакет для підтримки

```shell
sudo CONTROL=/run/interdict/control.sock PEERS=/etc/interdict/peers.json scripts/support-bundle.sh
```

Створює приватний архів із часовою міткою (`0600`). Усередині:
- система, версія й хеш бінарника;
- стан systemd і журнал;
- метрики, бани, перевірка аудиту;
- прив'язки XDP, стан BPF;
- піри (лише ID й тип ключа).

Ключа вузла й сирих файлів стану та аудиту там **немає**; smoke перевіряє, що байтів ключа
немає в жодному файлі пакета.

`scripts/support_bundle.py` обмежує кожну команду п'ятьма секундами й 128 KiB
виводу, збір — бюджетом 60 с і 2 MiB. `collection.json` зберігає код виходу,
обрізання, таймаут або невідоме завершення окремо: створений архів не означає,
що всі діагностики пройшли. `/status` несе вік snapshot і розділяє configured,
desired, applied та observed. Прив'язка до тієї самої приватної адреси, що метрики.
Журнали й бани можуть містити адреси та текст атакувальника: огляньте архів перед
передаванням. У поставленому пакеті збирач — `interdict-support-bundle`.

## Репетиція

```shell
sudo scripts/runbook-rehearsal.sh <тека зі збіркою> <тека з іншою збіркою>
```

Проганяє цей документ на чистому хості з systemd: команди — як написано вище, трафік — через
veth до мережевого простору імен (бан не відріже оператора). Друга збірка грає оновлення.
Кожне місце, де документ і програма розходяться, друкується як `RUNBOOK DEVIATION`.

Перевіряє: §1–§3 (зокрема кожен рядок таблиці перевірок, крім дашборда), §5.1, §5.4, §7, §8 і
пакет для підтримки. Не перевіряє: збірку з джерел, меш і ротацію ключів (§5.5, §6 — потрібні
інші вузли), адаптери детекторів (§5.6).
