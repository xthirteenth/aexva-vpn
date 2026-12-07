# Проект схемы PostgreSQL

Статус: проект v1.2. `0001_users_auth.sql` создаёт `users`, `user_sessions` и `audit_log`. `0002_session_replay.sql` добавляет конверт повторной выдачи refresh. `0003_tariffs_subscriptions.sql` создаёт `tariffs`, `subscriptions`, `subscription_purchases` и `payment_orders`. Остальные таблицы этого документа в базе ещё не созданы.

Общие правила:

- идентификаторы — UUID;
- время — `timestamptz` в UTC;
- деньги — `bigint` в минимальных единицах и `char(3)` валюты;
- журнал аудита только дописывается;
- секреты протоколов и открытые токены в таблицы не попадают.

## users

Учётная запись клиента.

| Колонка | Ограничение |
| --- | --- |
| `id` | первичный ключ |
| `email` | уникален, обязателен |
| `password_hash` | Argon2id, обязателен |
| `telegram_user_id` | уникален, если заполнен |
| `status` | `active` или `blocked` |
| `created_at` | обязателен |
| `updated_at` | обязателен |

## user_sessions

Одна модель для сайта и приложения.

| Колонка | Ограничение |
| --- | --- |
| `id` | первичный ключ |
| `user_id` | ссылка на `users` |
| `client_type` | `web` или `app` |
| `access_token_hash` | уникален |
| `refresh_token_hash` | уникален |
| `previous_refresh_token_hash` | последний уже сменённый refresh, для обнаружения повтора |
| `refresh_rotated_at` | момент последней ротации, пусто до первой смены |
| `access_expires_at` | обязателен |
| `refresh_expires_at` | обязателен |
| `csrf_secret_hash` | обязателен, меняется вместе с refresh |
| `previous_csrf_secret_hash` | SHA-256 CSRF, действовавшего до последней ротации; пусто без конверта |
| `replay_nonce` | 12 байт nonce AES-GCM; пусто без конверта |
| `replay_secret` | шифротекст ответа ротации; открытых токенов нет |
| `replay_kek_version` | версия корневого `DATA_ENCRYPTION_KEY` |
| `revoked_at` | пусто, пока сессия жива |
| `created_at` | обязателен |
| `last_used_at` | обязателен |

Колонка `device_id` появится вместе с таблицей `devices`. В `0001` её нет.

Открытые токены и открытый CSRF-секрет в строке не хранятся. Четыре поля конверта пустые либо заполнены вместе. `GET /v1/me` после окна обнуляет только эти четыре поля. Позже тот же условный `UPDATE` можно выполнять периодически; правила авторизации от этого не меняются.

## admin_users и admin_sessions

Администраторы не лежат в `users`.

`admin_users`: почта уникальна, `password_hash`, `totp_secret` как шифротекст, `kek_version`, роль `owner`, `support` или `readonly`, статус, `created_at`.

`admin_sessions` повторяет пару access/refresh и CSRF из `user_sessions`, без `device_id`.

## tariffs

Шаблон витрины. Уже купленные условия из этой таблицы не читаются.

| Колонка | Ограничение |
| --- | --- |
| `code` | уникален и неизменяем: `BEFORE UPDATE OF code` отклоняет другое значение |
| `name` | обязателен |
| `price_minor` | больше нуля |
| `currency` | обязателен |
| `duration_unit` | `day`, `month` или `year` |
| `duration_count` | целое больше нуля |
| `max_devices` | целое больше нуля |
| `max_concurrent_connections` | целое больше нуля |
| `is_public` | обязателен |

Отдельной колонки `duration_days` нет.

## subscriptions

Одна строка на пользователя. `user_id` уникален и неизменяем: `BEFORE UPDATE OF user_id` отклоняет другое значение. Пара `(id, user_id)` уникальна и служит целью составного внешнего ключа заказа. Строка подписки коммитится только вместе с покупкой, которая на `COMMIT` покрывает `transaction_timestamp()`.

Снимок: `tariff_id`, `price_minor` больше нуля, `currency`, `duration_unit`, `duration_count`, `max_devices`, `max_concurrent_connections`, `period_start`, `period_end`. `period_start < period_end`. `tariff_id` — ссылка для витрины и может указывать на уже изменённый шаблон. `status`: `pending`, `active`, `expired`, `revoked`. Этап 3 записывает `active` и `expired`; `pending` и `revoked` остаются в CHECK.

Индекс по `status`, `period_end`. Доступ проверяет статус, период и колонки снимка этой строки.

## subscription_purchases

Неизменяемая история. Колонки `updated_at` нет. `BEFORE UPDATE OR DELETE` отклоняет правку и удаление. `BEFORE TRUNCATE FOR EACH STATEMENT` отклоняет очистку, в том числе `TRUNCATE ... CASCADE`.

Каждая строка хранит `subscription_id`, `payment_order_id` уникально, `tariff_id`, `tariff_code`, цену больше нуля, валюту, единицу и число срока, оба лимита, `period_start`, `period_end`, `created_at`. `period_start < period_end`.

`EXCLUDE USING gist` по `subscription_id` и полуинтервалу `tstzrange(period_start, period_end)` запрещает пересечение. Соседние периоды допустимы. Непрерывность этим ограничением не проверяется. Сравнение UUID в GiST требует расширения `btree_gist`.

`BEFORE INSERT` берёт время подтверждения один раз: `transaction_timestamp()` этой транзакции. Пока транзакция ждёт блокировку, это значение не сдвигается. `clock_timestamp()` не используется.

Если покупка не первая, `subscriptions.period_end` в момент вставки обязан совпадать с концом последней покупки. Покупка вставляется до сдвига дальнего конца.

- Первая покупка: начало равно `transaction_timestamp()`, обе границы равны уже вставленной строке подписки.
- Действующая подписка, `transaction_timestamp() < period_end`: начало новой покупки равно `period_end`. Позже — дыра, раньше — пересечение.
- После истечения, `transaction_timestamp() >= period_end`: начало равно `transaction_timestamp()`. Раньше и позже нельзя.

Покупка ссылается на заказ составным ключом `(payment_order_id, subscription_id, tariff_id, tariff_code, price_minor, currency, duration_unit, duration_count, max_devices, max_concurrent_connections)`. Все эти колонки покупки обязательны, поэтому пустое значение не пропускает проверку. Снимок сравнивается с заказом, не с текущей строкой тарифа. Заказ получает `subscription_id` до вставки покупки. Статус `succeeded` ставится в конце той же транзакции. На `COMMIT` он совпадает с наличием покупки именно этого заказа: `pending`, `created`, `canceled` и `mismatch` покупку иметь не могут.

Отложенная проверка при `COMMIT` требует:

- `subscriptions.period_end` равен максимальному `period_end` покупок;
- ровно одна покупка покрывает `transaction_timestamp()` по полуинтервалу `[period_start, period_end)`: начало входит, конец нет, покупка на стыке уже покрывает этот момент;
- снимок подписки совпадает с этой покрывающей покупкой;
- `subscriptions.period_start` равен началу непрерывной цепочки, в которую входит покрывающая покупка.

При продлении покрывающей остаётся прежняя покупка, поэтому снимок и `period_start` не меняются. После истечения покрывающей становится новая покупка, и до `COMMIT` нужно записать её снимок и границы. Статус подписки эта проверка не трогает. Индекс `(subscription_id, period_end)`.

Та же функция запускается отложенным `AFTER UPDATE OF` на `period_start`, `period_end`, `tariff_id`, `price_minor`, `currency`, `duration_unit`, `duration_count`, `max_devices` и `max_concurrent_connections`. На `COMMIT` она читает текущую строку `subscriptions`, а не значения `NEW` отдельного `UPDATE`. `status` и `updated_at` в список не входят, поэтому перевод в `expired` проходит и в момент `period_end`.

## activation_keys

`key_hash` уникален, `subscription_id`, статус, `created_at`, `redeemed_at`. Открытый ключ не хранится.

## devices

Владелец — пользователь.

| Колонка | Ограничение |
| --- | --- |
| `user_id` | обязательная ссылка |
| `app_instance_id` | обязателен |
| `platform` | обязателен |
| `name` | может быть пустым |
| `status` | `active` или `unbound` |
| `created_at`, `unbound_at` | время отвязки пусто, пока устройство активно |

Уникальны `user_id` и `app_instance_id` среди строк со статусом `active`. Колонки `subscription_id` нет.

## protocols, countries, nodes

`protocols`: уникальный `code`, имя адаптера из реестра кода, отображаемое имя, `enabled`, минимальная версия клиента. Имя адаптера — это `AdapterID`. Несколько адаптеров могут реализовывать один протокольный код; в каталоге хранится конкретное имя адаптера.

`countries`: код ISO 3166-1 alpha-2, имя, `accepts_nodes`. Закрытие страны оставляет уже созданные узлы и запрещает новый узел в этой стране.

`nodes`: `id`, уникальный внутренний `code`, имя, страна, регион, город, `admin_status` (`enabled` или `disabled`) и `availability` (`unknown`, `reachable` или `unreachable`). Новая строка получает `availability = unknown`. Строка каталога сама по себе не делает узел доступным. Секрета агента, heartbeat и приватного ключа нет.

`node_addresses`: один или несколько адресов узла, hostname или IP. Адреса уникальны в пределах узла и не описывают протокол.

`node_protocols`: узел, `adapter_id` из реестра, продуктовый `protocol`, `admin_status`, `availability`, имя движка и необязательный числовой диапазон версии. Несколько `adapter_id` могут указывать один `protocol`. У новой строки `availability = unknown`. Отдельного JSON с параметрами протокола нет.

## node_credentials

Миграция `0006` создаёт `node_credentials` и `node_enrollment_tokens`. Контракт [NODE_AGENT.md](NODE_AGENT.md) требует хранить только SHA-256. Открытый секрет в эти таблицы не записывается. Enrollment-токен лежит отдельно и тратится один раз. Heartbeat пишется в `node_agent_reports` и не меняет `nodes.admin_status` или `nodes.availability`.

| Колонка | Ограничение |
| --- | --- |
| `node_id` | ссылка |
| `secret_hash` | обязателен, SHA-256 |
| `status` | `active`, `retiring` или `revoked` |
| `confirmed` | агент подтвердил, что пользуется этим секретом |
| `created_at`, `revoked_at` | отзыв заполняет время |

Частичные уникальные индексы: не больше одного `active` и не больше одного `retiring` на узел.

## peers

`device_id`, `node_id`, `protocol_id`, публичный идентификатор клиента в терминах адаптера, внутренний адрес если он нужен протоколу, статус.

Уникальны идентификатор клиента в пределах узла и протокола. Уникален внутренний адрес в пределах узла, если он задан.

## connection_leases

| Колонка | Смысл |
| --- | --- |
| `subscription_id` | какая строка подписки разрешила выдачу |
| `device_id` | чьё устройство |
| `node_id`, `protocol_id`, `peer_id` | куда и чем подключается |
| `status` | `pending`, `active`, `releasing`, `expired` |
| `expires_at` | срок, который двигает только клиент |
| `setup_deadline` | конец брони без установленного peer |
| `overlap_until` | конец права на лишний peer при смене узла |
| `install_acked_at` | агент подтвердил установку |
| `peer_removed_at` | агент подтвердил удаление |
| `agent_status` | `unknown`, `present` или `absent` |
| `last_agent_report_at` | время отчёта |
| `last_handshake_age_seconds` | дополнительный сигнал, в расчёте слота не участвует |

Частичный уникальный индекс: у устройства не больше одного lease в `pending` или `active`.

Занятый слот считает одна функция `occupied_connection_slots(subscription_id)`. Будущая миграция создаёт её в базе, сервис и триггер вызывают её, а не копируют условие.

Функция считает:

- устройство занятым, если у него есть `pending` без `install_acked_at` и с ещё не наступившим `setup_deadline`, либо peer с пустым `peer_removed_at`;
- peer занятым по тому же правилу, построчно;
- лишний peer допустимым только у устройства, чей lease в `releasing`, чей `overlap_until` ещё не наступил и у которого уже есть новая бронь или новый неснятый peer.

`pending` после `setup_deadline` без установки в функцию не входит.

Триггер `AFTER INSERT` на `devices` блокирует строку подписки этого пользователя и сравнивает число активных устройств с `max_devices`, если подписка активна. Триггер на `connection_leases` блокирует ту же подписку и вызывает `occupied_connection_slots`. Превышение откатывает транзакцию.

## node_commands

Миграция `0006` создаёт `node_commands` и `node_command_events`. Состояния и идемпотентность задаёт [NODE_AGENT.md](NODE_AGENT.md): `pending`, `delivered`, `running`, `succeeded`, `failed`, `expired`, `cancelled`. `expired` не означает, что эффект отсутствует. `id` и есть стабильный `command_id`. Тип команды — непрозрачное имя. Публичная нагрузка и необязательный шифротекст не описывают конкретный VPN-протокол. Повтор того же подтверждения новую строку события не добавляет. Опрос команду из `pending` в `delivered` не переводит.

## payment_orders

Заказ создаётся до оплаты. `subscription_id` пуст, пока подписки ещё нет, и обязателен при статусе `succeeded`. Пара `(subscription_id, user_id)` ссылается на `(id, user_id)` подписки: пустая ссылка допустима, чужая подписка нет. `user_id` неизменяем. Уникален снимок `(id, subscription_id, tariff_id, tariff_code, price_minor, currency, duration_unit, duration_count, max_devices, max_concurrent_connections)`. На `COMMIT` статус `succeeded` есть ровно у заказа, для которого записана покупка.

| Колонка | Ограничение |
| --- | --- |
| `user_id` | обязательная неизменяемая ссылка |
| `subscription_id` | ссылка, если уже есть |
| `tariff_id`, `tariff_code` | снимок шаблона |
| `provider` | обязателен, имя провайдера не зафиксировано |
| `provider_payment_id` | пуст, пока провайдер не присвоил идентификатор |
| `idempotency_key` | обязателен |
| `request_hash` | 32 байта, снимок тела запроса |
| `price_minor` | больше нуля |
| `currency`, срок, оба лимита | снимок на момент заказа |
| `status` | `created`, `pending`, `succeeded`, `canceled` или `mismatch` |

Уникальны пара `user_id`, `idempotency_key` и пара провайдера с внешним идентификатором, если внешний идентификатор уже есть. Индекс по `user_id`, `status`.

`payment_events` и `refunds` миграцией `0003` не создаются. `payment_events` хранит сырой результат webhook и ответа API провайдера для разбора. Зачисление из этой таблицы само не происходит. `refunds`: заказ, внешний идентификатор возврата уникально, сумма, валюта, статус. Эффект возврата на `period_end` в схему не зашит.

## audit_log

`actor_type`, `actor_id`, действие, тип и идентификатор сущности, снимки до и после, IP, идентификатор запроса, `created_at`. Индекса на изменение строк нет: приложение такие запросы не выполняет.

## Индексы помимо уникальностей

- активные устройства по `user_id`;
- lease по `subscription_id` и статусу;
- неподтверждённые команды по `node_id`;
- подписки по `status` и `period_end` — создан в `0003`;
- покупки по `subscription_id` и `period_end` — создан в `0003`;
- заказы по пользователю и статусу — создан в `0003`;
- пользователь по почте и по Telegram.

## Что схема запрещает

- привязать устройство к подписке вместо пользователя;
- хранить один `duration_days` вместо единицы и числа;
- хранить секрет узла в `nodes`;
- хранить приватный ключ протокола в `public_params`, `payload_public` или отдельной колонке базы;
- считать handshake колонкой, от которой зависит допуск;
- обновлять или удалять `subscription_purchases`;
- менять границы или снимок подписки вразрез с покупками;
- коммитить подписку без покупки, покрывающей момент подтверждения;
- оставлять заказ `succeeded` без покупки этого заказа или покупку при другом статусе;
- очищать `subscription_purchases` через `TRUNCATE`;
- менять `user_id` подписки или заказа;
- хранить нулевую цену тарифа, заказа, покупки или снимка подписки;
- пересекать периоды одной подписки;
- оставлять дыру между покупками действующей подписки;
- начинать покупку после истечения раньше или позже `transaction_timestamp()`.
