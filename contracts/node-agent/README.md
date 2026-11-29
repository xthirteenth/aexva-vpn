# Контракт Node Agent

`openapi.yaml` — источник истины для HTTP между Node Agent и Backend.

Агент вызывает только эти пути и только исходящим HTTPS. Схемы ответа и запроса описаны здесь. Общего Go-пакета с DTO у двух процессов нет: агент держит свои структуры, Backend — свои.

`apps/api/internal/agentcontract` остаётся на стороне Backend. Это проверка правил enrollment, ротации секретов и переходов команд. Агент этот пакет не импортирует.

Повторный `GET /agent/v1/commands` возвращает те же `command_id` и заголовок `Cache-Control: no-store`. Опрос не переводит команду в `delivered`. Состояние `expired` в `CommandState` сопровождается `certainty: uncertain` и не означает, что эффект отсутствует.

Пользовательский контракт control plane живёт отдельно, в `api/openapi.yaml`.
