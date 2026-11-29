# Реестр протоколов AEXVA

Пакет `apps/api/internal/protocols` хранит адаптеры внутри одного процесса API. Он не запускает движки, не ставит пакеты на VPS и не выдаёт клиентский профиль. Узлы, агент, peers и lease подключаются к этому реестру отдельными этапами.

Исполняемого адаптера WireGuard в репозитории нет. Реестр не содержит заглушку, которая изображает его работу. Будущий пакет `internal/protocols/wireguard` зарегистрирует свою реализацию тем же вызовом, что и любой другой протокол.

## Реестр

`NewRegistry` создаёт пустое хранилище. Глобального реестра нет: импорт пакета ничего не регистрирует и не может затереть чужой адаптер.

Ключ записи — `AdapterID`. `Register` один раз читает `Descriptor()`, проверяет его и сохраняет отдельную копию, включая независимую копию `Capabilities`. Nil-интерфейс и typed nil отклоняются до вызова `Descriptor()`. Повтор того же ключа возвращает `ErrAlreadyRegistered` и оставляет первую запись.

`Get` — низкоуровневый доступ к зарегистрированной реализации. Он не смотрит сохранённые возможности и не мешает вызвать метод напрямую. Операции ядра идут через функции пакета: `ProbeEngine`, `InstallEngine`, `CheckCompatibility`, `Start`, `Stop`, `ApplyConfig`, `CreateAccess`, `UpdateAccess`, `RevokeAccess`, `ReadStatistics`. Отсутствующий ключ даёт `ErrNotRegistered`.

`List` и `Implementations` отдают сохранённые копии и под блокировкой реестра адаптер больше не спрашивают. Вызов этих двух методов у nil-реестра даёт пустой срез. `Register`, `Get` и функции операций у nil-реестра возвращают `ErrInvalidAdapter`.

Дальнейший `Descriptor()` адаптера на сохранённый контракт не влияет. `Register`, `Get`, `List` и `Implementations` безопасны для параллельных вызовов. Блокировка реестра отпускается до вызова метода адаптера.

## Идентичность

| Поле | Смысл |
| --- | --- |
| `AdapterID` | Уникальное имя реализации. Его позже хранит каталог как имя адаптера |
| `Protocol` | Продуктовый протокол. Несколько `AdapterID` могут указывать один и тот же протокол |
| `AdapterVersion` | Версия кода адаптера, числовыми компонентами через точку |
| `Engine.Name` | Семейство движка, которое понимает этот адаптер. Это строка, не тип конкретной библиотеки |
| `Engine.MinVersion`, `Engine.MaxVersion` | Допустимый диапазон сборки движка. Пустая граница открыта |

Имена состоят из строчных латинских букв, цифр и разделителей `.`, `_`, `-`. Пример одной реализации: `AdapterID` `wireguard`, `Protocol` `wireguard`. Вторая реализация того же протокола получает другой ключ, например `wireguard.userspace`, и тот же `Protocol`.

`EngineCompatibility.Accepts` сравнивает номер сборки покомпонентно: `1.2` и `1.2.0` равны. Формат версии движка и версии адаптера сейчас строго числовой: от одного до четырёх компонентов из цифр, разделённых точкой. Prerelease и build metadata не принимаются. Полноценный SemVer для этого диапазона не используется.

## Возможности

Каждая операция ядра — отдельная возможность и отдельный интерфейс. Вызов идёт через функцию пакета и сверяет возможность с дескриптором, сохранённым при регистрации. Если в той копии возможности нет, функция возвращает `ErrUnsupported` и до метода адаптера не доходит, даже когда более поздний `Descriptor()` эту возможность уже называет. Объявление без соответствующего метода отклоняется при регистрации.

| Возможность | Интерфейс | Вызов |
| --- | --- | --- |
| `engine.probe` | `EngineProber` | `ProbeEngine` |
| `engine.install` | `EngineInstaller` | `InstallEngine` |
| `engine.compatibility` | `CompatibilityChecker` | `CheckCompatibility` |
| `engine.start` | `EngineStarter` | `Start` |
| `engine.stop` | `EngineStopper` | `Stop` |
| `config.apply` | `ConfigApplier` | `ApplyConfig` |
| `access.create` | `AccessCreator` | `CreateAccess` |
| `access.update` | `AccessUpdater` | `UpdateAccess` |
| `access.revoke` | `AccessRevoker` | `RevokeAccess` |
| `statistics` | `StatisticsSource` | `ReadStatistics` |

Общий для всех интерфейс один: `Descriptor() Descriptor`. Установка и проверка совместимости требуют нижнюю границу версии движка. Остальные возможности могут быть объявлены без диапазона.

`Config` — это `MediaType` и тело `Body`. Ядро тело не разбирает. `AccessRequest`, `AccessUpdate` и `AccessGrant` несут публичный идентификатор клиента и набор строковых параметров. `AccessRef` несёт только публичный идентификатор. В этих типах нет полей конкретного протокола: ни ключей WireGuard, ни идентификаторов Xray, ни адресов туннеля. Приватный ключ протокола в них не кладётся.

## Как добавить протокол

1. Выбрать свободный `AdapterID` и продуктовый `Protocol`.
2. Добавить каталог `apps/api/internal/protocols/<protocol>`. Пакет не импортирует платежи, устройства и HTTP.
3. Реализовать `Adapter` и только нужные интерфейсы операций.
4. В сборке процесса создать `Registry` и вызвать `Register`. Пока регистрации нет, `Get` этого ключа завершается `ErrNotRegistered`, и код из базы не исполняется.
5. Покрыть регистрацию и объявленные операции тестами адаптера. Для реестра отдельные интеграционные тесты с базой не нужны: у него нет ввода-вывода.

## Как написать адаптер

```go
type wireGuard struct {
    caps protocols.Capabilities
}

func NewWireGuard() (protocols.Adapter, error) {
    caps, err := protocols.NewCapabilities(
        protocols.CapabilityProbeEngine,
        protocols.CapabilityCreateAccess,
        protocols.CapabilityRevokeAccess,
    )
    if err != nil {
        return nil, err
    }
    return wireGuard{caps: caps}, nil
}

func (a wireGuard) Descriptor() protocols.Descriptor {
    return protocols.Descriptor{
        AdapterID:      "wireguard",
        Protocol:       "wireguard",
        AdapterVersion: "1.0.0",
        Engine: protocols.EngineCompatibility{
            Name: "wireguard", MinVersion: "1.0.0",
        },
        Capabilities: a.caps,
    }
}
```

`ProbeEngine`, `CreateAccess` и `RevokeAccess` пишутся только у этого типа. Методов установки, запуска и статистики у него нет, и в `NewCapabilities` их тоже нет.

`Register` сверяет объявленные возможности с методами и сохраняет копию описания. Объявление без метода отклоняется. Метод, которого не было в сохранённом описании, через функции пакета не вызывается.

```go
adapter, err := NewWireGuard()
if err != nil {
    return err
}
registry := protocols.NewRegistry()
if err := registry.Register(adapter); err != nil {
    return err
}
if _, err = registry.Get("wireguard"); err != nil {
    return err
}
status, err := protocols.ProbeEngine(registry, "wireguard", ctx)
```

## Дальнейшая интеграция движков

Адаптер сам знает, как проверить, поставить, запустить и остановить свой движок. Ядро вызывает только ту возможность, которую описание подтвердило. Параметры конкретной сборки Xray, Mieru, NaiveProxy, TrustTunnel или следующей версии WireGuard появляются в пакете этого адаптера, когда наступает его этап.

Каталог `protocols` позже хранит `AdapterID` в поле имени адаптера. Несколько реализаций одного протокола остаются разными строками каталога. `delivery` берёт адаптер через `Get` и передаёт публичные параметры дальше. Неизвестный `AdapterID` не получает запасную реализацию.
