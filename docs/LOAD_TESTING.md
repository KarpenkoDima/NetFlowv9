# Нагрузочная проверка без роутеров

`tools/NetFlowLoadGen` имитирует два MikroTik (IPv4-шаблон RouterOS, 17 потоков в пакете). Нужен только .NET SDK и Docker.

## Запуск

Коллектор запускается на хосте: при отправке в Docker-порт адреса «роутеров» подменяются NAT.

```bash
# .env уже создан (см. README)
docker compose up -d clickhouse grafana
docker compose stop livepipeline

# терминал 1: коллектор
export ClickHouse__ConnectionString="Host=localhost;Port=8123;Username=default;Password=<пароль>;Database=netflow"
dotnet run -c Release --project src/LivePipeline

# терминал 2: нагрузка
dotnet run -c Release --project tools/NetFlowLoadGen -- --pps 100 --seconds 60
```

PowerShell: `$env:ClickHouse__ConnectionString = "..."` вместо `export`.

## Ступени нагрузки

| `--pps` | потоков в секунду (2 роутера) |
|--------:|------------------------------:|
| 100     | 3 400                         |
| 1000    | 34 000                        |
| 5000    | 170 000                       |

Повышайте ступень, пока не появятся потери.

## Что смотреть

1. **Живой дашборд** <http://localhost:5000>: скорость и топы в реальном времени.
2. **Grafana** <http://localhost:3000>: панель *Traffic by Router* должна показать `127.0.0.2` и `127.0.0.3`.
3. **Потери.** Генератор в конце печатает отправленное и готовый SQL. Выполните его:

   ```bash
   docker compose exec clickhouse clickhouse-client --password '<пароль>' --query "<SQL из вывода>"
   ```

   `flows` и `bytes` должны совпасть с отправленным.
4. **Лог коллектора**: строки `Dropped ... rows` означают, что ClickHouse не успевает.
5. **Потери в сокете** (растущий счётчик ошибок приёма): Linux `netstat -su`, Windows `netstat -s -p udp`.
   На Linux буфер приёма ограничен `net.core.rmem_max`.
6. **Ресурсы**: `docker stats` и диспетчер задач (или `top`) для процесса коллектора.
